//! A terminal in a pod, typed into from the console.
//!
//! Three parties take part. The person's browser holds a WebSocket to the
//! control plane. The pod's host cannot be connected to, so its agent is asked,
//! through the same queue as requests for logs, to connect here; that
//! connection is then switched from HTTP to a plain stream of frames. This
//! module joins the two and copies bytes between them. The shell itself and
//! its terminal live on the host.
//!
//! A browser cannot send a token along with a WebSocket, so opening is two
//! steps: an ordinary authorised request returns a ticket, and the WebSocket
//! presents the ticket. A ticket works once, for half a minute.
//!
//! Whoever has a shell in a pod can read its secrets, so terminals are for
//! owners only. That one was opened is recorded, with who and where; what was
//! typed is not.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use fyrtal_spec::terminal as wire;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use crate::agent_api::{host, Peer};
use crate::api::{user, ApiError, ApiResult, AppState};

/// A ticket not used within this time is void.
const TICKET_LIFE: Duration = Duration::from_secs(30);
/// The host has this long to connect once the browser has.
const HOST_PATIENCE: Duration = Duration::from_secs(10);
/// A terminal nobody types into for this long is closed: a forgotten tab must
/// not leave a shell open in production for days.
const IDLE: Duration = Duration::from_secs(30 * 60);
/// Terminals open at once, across the installation.
const MAX_OPEN: usize = 32;
/// Terminals open at once per organization.
const MAX_PER_ORG: usize = 8;
/// Write timeout to the host stream so a wedged host cannot stall the task.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

type HostStream = TokioIo<hyper::upgrade::Upgraded>;

enum Stage {
    /// Asked for; the browser has not connected yet.
    Ticket { org: Uuid, host: Uuid, pod: String, issued: Instant },
    /// The browser is connected and waits for the host's side.
    Waiting { host: Uuid, join: oneshot::Sender<HostStream> },
}

#[derive(Default)]
pub struct Terminals {
    stages: Mutex<HashMap<Uuid, Stage>>,
    open: Arc<AtomicUsize>,
    per_org: Arc<Mutex<HashMap<Uuid, usize>>>,
}

impl Terminals {
    fn issue(&self, org: Uuid, host: Uuid, pod: String) -> Option<Uuid> {
        let mut stages = self.stages.lock().ok()?;
        stages.retain(|_, s| !matches!(s, Stage::Ticket { issued, .. } if issued.elapsed() > TICKET_LIFE));
        let pending_tickets = stages.values().filter(|s| matches!(s, Stage::Ticket { .. })).count();
        // Tickets count too, or asking in a loop would get around the limit.
        if self.open.load(Ordering::Relaxed) + pending_tickets >= MAX_OPEN {
            return None;
        }
        let org_tickets = stages
            .values()
            .filter(|s| matches!(s, Stage::Ticket { org: o, .. } if *o == org))
            .count();
        let org_open = self.per_org.lock().ok()?.get(&org).copied().unwrap_or(0);
        if org_open + org_tickets >= MAX_PER_ORG {
            return None;
        }
        let id = Uuid::new_v4();
        stages.insert(id, Stage::Ticket { org, host, pod, issued: Instant::now() });
        Some(id)
    }

    /// Uses a ticket up: returns the host, pod, and an active slot guard atomically.
    fn redeem(&self, id: Uuid) -> Option<(Uuid, String, Open)> {
        let mut stages = self.stages.lock().ok()?;
        match stages.get(&id) {
            Some(Stage::Ticket { .. }) => {}
            _ => return None,
        }
        match stages.remove(&id) {
            Some(Stage::Ticket { org, host, pod, issued }) if issued.elapsed() <= TICKET_LIFE => {
                let guard = Open::new(&self.open, &self.per_org, org);
                Some((host, pod, guard))
            }
            _ => None,
        }
    }

    fn wait_for_host(&self, id: Uuid, host: Uuid) -> Option<oneshot::Receiver<HostStream>> {
        let (join, joined) = oneshot::channel();
        self.stages.lock().ok()?.insert(id, Stage::Waiting { host, join });
        Some(joined)
    }

    /// The browser's end of a terminal, handed over to the host it waits for and to no other.
    fn host_arrives(&self, id: Uuid, from: Uuid) -> Option<oneshot::Sender<HostStream>> {
        let mut stages = self.stages.lock().ok()?;
        match stages.get(&id) {
            Some(Stage::Waiting { host, .. }) if *host == from => {}
            _ => return None,
        }
        match stages.remove(&id) {
            Some(Stage::Waiting { join, .. }) => Some(join),
            _ => None,
        }
    }

    fn forget(&self, id: Uuid) {
        if let Ok(mut stages) = self.stages.lock() {
            stages.remove(&id);
        }
    }
}

/// Counts a terminal as open for as long as it lives.
struct Open {
    total: Arc<AtomicUsize>,
    per_org: Arc<Mutex<HashMap<Uuid, usize>>>,
    org: Uuid,
}

impl Open {
    fn new(total: &Arc<AtomicUsize>, per_org: &Arc<Mutex<HashMap<Uuid, usize>>>, org: Uuid) -> Self {
        total.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut map) = per_org.lock() {
            *map.entry(org).or_default() += 1;
        }
        Open { total: total.clone(), per_org: per_org.clone(), org }
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.total.fetch_sub(1, Ordering::Relaxed);
        if let Ok(mut map) = self.per_org.lock() {
            if let Some(count) = map.get_mut(&self.org) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    map.remove(&self.org);
                }
            }
        }
    }
}

/// First step: an owner asks for a terminal in a pod and gets a ticket for it.
pub async fn open(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, pod)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, crate::api::OWNER).await?;
    let host: Uuid = sqlx::query(
        "SELECT p.host_id FROM pods p JOIN projects pr ON pr.id = p.project_id
         WHERE pr.org_id = $1 AND pr.name = $2 AND p.id = $3 AND p.state <> 'planned'",
    )
    .bind(org)
    .bind(&name)
    .bind(&pod)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("project {name:?} has no running pod {pod:?}")))?
    .get(0);

    let id = state.terminals.issue(org, host, pod.clone()).ok_or_else(|| {
        ApiError::new(StatusCode::TOO_MANY_REQUESTS, format!("too many terminals are open already (limit {MAX_PER_ORG} per organization, {MAX_OPEN} total); close one first"))
    })?;
    let mut tx = state.pool.begin().await?;
    crate::db::audit(&mut tx, Some(actor.token_id), &actor.name, "pod.terminal", &format!("{name}/{pod}"), json!({ "terminal": id }))
        .await?;
    tx.commit().await?;
    Ok(Json(json!({ "terminal": id, "expires_in_secs": TICKET_LIFE.as_secs() })))
}

#[derive(Deserialize)]
pub struct Size {
    #[serde(default)]
    cols: u16,
    #[serde(default)]
    rows: u16,
}

/// Second step: the browser's WebSocket, let in by its ticket.
pub async fn attach(State(state): State<AppState>, Path(id): Path<Uuid>, Query(size): Query<Size>, ws: WebSocketUpgrade) -> Response {
    let Some((host, pod, open)) = state.terminals.redeem(id) else {
        return ApiError::new(StatusCode::NOT_FOUND, "no such terminal; a ticket works once, for half a minute").into_response();
    };
    let size = if size.cols == 0 || size.rows == 0 { wire::DEFAULT_SIZE } else { wire::clamp_size(size.cols, size.rows) };
    ws.max_message_size(wire::MAX_FRAME)
        .on_upgrade(move |socket| serve(state, id, host, pod, size, open, socket))
}

/// The host's side: its agent connects here and the connection stops being HTTP.
pub async fn agent_attach(
    State(state): State<AppState>,
    Extension(peer): Extension<Peer>,
    Path(id): Path<Uuid>,
    request: Request,
) -> ApiResult<Response> {
    let from = host(&state, &peer).await?;
    let join = state
        .terminals
        .host_arrives(id, from)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no terminal is waiting for this host under that id"))?;
    let upgrade = hyper::upgrade::on(request);
    tokio::spawn(async move {
        if let Ok(stream) = upgrade.await {
            let _ = join.send(TokioIo::new(stream));
        }
    });
    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::CONNECTION, "upgrade")
        .header(header::UPGRADE, wire::PROTOCOL)
        .body(Body::empty())
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "cannot switch protocols"))
}

async fn say(socket: &mut WebSocket, message: Value) {
    let _ = socket.send(Message::Text(message.to_string().into())).await;
}

pub async fn write_frame<W: AsyncWrite + Unpin>(to: &mut W, kind: u8, payload: &[u8]) -> std::io::Result<()> {
    to.write_all(&wire::header(kind, payload.len())).await?;
    to.write_all(payload).await?;
    to.flush().await
}

pub async fn read_frame<R: AsyncRead + Unpin>(from: &mut R) -> std::io::Result<(u8, Vec<u8>)> {
    let mut header = [0u8; wire::HEADER];
    from.read_exact(&mut header).await?;
    let (kind, len) = wire::parse_header(header).ok_or_else(|| std::io::Error::other("a frame is too long"))?;
    let mut payload = vec![0u8; len];
    from.read_exact(&mut payload).await?;
    Ok((kind, payload))
}

async fn serve(state: AppState, id: Uuid, host: Uuid, pod: String, size: (u16, u16), _open: Open, mut socket: WebSocket) {
    let Some(joined) = state.terminals.wait_for_host(id, host) else {
        return;
    };
    state.requests.tell(host, json!({ "kind": "terminal", "terminal": id, "pod": pod, "cols": size.0, "rows": size.1 }));
    let stream = match tokio::time::timeout(HOST_PATIENCE, joined).await {
        Ok(Ok(stream)) => stream,
        _ => {
            state.terminals.forget(id);
            say(&mut socket, json!({ "error": "The pod's host did not answer in time; it may be down or cut off from the control plane." })).await;
            return;
        }
    };
    join(stream, &mut socket).await;
    let _ = socket.send(Message::Close(None)).await;
}

/// Copies between the browser and the host until either side is done.
async fn join<S: AsyncRead + AsyncWrite + Send + 'static>(stream: S, socket: &mut WebSocket) {
    let (mut from_host, mut to_host) = tokio::io::split(stream);
    // Frames are read in a task of their own: reading one cannot be abandoned
    // halfway, which waiting for two things at once would do.
    let (frames_in, mut frames) = mpsc::channel::<(u8, Vec<u8>)>(16);
    let reader = tokio::spawn(async move {
        while let Ok(frame) = read_frame(&mut from_host).await {
            if frames_in.send(frame).await.is_err() {
                break;
            }
        }
    });
    let mut typed_at = tokio::time::Instant::now();
    loop {
        tokio::select! {
            frame = frames.recv() => match frame {
                Some((wire::DATA, bytes)) => {
                    if socket.send(Message::Binary(bytes.into())).await.is_err() {
                        break;
                    }
                }
                Some((wire::EXIT, bytes)) => {
                    let how: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                    say(socket, json!({ "exit": how })).await;
                    break;
                }
                Some(_) => {}
                None => {
                    say(socket, json!({ "error": "The connection to the pod's host was lost." })).await;
                    break;
                }
            },
            message = socket.recv() => match message {
                Some(Ok(Message::Binary(bytes))) => {
                    typed_at = tokio::time::Instant::now();
                    if !matches!(tokio::time::timeout(WRITE_TIMEOUT, write_frame(&mut to_host, wire::DATA, &bytes)).await, Ok(Ok(()))) {
                        break;
                    }
                }
                Some(Ok(Message::Text(text))) => {
                    let asked: Value = serde_json::from_str(text.as_str()).unwrap_or(Value::Null);
                    let side = |i: usize| asked["resize"][i].as_u64().map(|n| n.min(u16::MAX as u64) as u16);
                    if let (Some(cols), Some(rows)) = (side(0), side(1)) {
                        if !matches!(tokio::time::timeout(WRITE_TIMEOUT, write_frame(&mut to_host, wire::RESIZE, &wire::resize(cols, rows))).await, Ok(Ok(()))) {
                            break;
                        }
                    }
                }
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                Some(Ok(_)) => {}
            },
            _ = tokio::time::sleep_until(typed_at + IDLE) => {
                say(socket, json!({ "error": "Closed after half an hour without typing." })).await;
                break;
            }
        }
    }
    // Closing the host's side is what tells the agent to end the shell.
    reader.abort();
    let _ = to_host.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ticket_works_once() {
        let terminals = Terminals::default();
        let (org, host) = (Uuid::new_v4(), Uuid::new_v4());
        let id = terminals.issue(org, host, "api-1".into()).unwrap();
        let (got_host, got_pod, _open) = terminals.redeem(id).unwrap();
        assert_eq!((got_host, got_pod), (host, "api-1".to_string()));
        assert!(terminals.redeem(id).is_none());
        assert!(terminals.redeem(Uuid::new_v4()).is_none());
    }

    #[test]
    fn only_the_pods_own_host_may_join() {
        let terminals = Terminals::default();
        let (org, host, other) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let id = terminals.issue(org, host, "api-1".into()).unwrap();
        // Before the browser has connected there is nothing to join.
        assert!(terminals.host_arrives(id, host).is_none());
        let _redeemed = terminals.redeem(id).unwrap();
        let _joined = terminals.wait_for_host(id, host).unwrap();
        assert!(terminals.host_arrives(id, other).is_none(), "another host must not get the terminal");
        assert!(terminals.host_arrives(id, host).is_some());
        assert!(terminals.host_arrives(id, host).is_none(), "and only once");
        // A terminal that waits cannot be opened again as if it were a ticket.
        let _again = terminals.wait_for_host(id, host).unwrap();
        assert!(terminals.redeem(id).is_none());
    }

    #[test]
    fn there_is_a_limit_on_open_terminals() {
        let terminals = Terminals::default();
        let host = Uuid::new_v4();
        let _open: Vec<Open> = (0..MAX_OPEN - 1).map(|_| Open::new(&terminals.open, &terminals.per_org, Uuid::new_v4())).collect();
        let org = Uuid::new_v4();
        assert!(terminals.issue(org, host, "a".into()).is_some());
        assert!(terminals.issue(org, host, "a".into()).is_none(), "tickets count towards the limit");
        drop(_open);
        assert!(terminals.issue(org, host, "a".into()).is_some());
    }

    #[tokio::test]
    async fn frames_cross_a_stream_whole() {
        let (mut a, mut b) = tokio::io::duplex(64);
        let big = vec![7u8; 5000];
        let sent = big.clone();
        let writer = tokio::spawn(async move {
            write_frame(&mut a, wire::DATA, b"ls\n").await.unwrap();
            write_frame(&mut a, wire::DATA, &sent).await.unwrap();
            write_frame(&mut a, wire::RESIZE, &wire::resize(120, 40)).await.unwrap();
        });
        assert_eq!(read_frame(&mut b).await.unwrap(), (wire::DATA, b"ls\n".to_vec()));
        assert_eq!(read_frame(&mut b).await.unwrap(), (wire::DATA, big));
        let (kind, payload) = read_frame(&mut b).await.unwrap();
        assert_eq!((kind, wire::parse_resize(&payload)), (wire::RESIZE, Some((120, 40))));
        writer.await.unwrap();
        // The other side going away mid-frame is an error, not an empty frame.
        assert!(read_frame(&mut b).await.is_err());
    }
}
