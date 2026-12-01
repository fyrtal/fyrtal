//! A connection from a person's machine to a port of a pod: `fyrtal proxy`.
//!
//! The same path a terminal takes, for raw bytes instead of a shell. The
//! command line connects here with its token and asks to switch the
//! connection to [`PROTOCOL`]. The pod's host cannot be connected to, so its
//! agent is asked, through the queue it already polls, to connect here as
//! well; it then opens a connection to the pod's port on the host itself. This
//! module joins the two connections and copies bytes until either side ends.
//!
//! So `psql`, TablePlus or a debugger on a laptop reach a database or service
//! that has no public address, the way `kubectl port-forward` does, and
//! nothing new listens anywhere but on the person's own machine. The command
//! line opens one such connection for every connection it accepts locally.
//!
//! Whoever reaches a database reaches its data, so this needs a role that may
//! deploy, in the project's environment. That one was opened is recorded, with
//! who and where; what passes is not.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, StatusCode};
use axum::response::Response;
use axum::Extension;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use serde_json::json;
use sqlx::Row;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::agent_api::{host, Peer};
use crate::api::{user, ApiError, ApiResult, AppState, WRITE};

/// The name both sides give the protocol when the connection is switched to it.
pub const PROTOCOL: &str = "fyrtal-proxy";
/// The host has this long to connect once asked.
const HOST_PATIENCE: Duration = Duration::from_secs(10);
/// A connection nothing passes through for this long is closed.
const IDLE: Duration = Duration::from_secs(60 * 60);
/// Connections open at once, across the installation...
const MAX_OPEN: usize = 256;
/// ...and per organization.
const MAX_PER_ORG: usize = 32;

type Stream = TokioIo<hyper::upgrade::Upgraded>;

struct Waiting {
    host: Uuid,
    join: oneshot::Sender<Stream>,
    asked: Instant,
}

#[derive(Default)]
pub struct Proxies {
    waiting: Mutex<HashMap<Uuid, Waiting>>,
    open: Arc<AtomicUsize>,
    per_org: Arc<Mutex<HashMap<Uuid, usize>>>,
}

/// Counts a connection as open for as long as it lives.
struct Slot {
    total: Arc<AtomicUsize>,
    per_org: Arc<Mutex<HashMap<Uuid, usize>>>,
    org: Uuid,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.total.fetch_sub(1, Ordering::Relaxed);
        if let Ok(mut map) = self.per_org.lock() {
            if let Some(n) = map.get_mut(&self.org) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    map.remove(&self.org);
                }
            }
        }
    }
}

impl Proxies {
    /// A slot for one more connection of `org`, unless that is over a limit.
    fn take_slot(&self, org: Uuid) -> Option<Slot> {
        let mut map = self.per_org.lock().ok()?;
        let of_org = map.get(&org).copied().unwrap_or(0);
        if of_org >= MAX_PER_ORG || self.open.load(Ordering::Relaxed) >= MAX_OPEN {
            return None;
        }
        *map.entry(org).or_default() += 1;
        self.open.fetch_add(1, Ordering::Relaxed);
        Some(Slot { total: self.open.clone(), per_org: self.per_org.clone(), org })
    }

    fn wait_for_host(&self, id: Uuid, host: Uuid) -> Option<oneshot::Receiver<Stream>> {
        let (join, joined) = oneshot::channel();
        let mut waiting = self.waiting.lock().ok()?;
        waiting.retain(|_, w| w.asked.elapsed() < HOST_PATIENCE * 2);
        waiting.insert(id, Waiting { host, join, asked: Instant::now() });
        Some(joined)
    }

    /// The person's end, handed to the host it waits for and to no other.
    fn host_arrives(&self, id: Uuid, from: Uuid) -> Option<oneshot::Sender<Stream>> {
        let mut waiting = self.waiting.lock().ok()?;
        if waiting.get(&id).is_none_or(|w| w.host != from) {
            return None;
        }
        waiting.remove(&id).map(|w| w.join)
    }

    fn forget(&self, id: Uuid) {
        if let Ok(mut waiting) = self.waiting.lock() {
            waiting.remove(&id);
        }
    }
}

#[derive(Deserialize)]
pub struct Asked {
    /// The port of the pod; the service's own port when not given.
    port: Option<u16>,
}

/// The pod a name stands for: that pod, if it is a pod's id, or one healthy pod of the service or database.
async fn pick(state: &AppState, project: Uuid, target: &str) -> ApiResult<(String, Uuid, Option<u16>)> {
    let row = sqlx::query(
        "SELECT p.id, p.host_id, (p.spec->'mesh'->>'app_port')::int AS port
         FROM pods p
         WHERE p.project_id = $1 AND p.state IN ('active', 'starting', 'draining')
           AND (p.id = $2 OR (p.service = $2 AND p.kind <> 'job' AND p.state = 'active'))
         ORDER BY (p.id = $2) DESC, (COALESCE(p.status->>'health', '') = 'healthy') DESC, p.idx
         LIMIT 1",
    )
    .bind(project)
    .bind(target)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no running pod, service or database is named {target:?}")))?;
    Ok((row.get("id"), row.get("host_id"), row.get::<Option<i32>, _>("port").and_then(|p| u16::try_from(p).ok())))
}

/// The person's side: asks for a connection to a pod's port, and once the pod's
/// host has connected too, the connection switches to carrying raw bytes.
pub async fn open(
    State(state): State<AppState>,
    Path((name, target)): Path<(String, String)>,
    Query(asked): Query<Asked>,
    request: Request,
) -> ApiResult<Response> {
    let (actor, org) = user(&state, request.headers(), WRITE).await?;
    let wants = request.headers().get(header::UPGRADE).and_then(|v| v.to_str().ok()).map(str::to_string);
    let row = sqlx::query("SELECT id FROM projects WHERE org_id = $1 AND name = $2")
        .bind(org)
        .bind(&name)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no project named {name:?}")))?;
    let project: Uuid = row.get(0);
    crate::rbac::check_environment(&state, &actor, project, WRITE).await?;
    let (pod, host_id, own_port) = pick(&state, project, &target).await?;
    let port = asked
        .port
        .or(own_port)
        .filter(|p| *p > 0)
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, format!("{target} listens on no port of its own; name one with --port")))?;
    // Without asking to switch, the answer says where a connection would go, and nothing is opened.
    match wants.as_deref() {
        None => {
            let body = json!({ "pod": pod, "port": port }).to_string();
            return Response::builder()
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error"));
        }
        Some(PROTOCOL) => {}
        Some(_) => return Err(ApiError::new(StatusCode::UPGRADE_REQUIRED, format!("ask to switch to {PROTOCOL}; `fyrtal proxy` does"))),
    }
    let slot = state.proxies.take_slot(org).ok_or_else(|| {
        ApiError::new(StatusCode::TOO_MANY_REQUESTS, format!("too many proxied connections are open (limit {MAX_PER_ORG} per organization)"))
    })?;

    let id = Uuid::new_v4();
    let joined = state.proxies.wait_for_host(id, host_id).ok_or_else(|| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))?;
    state.requests.tell(host_id, json!({ "kind": "proxy", "proxy": id, "pod": pod, "port": port }));
    let host_side = match tokio::time::timeout(HOST_PATIENCE, joined).await {
        Ok(Ok(stream)) => stream,
        _ => {
            state.proxies.forget(id);
            return Err(ApiError::new(StatusCode::GATEWAY_TIMEOUT, "the pod's host did not answer in time; it may be down or cut off from the control plane"));
        }
    };
    // Recorded once the connection is real, so a host that is away leaves no trace of one.
    let mut tx = state.pool.begin().await?;
    crate::db::audit(&mut tx, Some(actor.token_id), &actor.name, "pod.proxy", &format!("{name}/{pod}:{port}"), json!({ "proxy": id })).await?;
    tx.commit().await?;

    let upgrade = hyper::upgrade::on(request);
    tokio::spawn(async move {
        let _slot = slot;
        if let Ok(person) = upgrade.await {
            pump(TokioIo::new(person), host_side, IDLE).await;
        }
    });
    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::CONNECTION, "upgrade")
        .header(header::UPGRADE, PROTOCOL)
        .header("x-fyrtal-pod", pod)
        .header("x-fyrtal-port", port)
        .body(Body::empty())
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "cannot switch protocols"))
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
        .proxies
        .host_arrives(id, from)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no connection is waiting for this host under that id"))?;
    let upgrade = hyper::upgrade::on(request);
    tokio::spawn(async move {
        if let Ok(stream) = upgrade.await {
            let _ = join.send(TokioIo::new(stream));
        }
    });
    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::CONNECTION, "upgrade")
        .header(header::UPGRADE, PROTOCOL)
        .body(Body::empty())
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "cannot switch protocols"))
}

/// Copies both ways until both directions have ended, or nothing has passed for `idle`.
/// One side finishing its writing is passed on as such, so a protocol that half-closes works.
pub async fn pump<A, B>(a: A, b: B, idle: Duration)
where
    A: AsyncRead + AsyncWrite + Send + 'static,
    B: AsyncRead + AsyncWrite + Send + 'static,
{
    // Tokio's clock, so a test can let time pass without waiting for it.
    let started = tokio::time::Instant::now();
    let last = Arc::new(AtomicU64::new(0));
    let (ar, aw) = tokio::io::split(a);
    let (br, bw) = tokio::io::split(b);
    let one = tokio::spawn(copy_marking(ar, bw, last.clone(), started));
    let two = tokio::spawn(copy_marking(br, aw, last.clone(), started));
    let stops = [one.abort_handle(), two.abort_handle()];
    let both = async {
        let _ = one.await;
        let _ = two.await;
    };
    tokio::pin!(both);
    loop {
        let quiet_for = started.elapsed().saturating_sub(Duration::from_millis(last.load(Ordering::Relaxed)));
        let Some(left) = idle.checked_sub(quiet_for).filter(|l| !l.is_zero()) else {
            // Dropping a task's handle does not stop it; aborting does, and closes both connections.
            for stop in &stops {
                stop.abort();
            }
            return;
        };
        tokio::select! {
            _ = &mut both => return,
            _ = tokio::time::sleep(left) => {}
        }
    }
}

async fn copy_marking<R, W>(mut from: R, mut to: W, last: Arc<AtomicU64>, started: tokio::time::Instant)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0u8; 32 * 1024];
    loop {
        let n = match from.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        last.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
        if to.write_all(&buffer[..n]).await.is_err() {
            break;
        }
    }
    let _ = to.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_pods_own_host_may_join_and_only_once() {
        let proxies = Proxies::default();
        let (id, host, other) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        assert!(proxies.host_arrives(id, host).is_none(), "nothing waits yet");
        let _joined = proxies.wait_for_host(id, host).unwrap();
        assert!(proxies.host_arrives(id, other).is_none());
        assert!(proxies.host_arrives(id, host).is_some());
        assert!(proxies.host_arrives(id, host).is_none());
    }

    #[test]
    fn there_is_a_limit_per_organization() {
        let proxies = Proxies::default();
        let org = Uuid::new_v4();
        let slots: Vec<Slot> = (0..MAX_PER_ORG).map(|_| proxies.take_slot(org).unwrap()).collect();
        assert!(proxies.take_slot(org).is_none());
        assert!(proxies.take_slot(Uuid::new_v4()).is_some(), "another organization is not held up");
        drop(slots);
        assert!(proxies.take_slot(org).is_some());
    }

    #[tokio::test]
    async fn bytes_pass_both_ways_and_a_half_close_is_passed_on() {
        let (person, person_far) = tokio::io::duplex(1024);
        let (pod, mut pod_far) = tokio::io::duplex(1024);
        tokio::spawn(pump(person_far, pod, Duration::from_secs(5)));
        let (mut person_read, mut person_write) = tokio::io::split(person);
        person_write.write_all(b"SELECT 1;").await.unwrap();
        person_write.shutdown().await.unwrap();
        let mut got = Vec::new();
        pod_far.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"SELECT 1;", "the pod sees the end of the question");
        pod_far.write_all(b"1 row").await.unwrap();
        drop(pod_far);
        let mut answer = Vec::new();
        person_read.read_to_end(&mut answer).await.unwrap();
        assert_eq!(answer, b"1 row");
    }

    #[tokio::test(start_paused = true)]
    async fn a_quiet_connection_is_closed() {
        let (_person, person_far) = tokio::io::duplex(64);
        let (pod, _pod_far) = tokio::io::duplex(64);
        let pumping = tokio::spawn(pump(person_far, pod, Duration::from_secs(60)));
        tokio::time::sleep(Duration::from_secs(61)).await;
        assert!(pumping.is_finished() || tokio::time::timeout(Duration::from_secs(1), pumping).await.is_ok());
    }
}
