//! Questions the control plane asks a host on someone's behalf.
//!
//! Hosts accept no incoming connections, so a question waits here until the
//! host's agent collects it on its next poll; the answer comes back as a
//! separate call and is handed to whoever is waiting. Questions so far: the
//! last lines of a pod's log, and one command to run in a pod. A terminal is
//! asked for through the same queue but answered by a connection of its own.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use tokio::sync::{oneshot, Notify};
use uuid::Uuid;

use crate::agent_api::{host, Peer};
use crate::api::{user, ApiError, ApiResult, AppState, READ};

const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_LOG_LINES: u32 = 5000;
const MAX_PENDING_PER_HOST: usize = 256;

#[derive(Default)]
pub struct Requests {
    /// Questions not yet collected, per host.
    pending: Mutex<HashMap<Uuid, VecDeque<Value>>>,
    /// Who is waiting for the answer to each question, together with the host asked.
    waiting: Mutex<HashMap<Uuid, (Uuid, oneshot::Sender<Value>)>>,
    /// Woken when a question is added.
    added: Notify,
}

struct WaitGuard<'a> {
    requests: &'a Requests,
    host: Uuid,
    id: Uuid,
}

impl Drop for WaitGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut waiting) = self.requests.waiting.lock() {
            waiting.remove(&self.id);
        }
        if let Ok(mut pending) = self.requests.pending.lock() {
            if let Some(queue) = pending.get_mut(&self.host) {
                queue.retain(|q| q["id"] != json!(self.id));
            }
        }
    }
}

impl Requests {
    /// Queues a question for a host and waits for its answer.
    pub async fn ask(&self, host: Uuid, question: Value) -> Option<Value> {
        self.ask_within(host, question, ANSWER_TIMEOUT).await
    }

    pub async fn ask_within(&self, host: Uuid, mut question: Value, patience: Duration) -> Option<Value> {
        let id = Uuid::new_v4();
        question["id"] = json!(id);
        let (tx, rx) = oneshot::channel();
        self.waiting.lock().ok()?.insert(id, (host, tx));
        {
            let mut pending = self.pending.lock().ok()?;
            let queue = pending.entry(host).or_default();
            if queue.len() >= MAX_PENDING_PER_HOST {
                queue.pop_front();
            }
            queue.push_back(question);
        }
        let _guard = WaitGuard { requests: self, host, id };
        self.added.notify_waiters();
        let answer = tokio::time::timeout(patience, rx).await;
        answer.ok()?.ok()
    }

    /// Runs a command on a pod via its host's agent (`control.sock`) and returns the JSON answer.
    pub async fn exec_on_pod(&self, host: Uuid, pod: &str, command: &str, timeout_secs: u64) -> Option<Value> {
        let question = json!({ "kind": "exec", "pod": pod, "command": command, "timeout_secs": timeout_secs });
        self.ask_within(host, question, Duration::from_secs(timeout_secs + 10)).await
    }

    /// Queues something for a host that needs no answer through here.
    pub fn tell(&self, host: Uuid, mut message: Value) {
        message["id"] = json!(Uuid::new_v4());
        if let Ok(mut pending) = self.pending.lock() {
            let queue = pending.entry(host).or_default();
            if queue.len() >= MAX_PENDING_PER_HOST {
                queue.pop_front();
            }
            queue.push_back(message);
        }
        self.added.notify_waiters();
    }

    fn take(&self, host: Uuid) -> Vec<Value> {
        self.pending
            .lock()
            .ok()
            .and_then(|mut p| p.get_mut(&host).map(|q| q.drain(..).collect()))
            .unwrap_or_default()
    }

    fn answer(&self, from_host: Uuid, id: Uuid, answer: Value) -> bool {
        let Ok(mut waiting) = self.waiting.lock() else {
            return false;
        };
        match waiting.get(&id) {
            Some((owner, _)) if *owner == from_host => {}
            _ => return false,
        }
        match waiting.remove(&id) {
            Some((_, tx)) => tx.send(answer).is_ok(),
            None => false,
        }
    }
}

#[derive(Deserialize)]
pub struct LogsQuery {
    #[serde(default = "default_lines")]
    lines: u32,
    #[serde(default)]
    previous: bool,
}

fn default_lines() -> u32 {
    200
}

/// The last lines of a pod's log, fetched from its host on demand.
pub async fn pod_logs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, pod)): Path<(String, String)>,
    Query(q): Query<LogsQuery>,
) -> ApiResult<Json<Value>> {
    let (_, org) = user(&state, &headers, READ).await?;
    // The project and organization in the condition keep one organization out of another's logs.
    // A finished job has no pod any more, but its log stays on the host for an hour.
    let host: Uuid = sqlx::query(
        "SELECT p.host_id FROM pods p JOIN projects pr ON pr.id = p.project_id
         WHERE pr.org_id = $1 AND pr.name = $2 AND p.id = $3
         UNION
         SELECT f.host_id FROM functions f JOIN projects pr ON pr.id = f.project_id
         WHERE pr.org_id = $1 AND pr.name = $2 AND f.id = $3
         UNION
         SELECT j.host_id FROM job_runs j JOIN projects pr ON pr.id = j.project_id
         WHERE pr.org_id = $1 AND pr.name = $2 AND j.pod_id = $3 AND j.host_id IS NOT NULL
         LIMIT 1",
    )
    .bind(org)
    .bind(&name)
    .bind(&pod)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("project {name:?} has no pod {pod:?}")))?
    .get(0);

    let question = json!({ "kind": "logs", "pod": pod, "lines": q.lines.clamp(1, MAX_LOG_LINES), "previous": q.previous });
    match state.requests.ask(host, question).await {
        Some(answer) => Ok(Json(answer)),
        None => Err(ApiError::new(
            StatusCode::GATEWAY_TIMEOUT,
            "the pod's host did not answer in time; it may be down or cut off from the control plane",
        )),
    }
}

#[derive(Deserialize, Default)]
pub struct InvokeFunctionBody {
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub headers: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
}

/// Invokes a serverless Wasm function on demand via its host's `fyrtal-wasm` control socket.
pub async fn invoke_function(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, func)): Path<(String, String)>,
    body: Option<Json<InvokeFunctionBody>>,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, crate::api::WRITE).await?;
    let row = sqlx::query(
        "SELECT f.id, f.host_id
         FROM functions f JOIN projects pr ON pr.id = f.project_id
         WHERE pr.org_id = $1 AND pr.name = $2 AND f.name = $3 AND f.state = 'active'
         ORDER BY f.id LIMIT 1",
    )
    .bind(org)
    .bind(&name)
    .bind(&func)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("project {name:?} has no active function {func:?}")))?;

    let fn_id: String = row.get("id");
    let host: Uuid = row.get("host_id");
    let payload = body.map(|b| b.0).unwrap_or_default();
    let method = payload.method.unwrap_or_else(|| "POST".to_string());
    let path = payload.path.unwrap_or_else(|| "/".to_string());
    let mut req_headers = sanitize_manual_invoke_headers(payload.headers);
    req_headers.insert("x-fyrtal-trigger".into(), "manual".into());
    let question = json!({
        "kind": "invoke_function",
        "function": fn_id,
        "method": method,
        "path": path,
        "headers": req_headers,
        "body": payload.body.unwrap_or_default(),
    });
    let answer = state.requests.ask(host, question).await.ok_or_else(|| {
        ApiError::new(
            StatusCode::GATEWAY_TIMEOUT,
            "the function's host did not answer in time; fyrtal-wasm may not be running on that host",
        )
    })?;
    let mut tx = state.pool.begin().await?;
    crate::db::audit(
        &mut tx,
        Some(actor.token_id),
        &actor.name,
        "function.invoke",
        &format!("{name}/{func}"),
        json!({ "function": fn_id, "status": answer["status"], "ok": answer["ok"], "duration_ms": answer["duration_ms"] }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(answer))
}

/// Drops reserved `x-fyrtal-*` headers (case-insensitively) from manual invoke requests
/// so callers cannot spoof cron triggers or other host-owned metadata headers.
fn sanitize_manual_invoke_headers(
    mut headers: std::collections::BTreeMap<String, String>,
) -> std::collections::BTreeMap<String, String> {
    headers.retain(|k, _| !k.to_ascii_lowercase().starts_with("x-fyrtal-"));
    headers
}

/// A command may run this long inside a pod; the host stops it then.
const COMMAND_SECS: u64 = 30;
const MAX_COMMAND_BYTES: usize = 4096;

/// Runs one command inside a pod's container and returns what it printed.
///
/// This is for scripts: the command runs to its end, without input. People
/// use the terminal instead. Whoever can run commands in a pod can read its
/// secrets from its environment, so this is for owners only, and every command
/// is recorded.
pub async fn pod_exec(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, pod)): Path<(String, String)>,
    command: String,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, crate::api::OWNER).await?;
    let command = command.trim().to_string();
    if command.is_empty() || command.len() > MAX_COMMAND_BYTES || command.contains('\0') {
        return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "the body must be a command of at most 4096 bytes"));
    }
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

    // Recorded before it runs, so a command that takes the host down is still on record.
    let mut tx = state.pool.begin().await?;
    crate::db::audit(&mut tx, Some(actor.token_id), &actor.name, "pod.exec", &format!("{name}/{pod}"), json!({ "command": command })).await?;
    tx.commit().await?;

    let question = json!({ "kind": "exec", "pod": pod, "command": command, "timeout_secs": COMMAND_SECS });
    match state.requests.ask_within(host, question, Duration::from_secs(COMMAND_SECS + 10)).await {
        Some(answer) => Ok(Json(answer)),
        None => Err(ApiError::new(
            StatusCode::GATEWAY_TIMEOUT,
            "the pod's host did not answer in time; it may be down or cut off from the control plane",
        )),
    }
}

/// What one pod used over the last hour.
pub async fn pod_metrics(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, pod)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let (_, org) = user(&state, &headers, READ).await?;
    let project: Uuid = sqlx::query("SELECT id FROM projects WHERE org_id = $1 AND name = $2")
        .bind(org)
        .bind(&name)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no project named {name:?}")))?
        .get(0);
    let samples: Vec<Value> = sqlx::query(
        "SELECT extract(epoch FROM at)::double precision AS at, cpu, memory_mb, in_bps, out_bps, connections
         FROM pod_samples WHERE project_id = $1 AND pod_id = $2 ORDER BY at",
    )
    .bind(project)
    .bind(&pod)
    .fetch_all(&state.pool)
    .await?
    .iter()
    .map(|r| {
        json!({
            "at": r.get::<f64, _>("at"),
            "cpu": r.get::<Option<f64>, _>("cpu"),
            "memory_mb": r.get::<Option<f64>, _>("memory_mb"),
            "in_bps": r.get::<f64, _>("in_bps"),
            "out_bps": r.get::<f64, _>("out_bps"),
            "connections": r.get::<i64, _>("connections"),
        })
    })
    .collect();
    // The pod's own ceilings, to draw the lines against; absent once the pod is gone.
    let limits: Option<Value> = sqlx::query("SELECT spec->'resources' FROM pods WHERE project_id = $1 AND id = $2")
        .bind(project)
        .bind(&pod)
        .fetch_optional(&state.pool)
        .await?
        .map(|r| r.get(0));
    Ok(Json(json!({ "pod": pod, "every_secs": 10, "limits": limits, "samples": samples })))
}

#[derive(Deserialize)]
pub struct WaitQuery {
    #[serde(default)]
    wait: u64,
}

/// Long poll by an agent: the questions waiting for its host.
pub async fn agent_collect(
    State(state): State<AppState>,
    Extension(peer): Extension<Peer>,
    Query(q): Query<WaitQuery>,
) -> ApiResult<Json<Value>> {
    let host = host(&state, &peer).await?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(q.wait.min(30));
    loop {
        // Registered before looking, so a question added in between is not missed.
        let added = state.requests.added.notified();
        let questions = state.requests.take(host);
        if !questions.is_empty() || tokio::time::Instant::now() >= deadline {
            return Ok(Json(json!({ "requests": questions })));
        }
        tokio::select! {
            _ = added => {}
            _ = tokio::time::sleep_until(deadline) => {}
        }
    }
}

/// An agent's answer to one question.
pub async fn agent_answer(
    State(state): State<AppState>,
    Extension(peer): Extension<Peer>,
    Path(id): Path<Uuid>,
    Json(answer): Json<Value>,
) -> ApiResult<Json<Value>> {
    let from = host(&state, &peer).await?;
    Ok(Json(json!({ "delivered": state.requests.answer(from, id, answer) })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn a_question_reaches_its_host_and_the_answer_comes_back() {
        let requests = Arc::new(Requests::default());
        let host = Uuid::new_v4();
        let asking = {
            let r = requests.clone();
            tokio::spawn(async move { r.ask(host, json!({ "kind": "logs" })).await })
        };
        // The host collects the question...
        let question = loop {
            if let Some(q) = requests.take(host).pop() {
                break q;
            }
            tokio::task::yield_now().await;
        };
        assert_eq!(question["kind"], "logs");
        // ...another host sees nothing...
        assert!(requests.take(Uuid::new_v4()).is_empty());
        // ...and its answer reaches the one who asked.
        let id: Uuid = serde_json::from_value(question["id"].clone()).unwrap();
        assert!(!requests.answer(Uuid::new_v4(), id, json!({ "lines": ["spoofed"] })), "another host cannot answer");
        assert!(requests.answer(host, id, json!({ "lines": ["hello"] })));
        assert_eq!(asking.await.unwrap().unwrap()["lines"][0], "hello");
        assert!(!requests.answer(host, id, json!({})), "an answer is delivered once");
    }

    #[tokio::test(start_paused = true)]
    async fn an_unanswered_question_times_out_and_is_withdrawn() {
        let requests = Requests::default();
        let host = Uuid::new_v4();
        assert!(requests.ask(host, json!({ "kind": "logs" })).await.is_none());
        assert!(requests.take(host).is_empty(), "the host must not get a question nobody waits for");
    }

    #[test]
    fn manual_invoke_strips_reserved_fyrtal_headers_case_insensitively() {
        let mut raw = std::collections::BTreeMap::new();
        raw.insert("x-fyrtal-trigger".into(), "cron".into());
        raw.insert("X-Fyrtal-Schedule".into(), "* * * * *".into());
        raw.insert("X-Custom".into(), "ok".into());
        let cleaned = sanitize_manual_invoke_headers(raw);
        assert_eq!(cleaned.len(), 1);
        assert_eq!(cleaned.get("X-Custom").map(String::as_str), Some("ok"));
    }
}
