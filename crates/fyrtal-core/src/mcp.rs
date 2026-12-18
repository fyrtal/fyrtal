//! Model Context Protocol (MCP) server at `/mcp` and human approval queue for
//! destructive agent changes.
//!
//! Transport: stateless Streamable HTTP (`POST /mcp`, one JSON-RPC 2.0 request
//! per call, answered with plain JSON). Authentication reuses the API's
//! `Authorization: Bearer <token>` tokens, roles, project scopes, environment
//! RBAC caps, and audit log.

use std::time::{Duration, Instant};

use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use fyrtal_spec::app::Application;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::api::{
    apply_spec_inner, deploy_json, project_id, user, Actor, ApiError, ApiResult, AppState, ApplyOptions, DEPLOYS, READ,
    WRITE,
};
use crate::{db, deploy};

pub const PROTOCOL_VERSION: &str = "2025-03-26";
const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
const SPEC_REFERENCE_URI: &str = "fyrtal://spec-reference";

const MAX_LOG_BYTES: usize = 64 * 1024;
const MAX_EXEC_OUTPUT_BYTES: usize = 32 * 1024;
const DEFAULT_WAIT_SECS: u64 = 50;
const MAX_WAIT_SECS: u64 = 50;
const EXEC_TIMEOUT_SECS: u64 = 30;
const MAX_COMMAND_BYTES: usize = 4096;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/mcp", post(handle_mcp).get(method_not_allowed))
        .route("/v1/projects/{name}/approvals", get(list_approvals))
        .route("/v1/projects/{name}/approvals/{id}/approve", post(approve_change))
        .route("/v1/projects/{name}/approvals/{id}/reject", post(reject_change))
}

async fn method_not_allowed() -> Response {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [(header::ALLOW, "POST")],
        Json(json!({ "error": "MCP endpoint accepts POST with JSON-RPC 2.0 requests" })),
    )
        .into_response()
}

// ---------- JSON-RPC 2.0 framing ----------

#[derive(Deserialize)]
struct RpcRequest {
    #[serde(default)]
    jsonrpc: Option<String>,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

fn rpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn rpc_err(id: Value, code: i32, message: impl Into<String>, data: Option<Value>) -> Value {
    let mut err = json!({ "code": code, "message": message.into() });
    if let Some(d) = data {
        err["data"] = d;
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": err,
    })
}

fn tool_ok(data: Value) -> Value {
    let text = serde_json::to_string_pretty(&data).unwrap_or_else(|_| data.to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": data,
        "isError": false,
    })
}

fn tool_err(message: impl Into<String>, extra: Option<Value>) -> Value {
    let msg = message.into();
    let mut payload = json!({ "error": msg });
    if let Some(Value::Object(map)) = extra {
        if let Some(obj) = payload.as_object_mut() {
            for (k, v) in map {
                obj.insert(k, v);
            }
        }
    }
    let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": payload,
        "isError": true,
    })
}

fn api_err_to_tool(err: ApiError) -> Value {
    let problems = err.problems();
    let extra = if problems.is_empty() {
        None
    } else {
        Some(json!({ "problems": problems }))
    };
    tool_err(err.message().to_string(), extra)
}

fn negotiate_protocol(requested: Option<&str>) -> &'static str {
    match requested {
        Some(v) => SUPPORTED_PROTOCOL_VERSIONS.iter().copied().find(|s| *s == v).unwrap_or(PROTOCOL_VERSION),
        None => PROTOCOL_VERSION,
    }
}

async fn handle_mcp(State(state): State<AppState>, headers: HeaderMap, body: String) -> Response {
    let (actor, org) = match user(&state, &headers, READ).await {
        Ok(pair) => pair,
        Err(e) => return e.into_response(),
    };
    let parsed: Value = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::OK,
                Json(rpc_err(Value::Null, -32700, format!("invalid JSON: {e}"), None)),
            )
                .into_response();
        }
    };
    match parsed {
        Value::Array(items) => {
            if items.is_empty() {
                return (StatusCode::OK, Json(rpc_err(Value::Null, -32600, "empty batch", None))).into_response();
            }
            let mut responses = Vec::new();
            for item in items {
                if let Some(resp) = dispatch_one(&state, &actor, org, item).await {
                    responses.push(resp);
                }
            }
            if responses.is_empty() {
                StatusCode::ACCEPTED.into_response()
            } else {
                (StatusCode::OK, Json(Value::Array(responses))).into_response()
            }
        }
        single => match dispatch_one(&state, &actor, org, single).await {
            Some(resp) => (StatusCode::OK, Json(resp)).into_response(),
            None => StatusCode::ACCEPTED.into_response(),
        },
    }
}

async fn dispatch_one(state: &AppState, actor: &Actor, org: Uuid, raw: Value) -> Option<Value> {
    let req: RpcRequest = match serde_json::from_value(raw) {
        Ok(r) => r,
        Err(e) => return Some(rpc_err(Value::Null, -32600, format!("invalid request: {e}"), None)),
    };
    if let Some(v) = req.jsonrpc.as_deref() {
        if v != "2.0" {
            return req.id.map(|id| rpc_err(id, -32600, "jsonrpc must be \"2.0\"", None));
        }
    }
    // Notifications have no id (or use the notifications/ prefix) and receive no JSON-RPC reply.
    if req.id.is_none() || req.method.starts_with("notifications/") {
        return None;
    }
    let id = req.id.unwrap_or(Value::Null);
    let resp = match req.method.as_str() {
        "initialize" => {
            let requested = req.params.get("protocolVersion").and_then(Value::as_str);
            let version = negotiate_protocol(requested);
            rpc_ok(
                id,
                json!({
                    "protocolVersion": version,
                    "capabilities": {
                        "tools": { "listChanged": false },
                        "resources": { "subscribe": false, "listChanged": false },
                    },
                    "serverInfo": {
                        "name": "fyrtal",
                        "version": env!("CARGO_PKG_VERSION"),
                    },
                    "instructions": "Fyrtal manages applications from a single YAML spec per project. Read state with list_projects/get_project/get_spec, preview changes with plan_spec, apply with apply_spec (passing based_on revision), and follow rollouts with wait_for_deploy. Read fyrtal://spec-reference for the full spec schema.",
                }),
            )
        }
        "ping" => rpc_ok(id, json!({})),
        "tools/list" => rpc_ok(id, json!({ "tools": tools_for_actor(&actor.role, actor.agent) })),
        "tools/call" => {
            let Some(name) = req.params.get("name").and_then(Value::as_str) else {
                return Some(rpc_err(id, -32602, "tools/call requires params.name", None));
            };
            let args = req.params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let result = call_tool(state, actor, org, name, &args).await;
            rpc_ok(id, result)
        }
        "resources/list" => rpc_ok(
            id,
            json!({
                "resources": [{
                    "uri": SPEC_REFERENCE_URI,
                    "name": "Fyrtal Application Spec Reference",
                    "description": "Every field, default, validation rule, and a complete example of the fyrtal/v1alpha1 Application spec.",
                    "mimeType": "text/markdown",
                }]
            }),
        ),
        "resources/read" => {
            let uri = req.params.get("uri").and_then(Value::as_str).unwrap_or("");
            if uri != SPEC_REFERENCE_URI {
                rpc_err(id, -32002, format!("unknown resource {uri:?}; available: {SPEC_REFERENCE_URI}"), None)
            } else {
                rpc_ok(
                    id,
                    json!({
                        "contents": [{
                            "uri": SPEC_REFERENCE_URI,
                            "mimeType": "text/markdown",
                            "text": spec_reference(),
                        }]
                    }),
                )
            }
        }
        other => rpc_err(id, -32601, format!("method not found: {other}"), None),
    };
    Some(resp)
}

// ---------- Tool definitions (filtered by role & agent flag) ----------

fn role_rank(role: &str) -> u8 {
    match role {
        "viewer" => 1,
        "developer" => 2,
        "owner" => 3,
        _ => 0,
    }
}

fn tool_def(name: &str, description: &str, schema: Value) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": schema,
    })
}

/// Returns the tools the caller's role is permitted to invoke.
/// Tools the role may not call are omitted from `tools/list`.
pub fn tools_for_actor(role: &str, is_agent: bool) -> Vec<Value> {
    let rank = role_rank(role);
    let mut tools = Vec::new();
    if rank >= 1 {
        tools.push(tool_def(
            "list_projects",
            "List accessible projects with their environment, revision, host, reservation, and estimated monthly cost.",
            json!({ "type": "object", "properties": {}, "additionalProperties": false }),
        ));
        tools.push(tool_def(
            "get_project",
            "Inspect one project: services/databases/jobs, pods (phase, health, restarts, last exit reason), internal connections, public hostnames & certificate status, latest deploy, and any pending approvals.",
            json!({
                "type": "object",
                "properties": { "project": { "type": "string", "description": "Project name" } },
                "required": ["project"],
                "additionalProperties": false
            }),
        ));
        tools.push(tool_def(
            "get_spec",
            "Return the project's current YAML spec text and its revision number (pass revision as based_on to apply_spec).",
            json!({
                "type": "object",
                "properties": { "project": { "type": "string" } },
                "required": ["project"],
                "additionalProperties": false
            }),
        ));
        tools.push(tool_def(
            "get_logs",
            "Fetch recent log lines for one pod, every pod of a service, or a job run. Pod output is returned in a dedicated data field.",
            json!({
                "type": "object",
                "properties": {
                    "project": { "type": "string" },
                    "pod": { "type": "string", "description": "Specific pod id (mutually exclusive with service/job_run_id)" },
                    "service": { "type": "string", "description": "Fetch logs for every pod of this service or database" },
                    "job_run_id": { "type": "integer", "description": "Fetch logs for a specific job run id" },
                    "lines": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 100 },
                    "contains": { "type": "string", "description": "Keep only lines containing this substring (case-sensitive)" },
                    "previous": { "type": "boolean", "default": false, "description": "Read the previous container instance's logs after a crash" }
                },
                "required": ["project"],
                "additionalProperties": false
            }),
        ));
        tools.push(tool_def(
            "get_usage",
            "Without `pod`: every active pod of the project with reserved vs used CPU/memory, percent used, and reserved monthly cost, plus totals. With `pod`: that pod's usage against its limits, traffic per connection, and recent samples.",
            json!({
                "type": "object",
                "properties": {
                    "project": { "type": "string" },
                    "pod": { "type": "string", "description": "Optional. Omit for the whole-project summary." }
                },
                "required": ["project"],
                "additionalProperties": false
            }),
        ));
        tools.push(tool_def(
            "diagnose_project",
            "Run Fyrtal Doctor on a project: returns a 0-100 health score (A-F) and prioritized findings across reliability, OOM/CPU pressure, cost right-sizing savings, backups, secrets hygiene, and TLS certificates.",
            json!({
                "type": "object",
                "properties": {
                    "project": { "type": "string" }
                },
                "required": ["project"],
                "additionalProperties": false
            }),
        ));
        tools.push(tool_def(
            "list_deploys",
            "List recent deploys of a project with reason, state, phase, actor, and duration.",
            json!({
                "type": "object",
                "properties": {
                    "project": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50, "default": 20 }
                },
                "required": ["project"],
                "additionalProperties": false
            }),
        ));
        tools.push(tool_def(
            "get_deploy",
            "Inspect one deploy's steps, events, timings, and failure details (defaults to the latest deploy when deploy_id is omitted).",
            json!({
                "type": "object",
                "properties": {
                    "project": { "type": "string" },
                    "deploy_id": { "type": "integer", "description": "Project-local deploy number; omit for the latest deploy" }
                },
                "required": ["project"],
                "additionalProperties": false
            }),
        ));
        tools.push(tool_def(
            "list_secrets",
            "List secret names and versions configured for a project. Values are write-only and never returned.",
            json!({
                "type": "object",
                "properties": { "project": { "type": "string" } },
                "required": ["project"],
                "additionalProperties": false
            }),
        ));
        tools.push(tool_def(
            "wait_for_deploy",
            "Wait up to 50 seconds for the project's active deploy to finish. On failure returns the failed step and the failing pod's last log lines. Reports waiting_for_approval if an agent change awaits human approval.",
            json!({
                "type": "object",
                "properties": {
                    "project": { "type": "string" },
                    "timeout_seconds": { "type": "integer", "minimum": 1, "maximum": 50, "default": 50 }
                },
                "required": ["project"],
                "additionalProperties": false
            }),
        ));
    }
    if rank >= 2 {
        tools.push(tool_def(
            "plan_spec",
            "Dry-run a candidate YAML spec: returns pods created/removed, jobs, hostnames, monthly cost diff, warnings, and actionable validation errors without changing anything.",
            json!({
                "type": "object",
                "properties": {
                    "project": { "type": "string" },
                    "spec": { "type": "string", "description": "Complete fyrtal/v1alpha1 YAML spec" }
                },
                "required": ["project", "spec"],
                "additionalProperties": false
            }),
        ));
        tools.push(tool_def(
            "apply_spec",
            "Apply a YAML spec and start a rolling deploy. Requires based_on (the revision you read with get_spec, or 0 for a new project). For agent tokens, destructive database/volume changes wait for human approval.",
            json!({
                "type": "object",
                "properties": {
                    "project": { "type": "string" },
                    "spec": { "type": "string" },
                    "based_on": { "type": "integer", "minimum": 0, "description": "Current revision read from get_spec (0 for a brand-new project)" }
                },
                "required": ["project", "spec", "based_on"],
                "additionalProperties": false
            }),
        ));
        tools.push(tool_def(
            "cancel_deploy",
            "Cancel the deploy currently running for a project.",
            json!({
                "type": "object",
                "properties": { "project": { "type": "string" } },
                "required": ["project"],
                "additionalProperties": false
            }),
        ));
        tools.push(tool_def(
            "run_job",
            "Start a job defined in the project's running spec on demand. Returns the run id and pod id to check logs.",
            json!({
                "type": "object",
                "properties": {
                    "project": { "type": "string" },
                    "job": { "type": "string" }
                },
                "required": ["project", "job"],
                "additionalProperties": false
            }),
        ));
        tools.push(tool_def(
            "set_secret",
            "Create or update a project secret value (write-only). If the running spec uses the secret, pods are rolling-replaced.",
            json!({
                "type": "object",
                "properties": {
                    "project": { "type": "string" },
                    "name": { "type": "string", "description": "Secret name matching [A-Za-z_][A-Za-z0-9_]*" },
                    "value": { "type": "string" }
                },
                "required": ["project", "name", "value"],
                "additionalProperties": false
            }),
        ));
    }
    if rank >= 3 && !is_agent {
        tools.push(tool_def(
            "run_command",
            "Run one non-interactive command inside a running pod (owner-only, up to 30 seconds). Output is bounded and returned in a separate data field.",
            json!({
                "type": "object",
                "properties": {
                    "project": { "type": "string" },
                    "pod": { "type": "string" },
                    "command": { "type": "string" }
                },
                "required": ["project", "pod", "command"],
                "additionalProperties": false
            }),
        ));
    }
    tools
}

// ---------- Tool execution ----------

fn req_str<'a>(args: &'a Value, field: &str) -> Result<&'a str, Value> {
    args.get(field)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| tool_err(format!("missing required string argument {field:?}"), None))
}

/// Parses an optional string argument: absent or `null` returns `Ok(None)`,
/// non-string or blank/whitespace-only string returns an error.
fn opt_str<'a>(args: &'a Value, field: &str) -> Result<Option<&'a str>, Value> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Err(tool_err(format!("argument {field:?} must be a non-empty string when provided"), None))
            } else {
                Ok(Some(trimmed))
            }
        }
        Some(_) => Err(tool_err(format!("argument {field:?} must be a string"), None)),
    }
}

fn require_role(actor: &Actor, min_rank: u8, needed_label: &str) -> Result<(), Value> {
    if role_rank(&actor.role) < min_rank {
        return Err(tool_err(
            format!("your token has role {:?}, but this tool requires {needed_label}", actor.role),
            None,
        ));
    }
    Ok(())
}

/// Checks project allow-list + existence + environment RBAC cap.
/// For projects outside an agent token's scope, responds as if the project does not exist.
async fn check_project_access(
    state: &AppState,
    actor: &Actor,
    org: Uuid,
    name: &str,
    needed_role: &str,
) -> Result<Uuid, Value> {
    if !actor.can_access_project(name) {
        return Err(tool_err(format!("no project named {name:?}"), None));
    }
    let pid = match project_id(state, org, name).await {
        Ok(id) => id,
        Err(e) => return Err(api_err_to_tool(e)),
    };
    let caps = crate::rbac::caps(state, actor).await.map_err(api_err_to_tool)?;
    if let Some(env) = crate::rbac::environment_of(state, pid).await.map_err(api_err_to_tool)? {
        crate::rbac::allow(actor, &caps, &env, needed_role).map_err(api_err_to_tool)?;
    }
    Ok(pid)
}

async fn call_tool(state: &AppState, actor: &Actor, org: Uuid, name: &str, args: &Value) -> Value {
    match name {
        "list_projects" => tool_list_projects(state, actor, org).await,
        "get_project" => tool_get_project(state, actor, org, args).await,
        "get_spec" => tool_get_spec(state, actor, org, args).await,
        "get_logs" => tool_get_logs(state, actor, org, args).await,
        "get_usage" => tool_get_usage(state, actor, org, args).await,
        "diagnose_project" => tool_diagnose_project(state, actor, org, args).await,
        "list_deploys" => tool_list_deploys(state, actor, org, args).await,
        "get_deploy" => tool_get_deploy(state, actor, org, args).await,
        "list_secrets" => tool_list_secrets(state, actor, org, args).await,
        "wait_for_deploy" => tool_wait_for_deploy(state, actor, org, args).await,
        "plan_spec" => tool_plan_spec(state, actor, org, args).await,
        "apply_spec" => tool_apply_spec(state, actor, org, args).await,
        "cancel_deploy" => tool_cancel_deploy(state, actor, org, args).await,
        "run_job" => tool_run_job(state, actor, org, args).await,
        "set_secret" => tool_set_secret(state, actor, org, args).await,
        "run_command" => tool_run_command(state, actor, org, args).await,
        other => tool_err(format!("unknown tool {other:?}; call tools/list to see available tools"), None),
    }
}

async fn tool_diagnose_project(state: &AppState, actor: &Actor, org: Uuid, args: &Value) -> Value {
    let project = match req_str(args, "project") {
        Ok(p) => p,
        Err(e) => return e,
    };
    if let Err(e) = check_project_access(state, actor, org, project, "viewer").await {
        return e;
    }
    match crate::doctor::diagnose_project(state, org, project).await {
        Ok(report) => tool_ok(serde_json::to_value(report).unwrap_or(Value::Null)),
        Err(e) => api_err_to_tool(e),
    }
}

async fn tool_list_projects(state: &AppState, actor: &Actor, org: Uuid) -> Value {
    let caps = match crate::rbac::caps(state, actor).await {
        Ok(c) => c,
        Err(e) => return api_err_to_tool(e),
    };
    let rows = match sqlx::query(
        "SELECT p.name, p.revision, p.cpu, p.memory_mb, p.volume_mb, h.name AS host, h.zone,
                (SELECT count(*) FROM pods WHERE project_id = p.id) AS pods,
                (SELECT state FROM deploys WHERE project_id = p.id ORDER BY id DESC LIMIT 1) AS deploy_state,
                (SELECT spec FROM revisions WHERE project_id = p.id AND number = p.revision) AS spec
         FROM projects p LEFT JOIN hosts h ON h.id = p.host_id
         WHERE p.org_id = $1 ORDER BY p.name",
    )
    .bind(org)
    .fetch_all(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return api_err_to_tool(e.into()),
    };
    let projects: Vec<Value> = rows
        .iter()
        .filter_map(|r| {
            let name: String = r.get("name");
            if !actor.can_access_project(&name) {
                return None;
            }
            let environment = r
                .get::<Option<String>, _>("spec")
                .and_then(|s| Application::parse(&s).ok())
                .map(|app| app.spec.environment);
            if environment.as_deref().is_some_and(|e| !crate::rbac::sees(actor, &caps, e)) {
                return None;
            }
            Some(json!({
                "name": name,
                "environment": environment,
                "revision": r.get::<i32, _>("revision"),
                "state": r.get::<Option<String>, _>("deploy_state").unwrap_or_else(|| "idle".to_string()),
                "host": r.get::<Option<String>, _>("host"),
                "zone": r.get::<Option<String>, _>("zone"),
                "pods": r.get::<i64, _>("pods"),
                "reserved": {
                    "cpu": r.get::<f64, _>("cpu"),
                    "memory_mb": r.get::<i64, _>("memory_mb"),
                    "volume_mb": r.get::<i64, _>("volume_mb"),
                },
                "monthly_cost": state.prices.monthly(
                    r.get("cpu"),
                    r.get::<i64, _>("memory_mb") as f64,
                    r.get::<i64, _>("volume_mb") as f64,
                ),
                "currency": crate::cost::CURRENCY,
            }))
        })
        .collect();
    tool_ok(json!({ "projects": projects }))
}

async fn tool_get_project(state: &AppState, actor: &Actor, org: Uuid, args: &Value) -> Value {
    let name = match req_str(args, "project") {
        Ok(s) => s,
        Err(e) => return e,
    };
    let pid = match check_project_access(state, actor, org, name, "viewer").await {
        Ok(id) => id,
        Err(e) => return e,
    };
    let row = match sqlx::query(
        "SELECT p.revision, p.cpu, p.memory_mb, p.volume_mb, h.name AS host, h.zone,
                (SELECT spec FROM revisions WHERE project_id = p.id AND number = p.revision) AS spec
         FROM projects p LEFT JOIN hosts h ON h.id = p.host_id
         WHERE p.id = $1",
    )
    .bind(pid)
    .fetch_one(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return api_err_to_tool(e.into()),
    };
    let spec: Option<String> = row.get("spec");
    let app = spec.as_deref().and_then(|s| Application::parse(s).ok());
    let pod_rows = match sqlx::query(
        "SELECT p.id, p.service, p.kind, p.state, p.revision, p.status, h.name AS host
         FROM pods p JOIN hosts h ON h.id = p.host_id
         WHERE p.project_id = $1 AND p.state <> 'planned'
         ORDER BY p.kind, p.service, p.idx, p.id",
    )
    .bind(pid)
    .fetch_all(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return api_err_to_tool(e.into()),
    };
    let pods: Vec<Value> = pod_rows
        .iter()
        .map(|r| {
            let id: String = r.get("id");
            let status = state
                .live
                .pod(&id)
                .map(|(s, _)| s)
                .or_else(|| r.get::<Option<Value>, _>("status"));
            let field = |k: &str| status.as_ref().and_then(|s| s.get(k)).cloned().unwrap_or(Value::Null);
            json!({
                "id": id,
                "service": r.get::<String, _>("service"),
                "kind": r.get::<String, _>("kind"),
                "state": r.get::<String, _>("state"),
                "host": r.get::<String, _>("host"),
                "revision": r.get::<i32, _>("revision"),
                "phase": if status.is_some() { field("phase") } else { json!("pending") },
                "health": field("health"),
                "restarts": field("restarts"),
                "last_exit_code": field("last_exit_code"),
                "last_exit_reason": field("last_exit_reason"),
                "error": field("error"),
            })
        })
        .collect();
    let hostnames: Vec<Value> = match sqlx::query(
        "SELECT hostname, service, kind, state, issuer, error FROM hostnames WHERE project_id = $1 ORDER BY hostname",
    )
    .bind(pid)
    .fetch_all(&state.pool)
    .await
    {
        Ok(rows) => rows
            .iter()
            .map(|r| {
                json!({
                    "hostname": r.get::<String, _>("hostname"),
                    "service": r.get::<String, _>("service"),
                    "kind": r.get::<String, _>("kind"),
                    "certificate": r.get::<String, _>("state"),
                    "issuer": r.get::<Option<String>, _>("issuer"),
                    "error": r.get::<Option<String>, _>("error"),
                })
            })
            .collect(),
        Err(e) => return api_err_to_tool(e.into()),
    };
    let active_deploy: Option<Value> = match sqlx::query(sqlx::AssertSqlSafe(format!("{DEPLOYS} LIMIT 1")))
        .bind(pid)
        .fetch_optional(&state.pool)
        .await
    {
        Ok(r) => r.as_ref().map(deploy_json),
        Err(e) => return api_err_to_tool(e.into()),
    };
    let approvals = match pending_approvals_for_project(state, pid).await {
        Ok(a) => a,
        Err(e) => return api_err_to_tool(e),
    };
    let mut resources = Vec::new();
    let mut connections = Vec::new();
    if let Some(a) = &app {
        for (sname, svc) in &a.spec.services {
            resources.push(json!({
                "name": sname,
                "kind": "service",
                "image": svc.image,
                "port": svc.port,
                "replicas": svc.replicas,
                "public": svc.public,
            }));
            for (target, port) in svc.uses.ports() {
                connections.push(json!({
                    "from": sname,
                    "to": target,
                    "localhost_port": port,
                }));
            }
        }
        for (dname, db_spec) in &a.spec.databases {
            resources.push(json!({
                "name": dname,
                "kind": "database",
                "engine": db_spec.engine.as_str(),
                "version": db_spec.version(),
                "read_replicas": db_spec.read_replicas,
                "pooler": db_spec.pooler,
            }));
        }
        for (jname, job) in &a.spec.jobs {
            resources.push(json!({
                "name": jname,
                "kind": "job",
                "image": job.image,
                "run": job.run,
                "schedule": job.schedule,
            }));
        }
    }
    tool_ok(json!({
        "project": name,
        "environment": app.as_ref().map(|a| a.spec.environment.as_str()),
        "revision": row.get::<i32, _>("revision"),
        "host": row.get::<Option<String>, _>("host"),
        "zone": row.get::<Option<String>, _>("zone"),
        "resources": resources,
        "pods": pods,
        "connections": connections,
        "hostnames": hostnames,
        "deploy": active_deploy,
        "pending_approvals": approvals,
    }))
}

async fn tool_get_spec(state: &AppState, actor: &Actor, org: Uuid, args: &Value) -> Value {
    let name = match req_str(args, "project") {
        Ok(s) => s,
        Err(e) => return e,
    };
    let pid = match check_project_access(state, actor, org, name, "viewer").await {
        Ok(id) => id,
        Err(e) => return e,
    };
    let row = match sqlx::query(
        "SELECT p.revision, (SELECT spec FROM revisions WHERE project_id = p.id AND number = p.revision) AS spec
         FROM projects p WHERE p.id = $1",
    )
    .bind(pid)
    .fetch_one(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return api_err_to_tool(e.into()),
    };
    tool_ok(json!({
        "project": name,
        "revision": row.get::<i32, _>("revision"),
        "spec": row.get::<Option<String>, _>("spec").unwrap_or_default(),
    }))
}

/// Filters lines by optional substring and bounds total bytes to `max_bytes`.
pub(crate) fn filter_and_bound_lines(raw_lines: &[String], contains: Option<&str>, max_bytes: usize) -> (Vec<String>, bool) {
    let mut kept = Vec::new();
    let mut bytes = 0usize;
    let mut truncated = false;
    for line in raw_lines {
        if let Some(needle) = contains {
            if !line.contains(needle) {
                continue;
            }
        }
        let next = bytes.saturating_add(line.len() + 1);
        if next > max_bytes {
            truncated = true;
            break;
        }
        bytes = next;
        kept.push(line.clone());
    }
    (kept, truncated)
}

/// Truncates a string to at most `max_bytes` on a valid UTF-8 boundary.
pub(crate) fn bound_output(text: &str, max_bytes: usize) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text.to_string(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (text[..end].to_string(), true)
}

async fn fetch_pod_log_lines(state: &AppState, host: Uuid, pod: &str, lines: u32, previous: bool) -> Result<Vec<String>, String> {
    let question = json!({ "kind": "logs", "pod": pod, "lines": lines.clamp(1, 1000), "previous": previous });
    let answer = state
        .requests
        .ask(host, question)
        .await
        .ok_or_else(|| "the pod's host did not answer in time; it may be down or cut off from the control plane".to_string())?;
    let mut out = Vec::new();
    if let Some(arr) = answer.get("lines").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                out.push(s.to_string());
            } else if let Some(line) = item.get("line").and_then(Value::as_str) {
                let ts = item.get("ts").and_then(Value::as_str).unwrap_or("");
                let stream = item.get("stream").and_then(Value::as_str).unwrap_or("");
                if ts.is_empty() {
                    out.push(line.to_string());
                } else {
                    out.push(format!("{ts} [{stream}] {line}"));
                }
            }
        }
    }
    Ok(out)
}

async fn tool_get_logs(state: &AppState, actor: &Actor, org: Uuid, args: &Value) -> Value {
    let name = match req_str(args, "project") {
        Ok(s) => s,
        Err(e) => return e,
    };
    let pid = match check_project_access(state, actor, org, name, "viewer").await {
        Ok(id) => id,
        Err(e) => return e,
    };
    let lines = args
        .get("lines")
        .and_then(Value::as_u64)
        .map(|n| n.clamp(1, 1000) as u32)
        .unwrap_or(100);
    let contains = args.get("contains").and_then(Value::as_str).filter(|s| !s.is_empty());
    let previous = args.get("previous").and_then(Value::as_bool).unwrap_or(false);

    let targets: Vec<(String, Uuid)> = if let Some(pod) = args.get("pod").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        let row = match sqlx::query(
            "SELECT p.id, p.host_id FROM pods p WHERE p.project_id = $1 AND p.id = $2
             UNION
             SELECT j.pod_id, j.host_id FROM job_runs j WHERE j.project_id = $1 AND j.pod_id = $2 AND j.host_id IS NOT NULL
             LIMIT 1",
        )
        .bind(pid)
        .bind(pod)
        .fetch_optional(&state.pool)
        .await
        {
            Ok(r) => r,
            Err(e) => return api_err_to_tool(e.into()),
        };
        match row {
            Some(r) => vec![(r.get("id"), r.get("host_id"))],
            None => return tool_err(format!("project {name:?} has no pod {pod:?}; call get_project to list pods"), None),
        }
    } else if let Some(run_id) = args.get("job_run_id").and_then(Value::as_i64) {
        let row = match sqlx::query("SELECT pod_id, host_id FROM job_runs WHERE project_id = $1 AND id = $2 AND host_id IS NOT NULL")
            .bind(pid)
            .bind(run_id)
            .fetch_optional(&state.pool)
            .await
        {
            Ok(r) => r,
            Err(e) => return api_err_to_tool(e.into()),
        };
        match row {
            Some(r) => vec![(r.get("pod_id"), r.get("host_id"))],
            None => return tool_err(format!("project {name:?} has no job run {run_id}"), None),
        }
    } else if let Some(service) = args.get("service").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        let rows = match sqlx::query(
            "SELECT id, host_id FROM pods WHERE project_id = $1 AND service = $2 AND state <> 'planned' ORDER BY idx, id",
        )
        .bind(pid)
        .bind(service)
        .fetch_all(&state.pool)
        .await
        {
            Ok(r) => r,
            Err(e) => return api_err_to_tool(e.into()),
        };
        if rows.is_empty() {
            return tool_err(format!("project {name:?} has no pods for service {service:?}"), None);
        }
        rows.into_iter().map(|r| (r.get("id"), r.get("host_id"))).collect()
    } else {
        return tool_err("specify one of pod, service, or job_run_id", None);
    };

    let mut per_pod = Vec::new();
    let mut remaining_bytes = MAX_LOG_BYTES;
    let mut any_truncated = false;
    for (pod_id, host_id) in targets {
        match fetch_pod_log_lines(state, host_id, &pod_id, lines, previous).await {
            Ok(raw) => {
                let (filtered, trunc) = filter_and_bound_lines(&raw, contains, remaining_bytes);
                let used: usize = filtered.iter().map(|l| l.len() + 1).sum();
                remaining_bytes = remaining_bytes.saturating_sub(used);
                any_truncated |= trunc;
                per_pod.push(json!({
                    "pod": pod_id,
                    "line_count": filtered.len(),
                    "truncated": trunc,
                    "lines": filtered,
                }));
            }
            Err(msg) => {
                per_pod.push(json!({
                    "pod": pod_id,
                    "error": msg,
                    "lines": [],
                }));
            }
        }
    }
    tool_ok(json!({
        "project": name,
        "truncated": any_truncated,
        "max_bytes": MAX_LOG_BYTES,
        "pods": per_pod,
    }))
}

async fn tool_get_usage(state: &AppState, actor: &Actor, org: Uuid, args: &Value) -> Value {
    let name = match req_str(args, "project") {
        Ok(s) => s,
        Err(e) => return e,
    };
    let pid = match check_project_access(state, actor, org, name, "viewer").await {
        Ok(id) => id,
        Err(e) => return e,
    };
    let pod = match opt_str(args, "pod") {
        Ok(Some(p)) => p,
        Ok(None) => return tool_project_usage(state, name, pid).await,
        Err(e) => return e,
    };
    let row = match sqlx::query(
        "SELECT service, status, spec->'resources' AS resources FROM pods WHERE project_id = $1 AND id = $2",
    )
    .bind(pid)
    .bind(pod)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return tool_err(format!("project {name:?} has no pod {pod:?}"), None),
        Err(e) => return api_err_to_tool(e.into()),
    };
    let status = state
        .live
        .pod(pod)
        .map(|(s, _)| s)
        .or_else(|| row.get::<Option<Value>, _>("status"));
    let samples: Vec<Value> = match sqlx::query(
        "SELECT extract(epoch FROM at)::double precision AS at, cpu, memory_mb, in_bps, out_bps, connections
         FROM pod_samples WHERE project_id = $1 AND pod_id = $2 ORDER BY at DESC LIMIT 30",
    )
    .bind(pid)
    .bind(pod)
    .fetch_all(&state.pool)
    .await
    {
        Ok(rows) => rows
            .into_iter()
            .rev()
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
            .collect(),
        Err(e) => return api_err_to_tool(e.into()),
    };
    tool_ok(json!({
        "project": name,
        "pod": pod,
        "service": row.get::<String, _>("service"),
        "limits": row.get::<Option<Value>, _>("resources"),
        "current": status.as_ref().and_then(|s| s.get("usage")).cloned().unwrap_or(Value::Null),
        "traffic": status.as_ref().and_then(|s| s.get("traffic")).cloned().unwrap_or(Value::Null),
        "recent_samples": samples,
    }))
}

/// Every live pod of a project (including `starting` and `draining` pods during
/// rollouts, excluding one-off jobs and unscheduled `planned` pods) with what it
/// reserves, what it uses now, and what the reservation costs a month.
async fn tool_project_usage(state: &AppState, name: &str, pid: Uuid) -> Value {
    let rows = match sqlx::query(
        "SELECT id, service, state, status, spec->'resources' AS resources
         FROM pods
         WHERE project_id = $1 AND state IN ('active', 'starting', 'draining') AND kind <> 'job'
         ORDER BY service, id",
    )
    .bind(pid)
    .fetch_all(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return api_err_to_tool(e.into()),
    };
    let pct = |used: Option<f64>, limit: Option<f64>| match (used, limit) {
        (Some(u), Some(l)) if l > 0.0 => json!((u / l * 1000.0).round() / 10.0),
        _ => Value::Null,
    };
    let (mut cpu_reserved, mut mem_reserved, mut cpu_used, mut mem_used) = (0.0, 0.0, 0.0, 0.0);
    let pods: Vec<Value> = rows
        .iter()
        .map(|r| {
            let id: String = r.get("id");
            let status = state.live.pod(&id).map(|(s, _)| s).or_else(|| r.get::<Option<Value>, _>("status"));
            let limits = r.get::<Option<Value>, _>("resources");
            let limit_cpu = limits.as_ref().and_then(|l| l.get("cpu")).and_then(Value::as_f64);
            let limit_mem = limits.as_ref().and_then(|l| l.get("memory_mb")).and_then(Value::as_f64);
            let usage = status.as_ref().and_then(|s| s.get("usage"));
            let used_cpu = usage.and_then(|u| u.get("cpu")).and_then(Value::as_f64);
            let used_mem = usage.and_then(|u| u.get("memory_mb")).and_then(Value::as_f64);
            cpu_reserved += limit_cpu.unwrap_or(0.0);
            mem_reserved += limit_mem.unwrap_or(0.0);
            cpu_used += used_cpu.unwrap_or(0.0);
            mem_used += used_mem.unwrap_or(0.0);
            json!({
                "pod": id,
                "service": r.get::<String, _>("service"),
                "state": r.get::<String, _>("state"),
                "cpu": { "reserved": limit_cpu, "used": used_cpu, "used_pct": pct(used_cpu, limit_cpu) },
                "memory_mb": {
                    "reserved": limit_mem, "used": used_mem, "peak": usage.and_then(|u| u.get("memory_peak_mb")),
                    "used_pct": pct(used_mem, limit_mem),
                },
                "cpu_throttled": usage.and_then(|u| u.get("cpu_throttled")),
                "reserved_monthly_cost": state.prices.monthly(limit_cpu.unwrap_or(0.0), limit_mem.unwrap_or(0.0), 0.0),
            })
        })
        .collect();
    tool_ok(json!({
        "project": name,
        "currency": crate::cost::CURRENCY,
        "totals": {
            "cpu": { "reserved": cpu_reserved, "used": cpu_used, "used_pct": pct(Some(cpu_used), Some(cpu_reserved)) },
            "memory_mb": { "reserved": mem_reserved, "used": mem_used, "used_pct": pct(Some(mem_used), Some(mem_reserved)) },
            "reserved_monthly_cost": state.prices.monthly(cpu_reserved, mem_reserved, 0.0),
        },
        "pods": pods,
        "note": "Costs cover CPU and memory reservations only; database volumes are not included.",
    }))
}

async fn tool_list_deploys(state: &AppState, actor: &Actor, org: Uuid, args: &Value) -> Value {
    let name = match req_str(args, "project") {
        Ok(s) => s,
        Err(e) => return e,
    };
    let pid = match check_project_access(state, actor, org, name, "viewer").await {
        Ok(id) => id,
        Err(e) => return e,
    };
    let limit = args.get("limit").and_then(Value::as_i64).unwrap_or(20).clamp(1, 50);
    let rows = match sqlx::query(sqlx::AssertSqlSafe(format!("{DEPLOYS} LIMIT $2")))
        .bind(pid)
        .bind(limit)
        .fetch_all(&state.pool)
        .await
    {
        Ok(r) => r,
        Err(e) => return api_err_to_tool(e.into()),
    };
    let deploys: Vec<Value> = rows
        .iter()
        .map(|r| {
            let started: f64 = r.get("started_at");
            let finished: Option<f64> = r.get("finished_at");
            json!({
                "id": r.get::<i32, _>("number"),
                "revision": r.get::<i32, _>("revision"),
                "reason": r.get::<String, _>("reason"),
                "state": r.get::<String, _>("state"),
                "phase": r.get::<String, _>("phase"),
                "step": r.get::<Option<String>, _>("step"),
                "message": r.get::<Option<String>, _>("message"),
                "by": r.get::<String, _>("created_by"),
                "duration_secs": finished.map(|f| ((f - started).max(0.0) * 10.0).round() / 10.0),
            })
        })
        .collect();
    tool_ok(json!({ "project": name, "deploys": deploys }))
}

async fn tool_get_deploy(state: &AppState, actor: &Actor, org: Uuid, args: &Value) -> Value {
    let name = match req_str(args, "project") {
        Ok(s) => s,
        Err(e) => return e,
    };
    let pid = match check_project_access(state, actor, org, name, "viewer").await {
        Ok(id) => id,
        Err(e) => return e,
    };
    let row = if let Some(number) = args.get("deploy_id").and_then(Value::as_i64) {
        sqlx::query(
            "SELECT number, revision, reason, state, phase, step, message, created_by, events,
                    extract(epoch FROM started_at)::double precision AS started_at,
                    extract(epoch FROM finished_at)::double precision AS finished_at
             FROM deploys WHERE project_id = $1 AND number = $2",
        )
        .bind(pid)
        .bind(number as i32)
        .fetch_optional(&state.pool)
        .await
    } else {
        sqlx::query(sqlx::AssertSqlSafe(format!("{DEPLOYS} LIMIT 1")))
            .bind(pid)
            .fetch_optional(&state.pool)
            .await
    };
    match row {
        Ok(Some(r)) => tool_ok(json!({ "project": name, "deploy": deploy_json(&r) })),
        Ok(None) => tool_err(format!("no matching deploy found for project {name:?}"), None),
        Err(e) => api_err_to_tool(e.into()),
    }
}

async fn tool_list_secrets(state: &AppState, actor: &Actor, org: Uuid, args: &Value) -> Value {
    let name = match req_str(args, "project") {
        Ok(s) => s,
        Err(e) => return e,
    };
    let pid = match check_project_access(state, actor, org, name, "viewer").await {
        Ok(id) => id,
        Err(e) => return e,
    };
    let rows = match sqlx::query(
        "SELECT name, version FROM secrets WHERE project_id = $1 ORDER BY name",
    )
    .bind(pid)
    .fetch_all(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return api_err_to_tool(e.into()),
    };
    let secrets: Vec<Value> = rows
        .iter()
        .map(|r| json!({ "name": r.get::<String, _>("name"), "version": r.get::<i32, _>("version") }))
        .collect();
    tool_ok(json!({ "project": name, "secrets": secrets }))
}

/// Console hash route that opens the project view where the pending approval banner is rendered.
pub(crate) fn approval_url(state: &AppState, project: &str) -> String {
    approval_url_for_host(state.console_hostname.as_deref(), project)
}

fn approval_url_for_host(console_hostname: Option<&str>, project: &str) -> String {
    match console_hostname {
        Some(host) => format!("https://{host}/#/projects/{project}"),
        None => format!("/#/projects/{project}"),
    }
}

/// Returns true only if there is a pending approval created strictly after the
/// latest deploy started (or when no deploy exists), so an older undecided
/// approval never masks a deploy that ran or failed afterward.
fn has_newer_pending_approval(pending: &[Value], deploy_started_at: Option<f64>) -> bool {
    let Some(newest_created) = pending
        .iter()
        .filter_map(|a| a.get("created_at").and_then(Value::as_f64))
        .max_by(|a, b| a.total_cmp(b))
    else {
        return false;
    };
    match deploy_started_at {
        None => true,
        Some(started) => newest_created > started,
    }
}

async fn tool_plan_spec(state: &AppState, actor: &Actor, org: Uuid, args: &Value) -> Value {
    if let Err(e) = require_role(actor, 2, "developer") {
        return e;
    }
    let name = match req_str(args, "project") {
        Ok(s) => s,
        Err(e) => return e,
    };
    if !actor.can_access_project(name) {
        return tool_err(format!("no project named {name:?}"), None);
    }
    let spec = match req_str(args, "spec") {
        Ok(s) => s,
        Err(e) => return e,
    };
    // `apply_spec_inner` enforces per-environment RBAC on both the current and
    // target environments, locks the project, and sets `requires_human_approval`
    // for agent tokens using the locked, fail-closed running spec.
    match apply_spec_inner(state, actor, org, name, spec, true, ApplyOptions::default()).await {
        Ok(plan) => tool_ok(plan),
        Err(e) => api_err_to_tool(e),
    }
}

async fn tool_apply_spec(state: &AppState, actor: &Actor, org: Uuid, args: &Value) -> Value {
    if let Err(e) = require_role(actor, 2, "developer") {
        return e;
    }
    let name = match req_str(args, "project") {
        Ok(s) => s,
        Err(e) => return e,
    };
    if !actor.can_access_project(name) {
        return tool_err(format!("no project named {name:?}"), None);
    }
    let spec = match req_str(args, "spec") {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Some(based_on) = args.get("based_on").and_then(Value::as_i64).and_then(|v| i32::try_from(v).ok()) else {
        return tool_err("apply_spec requires integer argument based_on (read the current revision with get_spec first; use 0 for a new project)", None);
    };

    // Optimistic `based_on`, per-environment RBAC on current + new environments,
    // unsafe-DB hard refusal, and the agent human-approval gate all execute
    // atomically inside `apply_spec_inner` under `deploy::lock_project`.
    let opts = ApplyOptions {
        based_on: Some(based_on),
        approving_id: None,
    };
    match apply_spec_inner(state, actor, org, name, spec, false, opts).await {
        Ok(res) => tool_ok(res),
        Err(e) => api_err_to_tool(e),
    }
}

async fn tool_wait_for_deploy(state: &AppState, actor: &Actor, org: Uuid, args: &Value) -> Value {
    let name = match req_str(args, "project") {
        Ok(s) => s,
        Err(e) => return e,
    };
    let pid = match check_project_access(state, actor, org, name, "viewer").await {
        Ok(id) => id,
        Err(e) => return e,
    };
    let wait_secs = args
        .get("timeout_seconds")
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_WAIT_SECS)
        .clamp(1, MAX_WAIT_SECS);
    let deadline = Instant::now() + Duration::from_secs(wait_secs);

    loop {
        let deploy_row = match sqlx::query(sqlx::AssertSqlSafe(format!("{DEPLOYS} LIMIT 1")))
            .bind(pid)
            .fetch_optional(&state.pool)
            .await
        {
            Ok(r) => r,
            Err(e) => return api_err_to_tool(e.into()),
        };
        let pending_approvals = match pending_approvals_for_project(state, pid).await {
            Ok(a) => a,
            Err(e) => return api_err_to_tool(e),
        };
        let Some(row) = deploy_row else {
            if !pending_approvals.is_empty() {
                return tool_ok(json!({
                    "project": name,
                    "state": "waiting_for_approval",
                    "pending_approvals": pending_approvals,
                }));
            }
            return tool_err(format!("project {name:?} has no deploys yet"), None);
        };
        let state_str: String = row.get("state");
        let started_at: f64 = row.get("started_at");
        if state_str != "running" {
            // Only report waiting_for_approval if an approval was queued *after* this deploy started;
            // never hide a failed/completed deploy behind an older undecided approval.
            if has_newer_pending_approval(&pending_approvals, Some(started_at)) {
                return tool_ok(json!({
                    "project": name,
                    "state": "waiting_for_approval",
                    "pending_approvals": pending_approvals,
                    "last_deploy": deploy_json(&row),
                }));
            }
            let mut result = json!({
                "project": name,
                "state": state_str,
                "deploy": deploy_json(&row),
            });
            if state_str == "failed" {
                if let Some(pod_logs) = failing_pod_logs(state, pid).await {
                    result["failing_pod_logs"] = pod_logs;
                }
            }
            return tool_ok(result);
        }
        if Instant::now() >= deadline {
            return tool_ok(json!({
                "project": name,
                "state": "running",
                "still_running": true,
                "deploy": deploy_json(&row),
                "next_action": "Deploy is still in progress; call wait_for_deploy again.",
            }));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn failing_pod_logs(state: &AppState, pid: Uuid) -> Option<Value> {
    // Prefer the most recently failed job run or unhealthy/restarting pod.
    let job_row = sqlx::query(
        "SELECT pod_id, host_id, job FROM job_runs
         WHERE project_id = $1 AND state = 'failed' AND host_id IS NOT NULL
         ORDER BY id DESC LIMIT 1",
    )
    .bind(pid)
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten();
    if let Some(r) = job_row {
        let pod: String = r.get("pod_id");
        let host: Uuid = r.get("host_id");
        if let Ok(lines) = fetch_pod_log_lines(state, host, &pod, 80, false).await {
            let (bounded, truncated) = filter_and_bound_lines(&lines, None, MAX_LOG_BYTES / 2);
            return Some(json!({
                "pod": pod,
                "job": r.get::<String, _>("job"),
                "truncated": truncated,
                "lines": bounded,
            }));
        }
    }
    let pod_rows = sqlx::query(
        "SELECT id, host_id, service, status FROM pods WHERE project_id = $1 ORDER BY state_at DESC LIMIT 8",
    )
    .bind(pid)
    .fetch_all(&state.pool)
    .await
    .ok()?;
    for r in pod_rows {
        let pod: String = r.get("id");
        let host: Uuid = r.get("host_id");
        let status = state
            .live
            .pod(&pod)
            .map(|(s, _)| s)
            .or_else(|| r.get::<Option<Value>, _>("status"));
        let unhealthy = status.as_ref().is_some_and(|s| {
            s.get("health").and_then(Value::as_str) == Some("unhealthy")
                || s.get("phase").and_then(Value::as_str) == Some("failed")
                || s.get("restarts").and_then(Value::as_u64).unwrap_or(0) > 0
                || s.get("error").and_then(Value::as_str).is_some_and(|e| !e.is_empty())
        });
        if unhealthy {
            if let Ok(lines) = fetch_pod_log_lines(state, host, &pod, 80, false).await {
                let (bounded, truncated) = filter_and_bound_lines(&lines, None, MAX_LOG_BYTES / 2);
                return Some(json!({
                    "pod": pod,
                    "service": r.get::<String, _>("service"),
                    "truncated": truncated,
                    "lines": bounded,
                }));
            }
        }
    }
    None
}

async fn tool_cancel_deploy(state: &AppState, actor: &Actor, org: Uuid, args: &Value) -> Value {
    if let Err(e) = require_role(actor, 2, "developer") {
        return e;
    }
    let name = match req_str(args, "project") {
        Ok(s) => s,
        Err(e) => return e,
    };
    let pid = match check_project_access(state, actor, org, name, "developer").await {
        Ok(id) => id,
        Err(e) => return e,
    };
    let mut tx = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return api_err_to_tool(e.into()),
    };
    if let Err(e) = deploy::lock_project(&mut tx, org, name).await {
        return api_err_to_tool(e.into());
    }
    let Some((id, phase)) = (match deploy::running_deploy(&mut tx, pid).await {
        Ok(d) => d,
        Err(e) => return api_err_to_tool(e.into()),
    }) else {
        return tool_err(format!("project {name:?} has no deploy going on"), None);
    };
    if let Err(e) = crate::rollout::end(&mut tx, state, id, pid, "cancelled", &format!("by {}", actor.name)).await {
        return tool_err(format!("cannot cancel deploy: {e:#}"), None);
    }
    if let Err(e) = db::audit(
        &mut tx,
        Some(actor.token_id),
        &actor.name,
        "deploy.cancel",
        name,
        json!({ "deploy": id, "phase": phase }),
    )
    .await
    {
        return api_err_to_tool(e.into());
    }
    if let Err(e) = tx.commit().await {
        return api_err_to_tool(e.into());
    }
    state.changed.notify_waiters();
    tool_ok(json!({ "project": name, "deploy": id, "cancelled": true }))
}

async fn tool_run_job(state: &AppState, actor: &Actor, org: Uuid, args: &Value) -> Value {
    if let Err(e) = require_role(actor, 2, "developer") {
        return e;
    }
    let name = match req_str(args, "project") {
        Ok(s) => s,
        Err(e) => return e,
    };
    let job = match req_str(args, "job") {
        Ok(s) => s,
        Err(e) => return e,
    };
    let _pid = match check_project_access(state, actor, org, name, "developer").await {
        Ok(id) => id,
        Err(e) => return e,
    };
    let mut tx = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return api_err_to_tool(e.into()),
    };
    if let Err(e) = state.hooks.may_deploy(&mut tx, org).await {
        return api_err_to_tool(e);
    }
    if let Err(e) = deploy::lock_project(&mut tx, org, name).await {
        return api_err_to_tool(e.into());
    }
    if let Err(e) = deploy::lock_placement(&mut tx).await {
        return api_err_to_tool(e.into());
    }
    let row = match sqlx::query("SELECT id, host_id, revision, placement FROM projects WHERE org_id = $1 AND name = $2")
        .bind(org)
        .bind(name)
        .fetch_optional(&mut *tx)
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return tool_err(format!("no project named {name:?}"), None),
        Err(e) => return api_err_to_tool(e.into()),
    };
    let project = deploy::Project::from_row(&row);
    let Some(host) = project.host else {
        return tool_err(format!("project {name:?} is not placed on a host yet"), None);
    };
    let app = match deploy::current_spec(&mut tx, &project).await {
        Ok(Some(text)) => match Application::parse(&text) {
            Ok(a) => a,
            Err(_) => return tool_err(format!("project {name:?} has an unreadable spec"), None),
        },
        Ok(None) => return tool_err(format!("project {name:?} has no spec yet"), None),
        Err(e) => return api_err_to_tool(e.into()),
    };
    let (run_id, pod_id) = match crate::jobs::start_run(&mut tx, &project, host, &app, job, "manual").await {
        Ok(pair) => pair,
        Err(e) => return api_err_to_tool(e),
    };
    if let Err(e) = db::audit(
        &mut tx,
        Some(actor.token_id),
        &actor.name,
        "job.run",
        &format!("{name}/{job}"),
        json!({ "run": run_id, "pod": pod_id }),
    )
    .await
    {
        return api_err_to_tool(e.into());
    }
    if let Err(e) = tx.commit().await {
        return api_err_to_tool(e.into());
    }
    state.changed.notify_waiters();
    state.rollout.notify_one();
    tool_ok(json!({
        "project": name,
        "job": job,
        "run_id": run_id,
        "pod": pod_id,
        "next_action": "Use get_logs with job_run_id or pod to inspect the job output.",
    }))
}

async fn tool_set_secret(state: &AppState, actor: &Actor, org: Uuid, args: &Value) -> Value {
    if let Err(e) = require_role(actor, 2, "developer") {
        return e;
    }
    let name = match req_str(args, "project") {
        Ok(s) => s,
        Err(e) => return e,
    };
    if !actor.can_access_project(name) {
        return tool_err(format!("no project named {name:?}"), None);
    }
    let secret = match req_str(args, "name") {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Some(value) = args.get("value").and_then(Value::as_str) else {
        return tool_err("missing required string argument \"value\"", None);
    };
    // Fail-closed per-environment RBAC check before mutating secrets.
    let caps = match crate::rbac::caps(state, actor).await {
        Ok(c) => c,
        Err(e) => return api_err_to_tool(e),
    };
    let existing_pid: Option<Uuid> = match sqlx::query("SELECT id FROM projects WHERE org_id = $1 AND name = $2")
        .bind(org)
        .bind(name)
        .fetch_optional(&state.pool)
        .await
    {
        Ok(row) => row.map(|r| r.get(0)),
        Err(e) => return api_err_to_tool(e.into()),
    };
    let env = if let Some(pid) = existing_pid {
        match crate::rbac::environment_of(state, pid).await {
            Ok(Some(env)) => env,
            Ok(None) => "production".to_string(),
            Err(e) => return api_err_to_tool(e),
        }
    } else {
        "production".to_string()
    };
    if let Err(e) = crate::rbac::allow(actor, &caps, &env, "developer") {
        return api_err_to_tool(e);
    }
    match crate::secrets_api::store(state, actor, org, name, &[(secret.to_string(), value.to_string())]).await {
        Ok(res) => tool_ok(res),
        Err(e) => api_err_to_tool(e),
    }
}

async fn tool_run_command(state: &AppState, actor: &Actor, org: Uuid, args: &Value) -> Value {
    if actor.agent {
        return tool_err("run_command is not available to agent tokens; it requires a human owner token", None);
    }
    if let Err(e) = require_role(actor, 3, "owner") {
        return e;
    }
    let name = match req_str(args, "project") {
        Ok(s) => s,
        Err(e) => return e,
    };
    let pod = match req_str(args, "pod") {
        Ok(s) => s,
        Err(e) => return e,
    };
    let command = match req_str(args, "command") {
        Ok(s) => s,
        Err(e) => return e,
    };
    if command.len() > MAX_COMMAND_BYTES || command.contains('\0') {
        return tool_err(format!("command must be at most {MAX_COMMAND_BYTES} bytes with no NUL bytes"), None);
    }
    let pid = match check_project_access(state, actor, org, name, "owner").await {
        Ok(id) => id,
        Err(e) => return e,
    };
    let host: Uuid = match sqlx::query(
        "SELECT host_id FROM pods WHERE project_id = $1 AND id = $2 AND state <> 'planned'",
    )
    .bind(pid)
    .bind(pod)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(Some(r)) => r.get(0),
        Ok(None) => return tool_err(format!("project {name:?} has no running pod {pod:?}"), None),
        Err(e) => return api_err_to_tool(e.into()),
    };
    let mut tx = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => return api_err_to_tool(e.into()),
    };
    if let Err(e) = db::audit(
        &mut tx,
        Some(actor.token_id),
        &actor.name,
        "pod.exec",
        &format!("{name}/{pod}"),
        json!({ "command": command, "via": "mcp" }),
    )
    .await
    {
        return api_err_to_tool(e.into());
    }
    if let Err(e) = tx.commit().await {
        return api_err_to_tool(e.into());
    }
    match state.requests.exec_on_pod(host, pod, command, EXEC_TIMEOUT_SECS).await {
        Some(answer) => {
            let raw_out = answer.get("output").and_then(Value::as_str).unwrap_or("");
            let (output, truncated) = bound_output(raw_out, MAX_EXEC_OUTPUT_BYTES);
            tool_ok(json!({
                "project": name,
                "pod": pod,
                "exit_code": answer.get("exit_code").cloned().unwrap_or(Value::Null),
                "timed_out": answer.get("timed_out").and_then(Value::as_bool).unwrap_or(false),
                "truncated": truncated,
                "max_bytes": MAX_EXEC_OUTPUT_BYTES,
                "output": output,
            }))
        }
        None => tool_err("the pod's host did not answer in time; it may be down or cut off from the control plane", None),
    }
}

// ---------- Human approval REST endpoints ----------

pub(crate) async fn pending_approvals_for_project(state: &AppState, pid: Uuid) -> ApiResult<Vec<Value>> {
    let rows = sqlx::query(
        "SELECT id, based_on, reasons, plan, requested_by, state, decided_by, deploy_id,
                extract(epoch FROM created_at)::double precision AS created_at,
                extract(epoch FROM decided_at)::double precision AS decided_at
         FROM pending_approvals
         WHERE project_id = $1 AND state = 'pending'
         ORDER BY created_at DESC LIMIT 20",
    )
    .bind(pid)
    .fetch_all(&state.pool)
    .await?;
    Ok(rows.iter().map(approval_json).collect())
}

fn approval_json(r: &sqlx::postgres::PgRow) -> Value {
    json!({
        "id": r.get::<Uuid, _>("id"),
        "based_on": r.get::<i32, _>("based_on"),
        "reasons": r.get::<Value, _>("reasons"),
        "plan": r.get::<Value, _>("plan"),
        "requested_by": r.get::<String, _>("requested_by"),
        "state": r.get::<String, _>("state"),
        "decided_by": r.get::<Option<String>, _>("decided_by"),
        "deploy_id": r.get::<Option<i32>, _>("deploy_id"),
        "created_at": r.get::<f64, _>("created_at"),
        "decided_at": r.get::<Option<f64>, _>("decided_at"),
    })
}

async fn list_approvals(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult<Json<Value>> {
    let (_, org) = user(&state, &headers, READ).await?;
    let pid = project_id(&state, org, &name).await?;
    let rows = sqlx::query(
        "SELECT id, based_on, reasons, plan, requested_by, state, decided_by, deploy_id,
                extract(epoch FROM created_at)::double precision AS created_at,
                extract(epoch FROM decided_at)::double precision AS decided_at
         FROM pending_approvals
         WHERE project_id = $1
         ORDER BY created_at DESC LIMIT 30",
    )
    .bind(pid)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(json!({
        "project": name,
        "approvals": rows.iter().map(approval_json).collect::<Vec<_>>(),
    })))
}

async fn approve_change(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, id)): Path<(String, Uuid)>,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, WRITE).await?;
    if actor.agent {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "an agent token cannot approve destructive changes; a human must approve"));
    }
    let pid = project_id(&state, org, &name).await?;
    let row = sqlx::query(
        "SELECT spec, based_on, state, requested_by FROM pending_approvals WHERE id = $1 AND project_id = $2",
    )
    .bind(id)
    .bind(pid)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such pending approval"))?;
    let state_str: String = row.get("state");
    if state_str != "pending" {
        return Err(ApiError::new(StatusCode::CONFLICT, format!("approval is already {state_str}")));
    }
    let spec: String = row.get("spec");
    let based_on: i32 = row.get("based_on");
    let requested_by: String = row.get("requested_by");
    // Enforce `based_on` atomically inside `apply_spec_inner` so approving a stale
    // approval can never silently revert revisions shipped after it was queued.
    let opts = ApplyOptions {
        based_on: Some(based_on),
        approving_id: Some(id),
    };
    let applied = match apply_spec_inner(&state, &actor, org, &name, &spec, false, opts).await {
        Ok(res) => res,
        Err(e) if e.status() == StatusCode::CONFLICT && e.message().starts_with("The spec is at revision ") => {
            let _ = sqlx::query(
                "UPDATE pending_approvals
                 SET state = 'superseded', decided_by = $2, decided_at = now()
                 WHERE id = $1 AND state = 'pending'",
            )
            .bind(id)
            .bind(&actor.name)
            .execute(&state.pool)
            .await;
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                format!(
                    "This approval was based on revision {based_on}, which is no longer current ({}). It has been marked superseded.",
                    e.message()
                ),
            ));
        }
        Err(e) => return Err(e),
    };
    let deploy_id = applied.get("deploy").and_then(Value::as_i64).map(|n| n as i32);
    let mut tx = state.pool.begin().await?;
    sqlx::query(
        "UPDATE pending_approvals
         SET state = 'approved', decided_by = $2, decided_at = now(), deploy_id = $3
         WHERE id = $1 AND state = 'pending'",
    )
    .bind(id)
    .bind(&actor.name)
    .bind(deploy_id)
    .execute(&mut *tx)
    .await?;
    db::audit(
        &mut tx,
        Some(actor.token_id),
        &actor.name,
        "approval.approve",
        &name,
        json!({ "approval_id": id, "requested_by": requested_by, "deploy": deploy_id }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "approved": true, "approval_id": id, "result": applied })))
}

async fn reject_change(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, id)): Path<(String, Uuid)>,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, WRITE).await?;
    if actor.agent {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "an agent token cannot decide approvals; a human must approve or reject"));
    }
    let pid = project_id(&state, org, &name).await?;
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query(
        "UPDATE pending_approvals
         SET state = 'rejected', decided_by = $3, decided_at = now()
         WHERE id = $1 AND project_id = $2 AND state = 'pending'
         RETURNING requested_by",
    )
    .bind(id)
    .bind(pid)
    .bind(&actor.name)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no pending approval with that id"))?;
    db::audit(
        &mut tx,
        Some(actor.token_id),
        &actor.name,
        "approval.reject",
        &name,
        json!({ "approval_id": id, "requested_by": row.get::<String, _>("requested_by") }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "rejected": true, "approval_id": id })))
}

// ---------- Spec reference resource (`fyrtal://spec-reference`) ----------

pub fn spec_reference() -> String {
    format!(
        r#"# Fyrtal Application Spec Reference (`fyrtal/v1alpha1`)

A project is described by one YAML document. Every change goes through `plan_spec` and `apply_spec`.

## Top-level structure

```yaml
apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: <project-name>          # lowercase alphanumeric + hyphens, must match project name
spec:
  zone: fsn1                    # required placement zone name
  environment: production       # default: production (e.g. staging, preview-1)
  arch: amd64                   # optional: amd64 | arm64
  secrets: [SECRET_KEY]         # secret names injected as env vars (set via set_secret before apply)
  services: {{ ... }}
  databases: {{ ... }}
  jobs: {{ ... }}
  buckets: {{ ... }}
  logs:
    loki: <service-name>          # optional: forward all pod logs to a Loki service in this project
    victoriaLogs: <service-name>  # or to a VictoriaLogs service in this project (or url + format: loki|victorialogs|otlp|json)
```

## `spec.services.<name>`

| Field | Type / Default | Meaning |
|---|---|---|
| `image` | string (required) | OCI image reference (pulled, never built) |
| `port` | integer (optional) | Listening port inside the container |
| `protocol` | `http` (default) \| `h2c` | Upstream protocol between supervisor and container |
| `replicas` | integer (default `1`, `0` pauses) | Running pod count (0..=16) |
| `public` | boolean (default `false`) | Expose over HTTPS via `fyrtal-edge` (HTTP/1.1, HTTP/2, HTTP/3) |
| `domains` | list of strings | Custom HTTPS domains (automatic Let's Encrypt) |
| `routes` | list of `{{ path, service }}` | Path-prefix routing to other services in the same project |
| `uses` | list of targets | Internal mTLS dependencies (`api`, `db`, `db:read`, `cache`, `bucket`). Reached on `localhost:<port>`; connection env vars (`DATABASE_URL`, `REDIS_URL`, `<NAME>_URL`) are injected automatically |
| `command` / `args` | list of strings | Override image entrypoint / arguments |
| `env` | map of string -> string | Non-secret environment variables |
| `files` | map of path -> string | Mounted config files inside the container |
| `volume` | `{{ mount, size }}` | Persistent btrfs volume (e.g. `size: 5Gi`) |
| `resources` | `{{ cpu, memory }}` | CPU cores & RAM (defaults: `{cpu}` vCPU, `{mem}` MB) |
| `health` | `{{ path, command, graceSeconds, intervalSeconds }}` | Readiness/liveness check used by rolling deploys |
| `metrics` | `{{ path, port }}` | Prometheus scrape target over mTLS |

## `spec.databases.<name>`

| Field | Type / Default | Meaning |
|---|---|---|
| `engine` | `postgres` \| `redis` \| `sqlite` | Database engine. `sqlite` runs libSQL's server: pods that use it get `<NAME>_URL` (HTTP) and `<NAME>_AUTH_TOKEN`, and need a libSQL client; no `readReplicas`, `backup`, `pooler`, `extensions` or `config` |
| `version` | string | Engine major/minor version (e.g. `"17"`, `"7"`) |
| `storage` | string (e.g. `10Gi`) | Persistent btrfs volume quota |
| `resources` | `{{ cpu, memory }}` | CPU & RAM reservation (Postgres auto-tunes `shared_buffers`, `work_mem`, etc.) |
| `readReplicas` | integer (default `0`) | Streaming read replicas (`uses: [<name>:read]`) |
| `pooler` | `transaction` \| `session` | Built-in PgBouncer connection pooler (Postgres only) |
| `extensions` | list (`pgvector`, `postgis`) | Curated Postgres extension images + auto-enabled extensions |
| `config` | map of string -> string | Engine parameter overrides (e.g. `max_connections`) |
| `backup` | `{{ bucket, schedule, retentionDays, pointInTime }}` | Encrypted S3 backups + optional Postgres PITR |

## `spec.jobs.<name>`

| Field | Type / Default | Meaning |
|---|---|---|
| `image` | string (required) | OCI image |
| `command` | list of strings | Command to run |
| `run` | `manual` (default) \| `beforeDeploy` | `beforeDeploy` runs before replacing services; failure aborts deploy |
| `schedule` | cron expression | Run on a UTC cron schedule |
| `timeoutSeconds` | integer (default `{job_timeout}`) | Maximum runtime |
| `uses` | list of targets | Databases/services reachable over mTLS during the job |

## Rules enforced by `plan_spec` & `apply_spec`

1. `metadata.name` must match the project name.
2. Every secret listed in `spec.secrets` must already have a value (set with `set_secret`).
3. PostgreSQL major version changes and engine swaps in place are refused (add a new database instead).
4. `apply_spec` requires `based_on` matching the current revision to prevent overwriting concurrent edits.
5. For agent tokens (`fya_...`), removing a database, removing a service volume, or changing a database version/engine requires human approval in the console.

## Complete example

```yaml
apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: shop
spec:
  zone: fsn1
  environment: production
  secrets: [APP_SECRET]
  services:
    web:
      image: ghcr.io/example/shop-web:1.4.2
      port: 8080
      replicas: 2
      public: true
      uses: [db]
      health:
        path: /healthz
    worker:
      image: ghcr.io/example/shop-worker:1.4.2
      replicas: 1
      uses: [db]
  jobs:
    migrate:
      image: ghcr.io/example/shop-web:1.4.2
      command: ["./migrate"]
      run: beforeDeploy
      uses: [db]
  databases:
    db:
      engine: postgres
      version: "17"
      storage: 10Gi
      pooler: transaction
      readReplicas: 1
```
"#,
        cpu = fyrtal_spec::app::MIN_CPU,
        mem = fyrtal_spec::app::MIN_MEMORY_MB,
        job_timeout = fyrtal_spec::app::DEFAULT_JOB_TIMEOUT_SECS,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool_names(role: &str, is_agent: bool) -> Vec<String> {
        tools_for_actor(role, is_agent)
            .into_iter()
            .filter_map(|t| t["name"].as_str().map(str::to_string))
            .collect()
    }

    #[test]
    fn tools_list_respects_role_and_agent_flag() {
        let viewer = tool_names("viewer", false);
        assert!(viewer.iter().any(|n| n == "list_projects"));
        assert!(viewer.iter().any(|n| n == "wait_for_deploy"));
        assert!(!viewer.iter().any(|n| n == "plan_spec"));
        assert!(!viewer.iter().any(|n| n == "apply_spec"));
        assert!(!viewer.iter().any(|n| n == "run_command"));

        let dev = tool_names("developer", false);
        assert!(dev.iter().any(|n| n == "plan_spec"));
        assert!(dev.iter().any(|n| n == "apply_spec"));
        assert!(dev.iter().any(|n| n == "set_secret"));
        assert!(!dev.iter().any(|n| n == "run_command"));

        let owner = tool_names("owner", false);
        assert!(owner.iter().any(|n| n == "run_command"));

        // An agent token never receives run_command even if role were owner.
        let agent_owner = tool_names("owner", true);
        assert!(!agent_owner.iter().any(|n| n == "run_command"));
    }

    #[test]
    fn protocol_negotiation_prefers_client_supported_version() {
        assert_eq!(negotiate_protocol(Some("2025-03-26")), "2025-03-26");
        assert_eq!(negotiate_protocol(Some("2024-11-05")), "2024-11-05");
        assert_eq!(negotiate_protocol(Some("2099-01-01")), PROTOCOL_VERSION);
        assert_eq!(negotiate_protocol(None), PROTOCOL_VERSION);
    }

    #[test]
    fn filter_and_bound_lines_filters_and_truncates() {
        let lines = vec![
            "INFO boot".to_string(),
            "ERROR disk full".to_string(),
            "ERROR retry failed".to_string(),
        ];
        let (kept, trunc) = filter_and_bound_lines(&lines, Some("ERROR"), 20);
        assert_eq!(kept, vec!["ERROR disk full".to_string()]);
        assert!(trunc);
    }

    #[test]
    fn bound_output_respects_utf8_boundaries() {
        let s = "hello 🚀 world";
        let (out, trunc) = bound_output(s, 8);
        assert!(trunc);
        assert_eq!(out, "hello ");
    }

    #[test]
    fn spec_reference_contains_core_sections_and_example() {
        let doc = spec_reference();
        assert!(doc.contains("fyrtal/v1alpha1"));
        assert!(doc.contains("spec.services"));
        assert!(doc.contains("spec.databases"));
        assert!(doc.contains("readReplicas"));
        assert!(doc.contains("pooler"));
        assert!(doc.contains("beforeDeploy"));
        // Verify the complete example in fyrtal://spec-reference parses cleanly as a real Application spec.
        let example = doc.rsplit("```yaml\n").next().unwrap().split("\n```").next().unwrap();
        Application::parse(example).expect("spec reference example must be valid fyrtal/v1alpha1 YAML");
    }

    #[test]
    fn approval_url_matches_console_hash_router() {
        assert_eq!(approval_url_for_host(None, "shop"), "/#/projects/shop");
        assert_eq!(
            approval_url_for_host(Some("console.example.com"), "shop"),
            "https://console.example.com/#/projects/shop"
        );
    }

    #[test]
    fn older_pending_approval_never_masks_newer_deploy() {
        let old = vec![json!({ "id": "a", "created_at": 1000.0 })];
        assert!(has_newer_pending_approval(&old, None));
        assert!(!has_newer_pending_approval(&old, Some(1005.0)));
        assert!(!has_newer_pending_approval(&old, Some(1000.0)));
        assert!(has_newer_pending_approval(&old, Some(995.0)));
        assert!(!has_newer_pending_approval(&[], None));
    }

    #[test]
    fn opt_str_validates_and_trims_optional_pod() {
        assert_eq!(opt_str(&json!({}), "pod").unwrap(), None);
        assert_eq!(opt_str(&json!({ "pod": null }), "pod").unwrap(), None);
        assert_eq!(opt_str(&json!({ "pod": "  web-1  " }), "pod").unwrap(), Some("web-1"));
        assert!(opt_str(&json!({ "pod": "" }), "pod").is_err());
        assert!(opt_str(&json!({ "pod": "   " }), "pod").is_err());
        assert!(opt_str(&json!({ "pod": 123 }), "pod").is_err());
        assert!(opt_str(&json!({ "pod": true }), "pod").is_err());
    }
}
