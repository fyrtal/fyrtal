//! The API for agents, served on its own listener.
//!
//! Every connection here is TLS, and the host is recognised by the certificate
//! it presents: there are no agent tokens. The one exception is registration,
//! where a host has no certificate yet and shows the enrollment secret instead.
//!
//! Private keys are never sent in either direction. A host generates its keys
//! itself and sends signing requests; this side only signs.

use std::collections::BTreeMap;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::api::{bearer, ca_context, same, ApiError, ApiResult, AppState};
use crate::{db, schedule};

/// How long host and service certificates are valid. Agents renew daily, so a
/// host keeps working for most of a week without the control plane.
const CERTIFICATE_VALID_FOR: Duration = Duration::from_secs(7 * 24 * 3600);

/// Who is on the other end of the connection, from its client certificate.
#[derive(Clone, Default)]
pub struct Peer {
    pub host: Option<Uuid>,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/agent/register", post(register))
        .route("/v1/agent/renew", post(renew))
        .route("/v1/agent/desired", get(desired))
        .route("/v1/agent/status", post(status))
        .route("/v1/agent/pods/{id}/certificate", post(pod_certificate))
        .route("/v1/agent/functions/{id}/certificate", post(function_certificate))
        .route("/v1/agent/requests", get(crate::requests::agent_collect))
        .route("/v1/agent/requests/{id}", post(crate::requests::agent_answer))
        .route("/v1/agent/terminals/{id}", get(crate::terminal::agent_attach))
        .route("/v1/agent/proxies/{id}", get(crate::proxy::agent_attach))
        .with_state(state)
}

/// The calling host. Its certificate must be valid and the host must still be known.
pub(crate) async fn host(state: &AppState, peer: &Peer) -> ApiResult<Uuid> {
    let id = peer
        .host
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "this needs a host certificate"))?;
    // A certificate outlives a host that was removed; the database has the last word.
    sqlx::query("SELECT 1 FROM hosts WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "this host is not registered"))?;
    Ok(id)
}

fn internal(what: &str, e: anyhow::Error) -> ApiError {
    eprintln!("fyrtal-control: {what}: {e:#}");
    ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

fn host_label(host: Uuid) -> String {
    fyrtal_pki::host_identity(&host.simple().to_string())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterBody {
    name: String,
    zone: String,
    arch: String,
    #[serde(default = "default_host_role")]
    role: String,
    #[serde(default)]
    labels: BTreeMap<String, String>,
    cpu_threads: i32,
    memory_mb: i64,
    #[serde(default)]
    volume_mb: i64,
    #[serde(default)]
    pod_prefix: String,
    #[serde(default)]
    agent_version: String,
    #[serde(default)]
    wasm: bool,
    /// Request to certify the key the host just generated.
    csr_pem: String,
}

fn default_host_role() -> String {
    "compute".to_string()
}

async fn register(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: String,
) -> ApiResult<Json<Value>> {
    // The secret is checked before the body is even parsed: a caller without it
    // learns nothing about what a valid request looks like.
    if !same(bearer(&headers)?, &state.enroll_token) {
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "wrong enrollment token"));
    }
    let bad = |m: String| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, m);
    let body: RegisterBody = serde_json::from_str(&body).map_err(|e| bad(format!("unreadable registration: {e}")))?;
    let arch: fyrtal_spec::app::Arch = body.arch.parse().map_err(bad)?;
    if !matches!(body.role.as_str(), "compute" | "edge") {
        return Err(bad("role must be 'compute' or 'edge'".to_string()));
    }
    if body.role == "compute" {
        schedule::parse_prefix(&body.pod_prefix).map_err(bad)?;
        if body.cpu_threads < 1 || body.memory_mb < 256 || body.volume_mb < 0 {
            return Err(bad("compute hosts require cpu_threads >= 1, memory_mb >= 256 and non-negative volume_mb".to_string()));
        }
    } else if body.cpu_threads < 0 || body.memory_mb < 0 || body.volume_mb < 0 {
        return Err(bad("edge host capacities must be non-negative".to_string()));
    }
    if body.name.is_empty() || body.zone.is_empty() {
        return Err(bad("name and zone are required".to_string()));
    }
    if body.labels.len() > 32
        || body
            .labels
            .iter()
            .any(|(k, v)| k.is_empty() || k.len() > 40 || v.len() > 64)
    {
        return Err(bad("labels may have at most 32 entries with non-empty keys (<=40 chars) and values <=64 chars".to_string()));
    }

    let mut tx = state.pool.begin().await?;
    // Refuse hijacking an actively connected host or mutating immutable topology while pods/volumes exist.
    if let Some(existing) = sqlx::query(
        "SELECT id, zone, arch, role, pod_prefix,
                COALESCE(last_seen_at > now() - interval '60 seconds', false) AS active,
                EXISTS (SELECT 1 FROM pods WHERE host_id = hosts.id)
                  OR EXISTS (SELECT 1 FROM volumes WHERE host_id = hosts.id) AS in_use
         FROM hosts WHERE name = $1 FOR UPDATE",
    )
    .bind(&body.name)
    .fetch_optional(&mut *tx)
    .await?
    {
        if existing.get::<bool, _>("active") {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                format!("a host named {:?} is currently active; pick a distinct host name", body.name),
            ));
        }
        let topology_changed = existing.get::<String, _>("zone") != body.zone
            || existing.get::<String, _>("arch") != arch.as_str()
            || existing.get::<String, _>("role") != body.role
            || existing.get::<String, _>("pod_prefix") != body.pod_prefix;
        if existing.get::<bool, _>("in_use") && topology_changed {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                format!("host {:?} has existing pods or volumes and cannot change zone, arch, role, or pod_prefix", body.name),
            ));
        }
    }
    let host: Uuid = sqlx::query(
        "INSERT INTO hosts (id, name, zone, arch, role, labels, cpu_threads, memory_mb, volume_mb, pod_prefix, agent_version, wasm, last_seen_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, now())
         ON CONFLICT (name) DO UPDATE SET
            zone = EXCLUDED.zone, arch = EXCLUDED.arch, role = EXCLUDED.role, labels = EXCLUDED.labels,
            cpu_threads = EXCLUDED.cpu_threads, memory_mb = EXCLUDED.memory_mb, volume_mb = EXCLUDED.volume_mb,
            pod_prefix = EXCLUDED.pod_prefix, agent_version = EXCLUDED.agent_version, wasm = EXCLUDED.wasm, last_seen_at = now()
         RETURNING id",
    )
    .bind(Uuid::new_v4())
    .bind(&body.name)
    .bind(&body.zone)
    .bind(arch.as_str())
    .bind(&body.role)
    .bind(json!(body.labels))
    .bind(body.cpu_threads)
    .bind(body.memory_mb)
    .bind(body.volume_mb)
    .bind(&body.pod_prefix)
    .bind(&body.agent_version)
    .bind(body.wasm)
    .fetch_one(&mut *tx)
    .await?
    .get(0);

    let signed = fyrtal_pki::sign_csr(&state.platform, &host_label(host), &body.csr_pem, CERTIFICATE_VALID_FOR)
        .map_err(|e| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, format!("signing request refused: {e}")))?;
    db::audit(
        &mut tx,
        None,
        "enrollment",
        "host.register",
        &body.name,
        json!({ "zone": body.zone, "arch": arch.as_str(), "cpu_threads": body.cpu_threads, "memory_mb": body.memory_mb }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "host_id": host, "cert_pem": signed.cert_pem, "not_after": signed.not_after })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CsrBody {
    csr_pem: String,
}

/// A fresh certificate for the calling host, for a key it generated just now.
async fn renew(
    State(state): State<AppState>,
    Extension(peer): Extension<Peer>,
    Json(body): Json<CsrBody>,
) -> ApiResult<Json<Value>> {
    let host = host(&state, &peer).await?;
    let signed = fyrtal_pki::sign_csr(&state.platform, &host_label(host), &body.csr_pem, CERTIFICATE_VALID_FOR)
        .map_err(|e| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, format!("signing request refused: {e}")))?;
    Ok(Json(json!({ "cert_pem": signed.cert_pem, "not_after": signed.not_after })))
}

#[derive(Deserialize)]
struct DesiredQuery {
    /// The generation the agent already has; -1 for none.
    #[serde(default = "minus_one")]
    generation: i64,
    /// The generation of the edges' routing table the agent has; -1 for none.
    #[serde(default = "minus_one")]
    edge: i64,
    /// Seconds to wait for a change before answering "unchanged".
    #[serde(default)]
    wait: u64,
}

fn minus_one() -> i64 {
    -1
}

/// Long poll: answers as soon as the host's pods differ from what the agent has.
async fn desired(
    State(state): State<AppState>,
    Extension(peer): Extension<Peer>,
    Query(q): Query<DesiredQuery>,
) -> ApiResult<Json<Value>> {
    let host = host(&state, &peer).await?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(q.wait.min(30));
    loop {
        // Register before querying so a notification arriving mid-query is never missed.
        let changed = state.changed.notified();
        // Only a read: that the host is alive is recorded by its reports, every few seconds.
        let row = sqlx::query(
            "SELECT generation, (SELECT value::bigint FROM platform WHERE key = 'edge_generation') AS edge
             FROM hosts WHERE id = $1",
        )
        .bind(host)
        .fetch_one(&state.pool)
        .await?;
        let (generation, edge): (i64, i64) = (row.get("generation"), row.get::<Option<i64>, _>("edge").unwrap_or(0));
        let (pods_changed, edge_changed) = (generation != q.generation, edge != q.edge);
        if pods_changed || edge_changed {
            // Each half is sent only when it changed: a new route does not make
            // a host take in all of its pods again, and the other way round.
            let mut answer = if pods_changed {
                wanted(&state, host, generation).await?
            } else {
                json!({ "generation": generation, "changed": false })
            };
            if edge_changed {
                answer["edge_generation"] = json!(edge);
                answer["edge"] = crate::public::edge_table(&state).await?;
            }
            return Ok(Json(answer));
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(Json(json!({ "generation": generation, "changed": false })));
        }
        // Wake on a change made by this process; re-check every second for
        // changes made by another control-plane process.
        tokio::select! {
            _ = changed => {}
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
    }
}

/// Everything a host should hold at this generation: its pods, what each pod
/// needs to start and to find its dependencies, the host's volumes, and the
/// table its edge routes public connections by.
async fn wanted(state: &AppState, host: Uuid, generation: i64) -> ApiResult<Value> {
    // Planned and replaced pods are not meant to run on the host.
    let rows = sqlx::query(
        "SELECT project_id, service, spec, derived FROM pods WHERE host_id = $1 AND state NOT IN ('planned', 'replaced') ORDER BY id",
    )
    .bind(host)
    .fetch_all(&state.pool)
    .await?;
    let fn_rows = sqlx::query(
        "SELECT project_id, name, spec, derived, state FROM functions WHERE host_id = $1 AND state IN ('active', 'starting') ORDER BY id",
    )
    .bind(host)
    .fetch_all(&state.pool)
    .await?;
    let projects: Vec<Uuid> = {
        let mut ids: Vec<Uuid> = rows
            .iter()
            .map(|r| r.get("project_id"))
            .chain(fn_rows.iter().map(|r| r.get("project_id")))
            .collect();
        ids.sort();
        ids.dedup();
        ids
    };

    // Who serves each service: pods that are in use, wherever they run. While a
    // project moves between hosts its services are briefly on two of them.
    let serving = serving(state, "p.project_id = ANY($1)", &projects, fyrtal_spec::pod::MESH_PORT).await?;

    let metrics = metrics_of(state, &projects).await?;
    let logs_to = logs_of(state, &projects).await?;
    let callers = callers_of(state, &projects).await?;

    let mut pods: Vec<Value> = Vec::new();
    let mut endpoints = serde_json::Map::new();
    let mut access = serde_json::Map::new();
    let mut scrape = serde_json::Map::new();
    let mut logs = serde_json::Map::new();
    let mut secrets = serde_json::Map::new();
    let mut registry = serde_json::Map::new();
    let mut public = serde_json::Map::new();
    // Opened once per project, and only for projects with pods on this host.
    let mut opened: BTreeMap<Uuid, ProjectSecrets> = BTreeMap::new();
    // A service's public certificates are the same for all of its pods.
    let mut certificates: BTreeMap<(Uuid, String), Vec<Value>> = BTreeMap::new();
    for r in &rows {
        let spec: Value = r.get("spec");
        let project: Uuid = r.get("project_id");
        let service: String = r.get("service");
        let Some(id) = spec.get("id").and_then(Value::as_str).map(str::to_string) else {
            continue;
        };
        if let std::collections::btree_map::Entry::Vacant(slot) = opened.entry(project) {
            slot.insert(open_secrets(state, project).await?);
        }
        let values = &opened[&project];

        let names: Vec<&str> = spec
            .get("secrets")
            .and_then(Value::as_array)
            .map(|names| names.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        if !names.is_empty() {
            let derived: BTreeMap<String, fyrtal_spec::app::Derived> =
                serde_json::from_value(r.get("derived")).unwrap_or_default();
            // A secret that is missing is simply left out; the pod's
            // supervisor refuses to start without it.
            let of_pod: serde_json::Map<String, Value> = names
                .iter()
                .filter_map(|name| {
                    let value = match derived.get(*name) {
                        Some(how) => values.derive(how),
                        None => values.set.get(*name).cloned(),
                    };
                    value.map(|v| (name.to_string(), json!(v)))
                })
                .collect();
            secrets.insert(id.clone(), Value::Object(of_pod));
        }

        // Credentials only for the registry this pod's image comes from.
        let image = spec.get("image").and_then(Value::as_str).unwrap_or_default();
        let server = fyrtal_spec::pod::image_registry(image);
        if let Some((username, password)) = values.registries.get(server) {
            registry.insert(id.clone(), json!({ "server": server, "username": username, "password": password }));
        }

        let uses = spec.pointer("/mesh/uses").and_then(Value::as_array).cloned().unwrap_or_default();
        let routes = spec.pointer("/mesh/routes").and_then(Value::as_array).cloned().unwrap_or_default();
        let mut of_pod: serde_json::Map<String, Value> = uses
            .iter()
            .filter_map(|u| u.get("name").and_then(Value::as_str))
            .map(|name| {
                let addrs = serving.get(&(project, name.to_string())).cloned().unwrap_or_default();
                (name.to_string(), json!(addrs))
            })
            .collect();
        for route in &routes {
            if let Some(target) = route.get("service").and_then(Value::as_str) {
                of_pod.entry(target.to_string()).or_insert_with(|| {
                    let addrs = serving.get(&(project, target.to_string())).cloned().unwrap_or_default();
                    json!(addrs)
                });
            }
        }
        endpoints.insert(id.clone(), Value::Object(of_pod));

        // Logs: where this pod's lines are sent besides the host's disk. Every pod gets an
        // answer, an empty one included, so taking the setting out of a spec stops the sending.
        logs.insert(
            id.clone(),
            match logs_to.get(&project) {
                Some(to) => {
                    let labels = json!({ "project": to.project, "environment": to.environment, "service": service, "pod": id });
                    match &to.dest {
                        LogDest::Internal { service: target, identity, kind } => {
                            let sink = json!({
                                "service": target,
                                "identity": identity,
                                "addresses": serving.get(&(project, target.clone())).cloned().unwrap_or_default(),
                                "labels": labels,
                            });
                            let mut obj = serde_json::Map::new();
                            obj.insert((*kind).to_string(), sink);
                            Value::Object(obj)
                        }
                        LogDest::External { url, format, token_secret, token_header } => {
                            let token = token_secret.as_deref().and_then(|name| values.set.get(name)).cloned();
                            json!({ "external": {
                                "url": url,
                                "format": format,
                                "token": token,
                                "token_header": token_header,
                                "labels": labels,
                            } })
                        }
                    }
                }
                None => json!({}),
            },
        );

        let identity = spec.pointer("/mesh/identity").and_then(Value::as_str).unwrap_or_default();

        // Access: who may open connections to this pod. Only the pods that declare it in
        // `uses` or route to it, and every pod of the project when it takes the project's logs.
        if !identity.is_empty() {
            let of_project = callers.get(&project);
            let takes_logs = logs_to.get(&project).is_some_and(|to| match &to.dest {
                LogDest::Internal { identity: target_id, .. } => target_id == identity,
                LogDest::External { .. } => false,
            });
            let allowed: Vec<&String> = match of_project {
                Some(c) if takes_logs => c.everyone.iter().collect(),
                Some(c) => c.of.get(identity).into_iter().flatten().collect(),
                None => Vec::new(),
            };
            access.insert(id.clone(), json!({ "callers": allowed }));
        }

        // Metrics: a pod that collects them learns whom to ask, a pod that serves them whom to let in.
        let collects = spec.pointer("/mesh/scrapes") == Some(&json!(true));
        let serves = spec.pointer("/mesh/metrics").is_some_and(|m| !m.is_null());
        if collects || serves {
            let of_project = metrics.get(&project);
            let same_scope = |other: &str| scope_of(other) == scope_of(identity);
            let targets: Vec<&Value> = of_project
                .iter()
                .flat_map(|m| m.targets.iter())
                .filter(|t| collects && same_scope(t["identity"].as_str().unwrap_or_default()))
                .collect();
            let scrapers: Vec<&String> = of_project.iter().flat_map(|m| m.scrapers.iter()).filter(|s| serves && same_scope(s)).collect();
            scrape.insert(id.clone(), json!({ "targets": targets, "scrapers": scrapers }));
        }

        if spec.pointer("/mesh/public") == Some(&json!(true)) {
            let key = (project, service.clone());
            if !certificates.contains_key(&key) {
                certificates.insert(key.clone(), crate::public::certificates(state, project, &service).await?);
            }
            if !certificates[&key].is_empty() {
                public.insert(id.clone(), json!(certificates[&key]));
            }
        }
        pods.push(spec);
    }

    // Serverless Wasm functions running on this host's fyrtal-wasm daemon.
    let mut functions: Vec<Value> = Vec::new();
    let mut standby_functions: Vec<String> = Vec::new();
    for r in &fn_rows {
        let spec: Value = r.get("spec");
        let project: Uuid = r.get("project_id");
        let name: String = r.get("name");
        let Some(id) = spec.get("id").and_then(Value::as_str).map(str::to_string) else {
            continue;
        };
        if let std::collections::btree_map::Entry::Vacant(slot) = opened.entry(project) {
            slot.insert(open_secrets(state, project).await?);
        }
        let values = &opened[&project];

        let names: Vec<&str> = spec
            .get("secrets")
            .and_then(Value::as_array)
            .map(|names| names.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        if !names.is_empty() {
            let derived: BTreeMap<String, fyrtal_spec::app::Derived> =
                serde_json::from_value(r.get("derived")).unwrap_or_default();
            let of_fn: serde_json::Map<String, Value> = names
                .iter()
                .filter_map(|s| {
                    let value = match derived.get(*s) {
                        Some(how) => values.derive(how),
                        None => values.set.get(*s).cloned(),
                    };
                    value.map(|v| (s.to_string(), json!(v)))
                })
                .collect();
            secrets.insert(id.clone(), Value::Object(of_fn));
        }

        let image = spec.get("image").and_then(Value::as_str).unwrap_or_default();
        let server = fyrtal_spec::pod::image_registry(image);
        if let Some((username, password)) = values.registries.get(server) {
            registry.insert(id.clone(), json!({ "server": server, "username": username, "password": password }));
        }

        let uses = spec.get("uses").and_then(Value::as_array).cloned().unwrap_or_default();
        let routes = spec.get("routes").and_then(Value::as_array).cloned().unwrap_or_default();
        let mut of_fn: serde_json::Map<String, Value> = uses
            .iter()
            .filter_map(|u| u.get("name").and_then(Value::as_str))
            .map(|dep| {
                let addrs = serving.get(&(project, dep.to_string())).cloned().unwrap_or_default();
                (dep.to_string(), json!(addrs))
            })
            .collect();
        for route in &routes {
            if let Some(target) = route.get("service").and_then(Value::as_str) {
                of_fn.entry(target.to_string()).or_insert_with(|| {
                    let addrs = serving.get(&(project, target.to_string())).cloned().unwrap_or_default();
                    json!(addrs)
                });
            }
        }
        endpoints.insert(id.clone(), Value::Object(of_fn));

        let identity = spec.get("identity").and_then(Value::as_str).unwrap_or_default();
        if !identity.is_empty() {
            let of_project = callers.get(&project);
            let allowed: Vec<&String> = match of_project {
                Some(c) => c.of.get(identity).into_iter().flatten().collect(),
                None => Vec::new(),
            };
            access.insert(id.clone(), json!({ "callers": allowed }));
        }

        if spec.get("public") == Some(&json!(true)) {
            let key = (project, name.clone());
            if !certificates.contains_key(&key) {
                certificates.insert(key.clone(), crate::public::certificates(state, project, &name).await?);
            }
            if !certificates[&key].is_empty() {
                public.insert(id.clone(), json!(certificates[&key]));
            }
        }
        if r.get::<String, _>("state") == "starting" {
            standby_functions.push(id);
        }
        functions.push(spec);
    }

    let volumes: Vec<Value> = sqlx::query(
        "SELECT id, size_mb, uid, gid, restore_id, restore_snapshot_ms FROM volumes WHERE host_id = $1 AND state = 'attached' ORDER BY id",
    )
    .bind(host)
    .fetch_all(&state.pool)
    .await?
    .iter()
    .map(|r| {
        let restore = r
            .get::<Option<i64>, _>("restore_snapshot_ms")
            .filter(|_| r.get::<i64, _>("restore_id") > 0)
            .map(|snapshot| json!({ "id": r.get::<i64, _>("restore_id"), "snapshot_ms": snapshot }));
        json!({
            "id": r.get::<String, _>("id"),
            "size_mb": r.get::<i64, _>("size_mb"),
            "uid": r.get::<Option<i32>, _>("uid"),
            "gid": r.get::<Option<i32>, _>("gid"),
            "restore": restore,
        })
    })
    .collect();
    Ok(json!({
        "generation": generation,
        "changed": true,
        "pods": pods,
        "functions": functions,
        "standby_functions": standby_functions,
        "endpoints": endpoints,
        "access": access,
        "scrape": scrape,
        "logs": logs,
        "secrets": secrets,
        "registry": registry,
        "public": public,
        "volumes": volumes,
    }))
}

/// The addresses that serve each service, on `port`.
///
/// Only pods that are in use count, and of those the healthy ones on a host
/// that is not down. Whether a host is down is a recorded state and not a
/// question of the time, so that both ways it changes are told to every host
/// (see `watch`): a list made while a host was silent is made again when it is back. When none
/// of a service's pods is healthy, all of them are listed: a caller that is
/// refused learns more than one that has nowhere to go.
pub(crate) async fn serving(
    state: &AppState,
    condition: &str,
    projects: &[Uuid],
    port: u16,
) -> ApiResult<BTreeMap<(Uuid, String), Vec<String>>> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT project_id, service, service_address, healthy FROM (
             SELECT p.project_id, p.service, p.service_address,
                    (COALESCE(p.status->>'health', '') = 'healthy'
                     AND h.down_since IS NULL) AS healthy,
                    p.id AS sort_id
             FROM pods p JOIN hosts h ON h.id = p.host_id
             WHERE p.state = 'active' AND p.kind <> 'job' AND p.service_address IS NOT NULL AND {condition}
             UNION ALL
             SELECT p.project_id, p.name AS service, p.service_address,
                    -- A degraded function is loaded and serving; what it reports is a problem
                    -- with one of its certificates.
                    (COALESCE(p.status->>'health', 'healthy') IN ('healthy', 'degraded')
                     AND h.down_since IS NULL) AS healthy,
                    p.id AS sort_id
             FROM functions p JOIN hosts h ON h.id = p.host_id
             WHERE p.state = 'active' AND p.service_address IS NOT NULL AND {condition}
         ) s
         ORDER BY s.sort_id"
    )))
    .bind(projects)
    .fetch_all(&state.pool)
    .await?;
    let mut all: BTreeMap<(Uuid, String), Vec<(String, bool)>> = BTreeMap::new();
    for r in &rows {
        all.entry((r.get("project_id"), r.get("service")))
            .or_default()
            .push((format!("[{}]:{port}", r.get::<String, _>("service_address")), r.get("healthy")));
    }
    Ok(all
        .into_iter()
        .map(|(key, pods)| {
            let any_healthy = pods.iter().any(|(_, healthy)| *healthy);
            let addrs = pods.into_iter().filter(|(_, healthy)| *healthy || !any_healthy).map(|(a, _)| a).collect();
            (key, addrs)
        })
        .collect())
}

enum LogDest {
    Internal {
        service: String,
        identity: String,
        kind: &'static str,
    },
    External {
        url: String,
        format: String,
        token_secret: Option<String>,
        token_header: Option<String>,
    },
}

/// Where a project's logs go.
struct ProjectLogs {
    dest: LogDest,
    project: String,
    environment: String,
}

/// Which of the projects named send their logs on, read from the spec each has now.
async fn logs_of(state: &AppState, projects: &[Uuid]) -> ApiResult<BTreeMap<Uuid, ProjectLogs>> {
    let rows = sqlx::query(
        "SELECT p.id, r.spec FROM projects p JOIN revisions r ON r.project_id = p.id AND r.number = p.revision
         WHERE p.id = ANY($1) AND r.spec LIKE '%logs%'",
    )
    .bind(projects)
    .fetch_all(&state.pool)
    .await?;
    let mut all = BTreeMap::new();
    for r in &rows {
        let project: Uuid = r.get("id");
        // A spec that was stored has parsed before.
        let Ok(app) = fyrtal_spec::app::Application::parse(&r.get::<String, _>("spec")) else { continue };
        let Some(to) = &app.spec.logs else { continue };
        let dest = if let Some(loki) = &to.loki {
            LogDest::Internal {
                service: loki.clone(),
                identity: fyrtal_pki::service_identity(&project.simple().to_string(), &app.spec.environment, loki),
                kind: "loki",
            }
        } else if let Some(vlogs) = &to.victoria_logs {
            LogDest::Internal {
                service: vlogs.clone(),
                identity: fyrtal_pki::service_identity(&project.simple().to_string(), &app.spec.environment, vlogs),
                kind: "victoria_logs",
            }
        } else if let Some(url) = &to.url {
            LogDest::External {
                url: url.clone(),
                format: to.format.unwrap_or_default().as_str().to_string(),
                token_secret: to.token_secret.clone(),
                token_header: to.token_header.clone(),
            }
        } else {
            continue;
        };
        all.insert(
            project,
            ProjectLogs {
                dest,
                project: app.name().to_string(),
                environment: app.spec.environment.clone(),
            },
        );
    }
    Ok(all)
}

/// Who may call whom in one project, as the pods that exist say.
#[derive(Default)]
struct ProjectCallers {
    /// Callee identity to the identities of the pods that declare it in `uses` or route to it.
    of: BTreeMap<String, std::collections::BTreeSet<String>>,
    /// Every identity of the project's pods: the callers of the service that takes the logs.
    everyone: std::collections::BTreeSet<String>,
}

/// The edges each pod's spec declares, read from every pod that exists or is about to,
/// on any host. Planned pods count, so that a callee lets a new caller in before
/// that caller starts; every change to a project's pods raises the generation of the
/// project's hosts, so the lists follow.
async fn callers_of(state: &AppState, projects: &[Uuid]) -> ApiResult<BTreeMap<Uuid, ProjectCallers>> {
    let rows = sqlx::query(
        "SELECT project_id, spec->'mesh' AS mesh FROM pods
         WHERE project_id = ANY($1) AND state <> 'replaced' AND spec->'mesh' IS NOT NULL",
    )
    .bind(projects)
    .fetch_all(&state.pool)
    .await?;
    let mut all: BTreeMap<Uuid, ProjectCallers> = BTreeMap::new();
    for r in &rows {
        let mesh: Value = r.get("mesh");
        add_callers(all.entry(r.get("project_id")).or_default(), &mesh);
    }
    let fn_rows = sqlx::query(
        "SELECT project_id, spec FROM functions WHERE project_id = ANY($1) AND state <> 'replaced'",
    )
    .bind(projects)
    .fetch_all(&state.pool)
    .await?;
    for r in &fn_rows {
        let spec: Value = r.get("spec");
        add_callers(all.entry(r.get("project_id")).or_default(), &spec);
    }
    Ok(all)
}

/// Records the edges of one pod's mesh settings.
fn add_callers(into: &mut ProjectCallers, mesh: &Value) {
    let Some(caller) = mesh["identity"].as_str() else { return };
    into.everyone.insert(caller.to_string());
    let targets = mesh["uses"].as_array().into_iter().flatten().chain(mesh["routes"].as_array().into_iter().flatten());
    for target in targets.filter_map(|t| t["identity"].as_str()) {
        into.of.entry(target.to_string()).or_default().insert(caller.to_string());
    }
}

/// Who serves metrics and who collects them, in one project.
#[derive(Default)]
struct ProjectMetrics {
    /// One entry per pod that serves metrics, as its scrapers' supervisors read it.
    targets: Vec<Value>,
    /// The identities of the services that collect.
    scrapers: Vec<String>,
}

/// An identity without its first label: the environment and project it belongs to.
fn scope_of(identity: &str) -> &str {
    identity.split_once('.').map_or("", |(_, scope)| scope)
}

/// The metrics side of the projects named: pods in use that serve metrics, wherever
/// they run, and the services that may read them. Unhealthy pods are listed as
/// well: a collector wants to see that a pod does not answer.
async fn metrics_of(state: &AppState, projects: &[Uuid]) -> ApiResult<BTreeMap<Uuid, ProjectMetrics>> {
    let rows = sqlx::query(
        "SELECT p.project_id, p.service, p.service_address, p.spec->>'id' AS id, p.spec->'mesh' AS mesh
         FROM pods p
         WHERE p.state = 'active' AND p.kind = 'service' AND p.service_address IS NOT NULL AND p.project_id = ANY($1)
           AND (p.spec->'mesh'->'metrics' IS NOT NULL OR p.spec->'mesh'->>'scrapes' = 'true')
         ORDER BY p.id",
    )
    .bind(projects)
    .fetch_all(&state.pool)
    .await?;
    let mut all: BTreeMap<Uuid, ProjectMetrics> = BTreeMap::new();
    for r in &rows {
        let mesh: Value = r.get("mesh");
        let Some(identity) = mesh["identity"].as_str() else { continue };
        let of_project = all.entry(r.get("project_id")).or_default();
        if mesh["scrapes"] == json!(true) && !of_project.scrapers.iter().any(|s| s == identity) {
            of_project.scrapers.push(identity.to_string());
        }
        if let Some(path) = mesh["metrics"]["path"].as_str() {
            of_project.targets.push(json!({
                "pod": r.get::<Option<String>, _>("id"),
                "service": r.get::<String, _>("service"),
                "address": format!("[{}]:{}", r.get::<String, _>("service_address"), fyrtal_spec::pod::METRICS_PORT),
                "identity": identity,
                "path": path,
            }));
        }
    }
    Ok(all)
}

/// A project's secrets in the clear: those users set and those the platform generated.
struct ProjectSecrets {
    set: BTreeMap<String, String>,
    generated: BTreeMap<String, String>,
    /// Registry server to user name and password.
    registries: BTreeMap<String, (String, String)>,
    /// Logical bucket name to `(endpoint, physical_bucket_name, region)`.
    buckets: BTreeMap<String, (String, String, String)>,
}

impl ProjectSecrets {
    /// Works out a value the platform derives, or `None` if what it needs is missing.
    fn derive(&self, how: &fyrtal_spec::app::Derived) -> Option<String> {
        use fyrtal_spec::app::{Derived, DATABASE_NAME, DATABASE_USER};
        let password = |database: &str| self.generated.get(&crate::deploy::database_password_name(database));
        match how {
            Derived::DatabasePassword { database } => password(database).cloned(),
            Derived::PostgresUrl { database, address } => password(database)
                .map(|pw| format!("postgres://{DATABASE_USER}:{pw}@{address}/{DATABASE_NAME}")),
            Derived::RedisUrl { database, address } => password(database).map(|pw| format!("redis://default:{pw}@{address}/0")),
            Derived::SqliteAuthKey { database } => password(database).map(|pw| crate::sqlite::auth_key(pw)),
            Derived::SqliteToken { database, read_only } => password(database).map(|pw| crate::sqlite::token(pw, *read_only)),
            Derived::Kept { name } => self.generated.get(name).cloned(),
            Derived::SecretAlias { secret } => self.set.get(secret).cloned(),
            Derived::BucketEndpoint { bucket } => self.buckets.get(bucket).map(|(ep, _, _)| ep.clone()),
            Derived::BucketName { bucket } => self.buckets.get(bucket).map(|(_, bn, _)| bn.clone()),
            Derived::BucketRegion { bucket } => self.buckets.get(bucket).map(|(_, _, r)| r.clone()),
            Derived::BucketAccessKey { bucket } => self.generated.get(&crate::deploy::bucket_access_key_name(bucket)).cloned(),
            Derived::BucketSecretKey { bucket } => self.generated.get(&crate::deploy::bucket_secret_key_name(bucket)).cloned(),
        }
    }
}

/// Opens a project's secrets. This is the only place they are opened, and the
/// result goes only to the agent of the host that runs the project.
async fn open_secrets(state: &AppState, project: Uuid) -> ApiResult<ProjectSecrets> {
    let mut opened = ProjectSecrets {
        set: BTreeMap::new(),
        generated: BTreeMap::new(),
        registries: BTreeMap::new(),
        buckets: BTreeMap::new(),
    };
    for r in sqlx::query("SELECT name, endpoint, bucket_name, region FROM buckets WHERE project_id = $1 AND state = 'attached'")
        .bind(project)
        .fetch_all(&state.pool)
        .await?
    {
        opened.buckets.insert(
            r.get("name"),
            (r.get("endpoint"), r.get("bucket_name"), r.get("region")),
        );
    }
    let sealed_key: Option<String> = sqlx::query("SELECT secret_key FROM projects WHERE id = $1")
        .bind(project)
        .fetch_one(&state.pool)
        .await?
        .get(0);
    let Some(sealed_key) = sealed_key else {
        return Ok(opened);
    };
    let key = crate::deploy::open_project_key(state, project, &sealed_key)?;
    for (table, generated) in [("secrets", false), ("internal_secrets", true)] {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT name, value FROM {table} WHERE project_id = $1")))
            .bind(project)
            .fetch_all(&state.pool)
            .await?;
        for r in rows {
            let name: String = r.get("name");
            let context = if generated {
                crate::deploy::internal_context(project, &name)
            } else {
                crate::deploy::secret_context(project, &name)
            };
            let value = key
                .open(&r.get::<String, _>("value"), &context)
                .and_then(|bytes| Ok(String::from_utf8(bytes)?))
                .map_err(|e| internal("cannot open a secret", e))?;
            if generated {
                opened.generated.insert(name, value);
            } else {
                opened.set.insert(name, value);
            }
        }
    }
    let rows = sqlx::query("SELECT server, username, password FROM registries WHERE project_id = $1")
        .bind(project)
        .fetch_all(&state.pool)
        .await?;
    for r in rows {
        let server: String = r.get("server");
        let password = key
            .open(&r.get::<String, _>("password"), &crate::deploy::registry_context(project, &server))
            .and_then(|bytes| Ok(String::from_utf8(bytes)?))
            .map_err(|e| internal("cannot open a registry password", e))?;
        opened.registries.insert(server, (r.get("username"), password));
    }
    Ok(opened)
}

#[derive(Deserialize)]
struct StatusBody {
    #[serde(default)]
    agent_version: String,
    /// The generation the host has applied; absent from agents that do not say.
    #[serde(default)]
    generation: Option<i64>,
    /// The generation of the routing table its edge has.
    #[serde(default)]
    edge_generation: Option<i64>,
    #[serde(default)]
    pods: Vec<Value>,
    #[serde(default)]
    functions: Vec<Value>,
    #[serde(default)]
    volumes: Vec<Value>,
    #[serde(default)]
    wasm: Option<bool>,
    /// What the host's edge last counted, if it runs one and it is alive.
    #[serde(default)]
    edge: Option<Value>,
    /// The host's filesystems and how full they are.
    #[serde(default)]
    disks: Vec<Value>,
}

async fn status(
    State(state): State<AppState>,
    Extension(peer): Extension<Peer>,
    Json(body): Json<StatusBody>,
) -> ApiResult<Json<Value>> {
    let host = host(&state, &peer).await?;
    sqlx::query(
        "UPDATE hosts SET last_seen_at = now(), agent_version = $2,
                applied_generation = COALESCE($3, applied_generation),
                applied_edge = COALESCE($4, applied_edge),
                wasm = COALESCE($5, wasm) WHERE id = $1",
    )
    .bind(host)
    .bind(&body.agent_version)
    .bind(body.generation)
    .bind(body.edge_generation)
    .bind(body.wasm)
    .execute(&state.pool)
    .await?;
    let edge_stopped = state.live.edge_reported(host, body.edge.as_ref());
    state.live.disks_reported(host, &body.disks);
    host_alerts(&state, host, edge_stopped, body.edge.as_ref()).await?;
    // Most reports only repeat what is known with new usage numbers; those stay
    // in memory. What changes a decision is written, in one statement for the host.
    let due = state.live.take_report(host, &body.pods);
    let mut recorded = (body.pods.len() - due.len()) as u64;
    // Projects in which a pod in use became healthy or stopped being healthy:
    // their callers' address lists change.
    let mut turned: Vec<Uuid> = Vec::new();
    // Services whose container was started again since the last report that was written: (project, service, why).
    let mut restarted: Vec<(Uuid, String, String)> = Vec::new();
    let mut erroring: Vec<(Uuid, String, f64, f64, Option<f64>)> = Vec::new();
    if !due.is_empty() {
        // The host id in the conditions keeps a host from reporting on another host's pods.
        let before = sqlx::query(
            "WITH incoming AS (
                 SELECT value->>'id' AS id, value AS status FROM jsonb_array_elements($1::jsonb)
             ), old AS (
                 SELECT p.id, p.status->>'health' AS health, p.state, p.project_id, p.service, p.kind,
                        CASE WHEN p.status->>'restarts' ~ '^[0-9]+$' THEN (p.status->>'restarts')::bigint ELSE 0 END AS restarts
                 FROM pods p JOIN incoming i ON i.id = p.id WHERE p.host_id = $2
             ), written AS (
                 UPDATE pods p SET status = i.status, status_at = now()
                 FROM incoming i WHERE p.id = i.id AND p.host_id = $2
             )
             SELECT id, health, state, project_id, service, kind, restarts FROM old",
        )
        .bind(Value::Array(due.clone()))
        .bind(host)
        .fetch_all(&state.pool)
        .await?;
        for row in &before {
            let id: String = row.get("id");
            let Some(status) = due.iter().find(|s| s.get("id").and_then(Value::as_str) == Some(id.as_str())) else {
                continue;
            };
            recorded += 1;
            let project: Uuid = row.get("project_id");
            state.live.written(host, project, status);
            let was = row.get::<Option<String>, _>("health").as_deref() == Some("healthy");
            let is = status.get("health").and_then(Value::as_str) == Some("healthy");
            if was != is && row.get::<String, _>("state") == "active" {
                turned.push(project);
            }
            let restarts = status.get("restarts").and_then(Value::as_i64).unwrap_or(0);
            if restarts > row.get::<i64, _>("restarts") && row.get::<String, _>("state") == "active" && row.get::<String, _>("kind") != "job" {
                let why = match (status.get("last_exit_reason").and_then(Value::as_str), status.get("last_exit_code").and_then(Value::as_i64)) {
                    (Some(reason), _) => reason.to_string(),
                    (None, Some(code)) => format!("it exited with code {code}"),
                    (None, None) => "it stopped".to_string(),
                };
                restarted.push((project, row.get("service"), format!("{why}; restarted {restarts} {} so far", if restarts == 1 { "time" } else { "times" })));
            }
            // A service that answers the public with errors: a share of 5xx over the
            // supervisor's last interval, with enough requests for the share to mean something.
            if let Some(http) = status.pointer("/traffic/http").filter(|_| row.get::<String, _>("state") == "active") {
                let rps = http["requests_per_sec"].as_f64().unwrap_or(0.0);
                let ratio = http["error_ratio"].as_f64().unwrap_or(0.0);
                if rps >= ERRORS_MIN_RPS && ratio >= ERRORS_RATIO {
                    erroring.push((project, row.get("service"), ratio, rps, http["p95_ms"].as_f64()));
                }
            }
        }
    }
    if !restarted.is_empty() {
        let mut tx = state.pool.begin().await?;
        for (project, service, why) in restarted {
            let Some((org, name)) = crate::notify::project(&mut tx, project).await? else { continue };
            crate::notify::tell(
                &mut tx,
                org,
                &format!("restarts:{name}/{service}"),
                360,
                crate::notify::Audience::Builders,
                format!("{service} of {name} keeps stopping"),
                format!("A container of {service} in project {name} stopped and was started again: {why}.\n\nIts log and its memory against its limit are in the pod's panel:\n\n{}\n\nYou are not told again about this service for six hours.", crate::notify::project_link(&name)),
            )
            .await?;
        }
        tx.commit().await?;
        crate::notify::wake();
    }
    if !erroring.is_empty() {
        let mut tx = state.pool.begin().await?;
        for (project, service, ratio, rps, p95) in erroring {
            let Some((org, name)) = crate::notify::project(&mut tx, project).await? else { continue };
            let p95 = p95.map(|ms| format!(", and the slowest 5% took {ms:.0} ms or more")).unwrap_or_default();
            crate::notify::tell(
                &mut tx,
                org,
                &format!("http-errors:{name}/{service}"),
                60,
                crate::notify::Audience::Builders,
                format!("{service} of {name} answers with errors"),
                format!(
                    "{:.0}% of the requests to {service} in project {name} got a 5xx answer over the last few seconds, at {rps:.1} requests a second{p95}.\n\nIts pods' logs are here:\n\n{}\n\nYou are not told again about this service for an hour.",
                    ratio * 100.0,
                    crate::notify::project_link(&name)
                ),
            )
            .await?;
        }
        tx.commit().await?;
        crate::notify::wake();
    }
    samples(&state, host).await?;
    turned.sort();
    turned.dedup();
    if !turned.is_empty() {
        let mut tx = state.pool.begin().await?;
        for project in turned {
            db::bump_for_project(&mut tx, project).await?;
        }
        tx.commit().await?;
        state.changed.notify_waiters();
    }
    // A deploy may be waiting for exactly this report.
    state.rollout.notify_one();
    let mut disk_alerts: Vec<(Uuid, String, i64, i64, f64)> = Vec::new();
    for status in &body.volumes {
        let Some(id) = status.get("id").and_then(Value::as_str) else {
            continue;
        };
        // A volume's status changes when a snapshot is taken, not every three seconds.
        if !state.live.volume_changed(host, id, status) {
            continue;
        }
        let updated = sqlx::query(
            "UPDATE volumes SET status = $1, status_at = now()
             WHERE id = $2 AND host_id = $3
             RETURNING project_id, name, size_mb, state",
        )
        .bind(status)
        .bind(id)
        .bind(host)
        .fetch_optional(&state.pool)
        .await?;
        if let Some(row) = updated {
            state.live.volume_written(host, id, status);
            if row.get::<String, _>("state") == "attached" {
                let size_mb: i64 = row.get("size_mb");
                let used_mb = status.get("used_mb").and_then(Value::as_i64).unwrap_or(0);
                if size_mb > 0 && used_mb > 0 {
                    let pct = (used_mb as f64 / size_mb as f64) * 100.0;
                    if pct >= VOLUME_WARN_PCT {
                        if let Some(project_id) = row.get::<Option<Uuid>, _>("project_id") {
                            disk_alerts.push((project_id, row.get("name"), used_mb, size_mb, pct));
                        }
                    }
                }
            }
        }
    }
    if !disk_alerts.is_empty() {
        let mut tx = state.pool.begin().await?;
        for (project, vol_name, used_mb, size_mb, pct) in disk_alerts {
            let Some((org, proj_name)) = crate::notify::project(&mut tx, project).await? else { continue };
            let critical = pct >= VOLUME_CRITICAL_PCT;
            let (key, cooldown_mins, audience, subject) = if critical {
                (
                    format!("volume-critical:{proj_name}/{vol_name}"),
                    60,
                    crate::notify::Audience::Owners,
                    format!("CRITICAL: volume {vol_name} of {proj_name} is {pct:.0}% full"),
                )
            } else {
                (
                    format!("volume-warn:{proj_name}/{vol_name}"),
                    360,
                    crate::notify::Audience::Builders,
                    format!("volume {vol_name} of {proj_name} is {pct:.0}% full"),
                )
            };
            crate::notify::tell(
                &mut tx,
                org,
                &key,
                cooldown_mins,
                audience,
                subject,
                format!(
                    "Volume {vol_name} in project {proj_name} is using {used_mb} MB of {size_mb} MB ({pct:.1}%).\n\n\
                     Increase `storage` in the project spec before the database runs out of space:\n\n{}\n\n\
                     You will not be alerted again at this level for {} {}.",
                    crate::notify::project_link(&proj_name),
                    if critical { "1" } else { "6" },
                    if critical { "hour" } else { "hours" },
                ),
            )
            .await?;
        }
        tx.commit().await?;
        crate::notify::wake();
    }
    // Record serverless function statuses reported by fyrtal-wasm on this host.
    if !body.functions.is_empty() {
        let updated = sqlx::query(
            "WITH incoming AS (
                 SELECT value->>'id' AS id, value AS status FROM jsonb_array_elements($1::jsonb)
             )
             UPDATE functions f SET status = i.status, status_at = now()
             FROM incoming i WHERE f.id = i.id AND f.host_id = $2",
        )
        .bind(Value::Array(body.functions.clone()))
        .bind(host)
        .execute(&state.pool)
        .await?
        .rows_affected();
        recorded += updated;
    }

    Ok(Json(json!({ "recorded": recorded })))
}

/// How often a thing that stays wrong on a host is taken to the database, where
/// the notice's own pause decides whether anyone is told again.
const HOST_ALERT_RECHECK: Duration = Duration::from_secs(300);

/// Tells the operators what a host's report shows to be wrong with the host
/// itself: a filesystem filling up, an edge that stopped, an edge near the
/// number of connections it may hold. Reports come every three seconds, and
/// nearly all of them show nothing: those cost no query.
async fn host_alerts(state: &AppState, host: Uuid, edge_stopped: bool, edge: Option<&Value>) -> ApiResult<()> {
    // (key, pause in minutes, subject, body), the host's name still to be put in.
    let mut alerts: Vec<(String, i32, String, String)> = Vec::new();
    for disk in state.live.disks(host) {
        let Some(pct) = crate::live::disk_pct(&disk).filter(|p| *p >= crate::live::DISK_WARN_PCT) else {
            continue;
        };
        let what = disk["what"].as_str().unwrap_or_default().to_string();
        let critical = pct >= crate::live::DISK_CRITICAL_PCT;
        let level = if critical { "critical" } else { "warn" };
        if !state.live.due(&format!("disk-{level}:{host}:{what}"), HOST_ALERT_RECHECK) {
            continue;
        }
        let consequence = match what.as_str() {
            "volumes" => "When it is full, databases on this host can no longer write and snapshots fail.",
            "images" => "When it is full, new images cannot be pulled and deploys to this host fail.",
            "pods" => "When it is full, pods on this host can no longer write their logs or start.",
            _ => "When it is full, the host's own services stop working.",
        };
        alerts.push((
            format!("disk-{level}:{{host}}:{what}"),
            if critical { 60 } else { 360 },
            format!("{}the {what} filesystem of host {{host}} is {pct:.0}% full", if critical { "CRITICAL: " } else { "" }),
            format!(
                "The filesystem that holds {what} on host {{host}} has {} MB of {} MB in use ({pct:.1}%).\n\n{consequence}",
                disk["used_mb"], disk["size_mb"]
            ),
        ));
    }
    if edge_stopped {
        alerts.push((
            "edge-stopped:{host}".to_string(),
            10,
            "the edge of host {host} stopped".to_string(),
            "Host {host} still reports, but its edge has written nothing for half a minute: the process has stopped or hangs. Connections that DNS sends to this host are not answered.\n\nOn the host: systemctl status fyrtal-edge".to_string(),
        ));
    }
    if let Some(pct) = edge.and_then(crate::live::edge_full_pct).filter(|p| *p >= crate::live::EDGE_FULL_PCT) {
        if state.live.due(&format!("edge-full:{host}"), HOST_ALERT_RECHECK) {
            alerts.push((
                "edge-full:{host}".to_string(),
                60,
                format!("the edge of host {{host}} holds {pct:.0}% of the connections it may"),
                format!(
                    "The edge of host {{host}} has {pct:.0}% of its {} connections on one port open. At the limit, new connections wait and then fail.\n\nMore hosts with an edge, or a higher --max-connections where the machine has the memory, make room.",
                    edge.map(|e| e["max_connections"].clone()).unwrap_or_default()
                ),
            ));
        }
    }
    if alerts.is_empty() {
        return Ok(());
    }
    let mut tx = state.pool.begin().await?;
    let name: String = sqlx::query("SELECT name FROM hosts WHERE id = $1").bind(host).fetch_one(&mut *tx).await?.get(0);
    let link = crate::notify::console_link("/#/hosts");
    for (key, minutes, subject, body) in alerts {
        let fill = |text: String| text.replace("{host}", &name);
        crate::notify::tell_operators(&mut tx, &fill(key), minutes, fill(subject), format!("{}\n\n{link}\n", fill(body))).await?;
    }
    tx.commit().await?;
    crate::notify::wake();
    Ok(())
}

/// Volume usage percentages that trigger proactive warning and critical alerts.
const VOLUME_WARN_PCT: f64 = 80.0;
const VOLUME_CRITICAL_PCT: f64 = 90.0;

/// A service's share of 5xx answers that is worth telling people about...
const ERRORS_RATIO: f64 = 0.05;
/// ...when it has at least this many requests a second, so one failed request of two is not an alarm.
const ERRORS_MIN_RPS: f64 = 0.5;

/// Keeps a usage sample of every pod of `host` that is due for one, in one statement.
async fn samples(state: &AppState, host: Uuid) -> ApiResult<()> {
    let rows: Vec<Value> = state
        .live
        .due_for_sample(host)
        .into_iter()
        .filter_map(|(pod, project, status)| {
            let traffic = status.get("traffic").filter(|t| t.is_object());
            let usage = status.get("usage").filter(|u| u.is_object());
            if traffic.is_none() && usage.is_none() {
                return None;
            }
            // Every kind of connection the pod has: from services, from the public, to each dependency.
            let flows: Vec<&Value> = traffic
                .into_iter()
                .flat_map(|t| {
                    [t.get("inbound"), t.get("public")]
                        .into_iter()
                        .flatten()
                        .chain(t.get("uses").and_then(Value::as_object).into_iter().flat_map(|uses| uses.values()))
                })
                .collect();
            let sum = |key: &str| flows.iter().filter_map(|f| f.get(key).and_then(Value::as_f64)).sum::<f64>();
            let number = |key: &str| usage.and_then(|u| u.get(key)).and_then(Value::as_f64);
            Some(json!({
                "pod_id": pod, "project_id": project, "cpu": number("cpu"), "memory_mb": number("memory_mb"),
                "in_bps": sum("to_app_bps"), "out_bps": sum("from_app_bps"), "connections": sum("open") as i64,
            }))
        })
        .collect();
    if rows.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO pod_samples (pod_id, project_id, cpu, memory_mb, in_bps, out_bps, connections)
         SELECT pod_id, project_id, cpu, memory_mb, in_bps, out_bps, connections
         FROM jsonb_to_recordset($1::jsonb) AS s(pod_id text, project_id uuid, cpu double precision,
              memory_mb double precision, in_bps double precision, out_bps double precision, connections bigint)",
    )
    .bind(Value::Array(rows))
    .execute(&state.pool)
    .await?;
    Ok(())
}

/// Certifies a key the host generated for one of its pods, under that pod's identity.
async fn pod_certificate(
    State(state): State<AppState>,
    Extension(peer): Extension<Peer>,
    Path(pod): Path<String>,
    Json(body): Json<CsrBody>,
) -> ApiResult<Json<Value>> {
    let host = host(&state, &peer).await?;
    // The host id in the condition is what stops a host from obtaining another host's identities.
    let row = sqlx::query(
        "SELECT p.spec, pr.id AS project, pr.ca_cert, pr.ca_key
         FROM pods p JOIN projects pr ON pr.id = p.project_id
         WHERE p.id = $1 AND p.host_id = $2",
    )
    .bind(&pod)
    .bind(host)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "this host runs no such pod"))?;

    let spec: Value = row.get("spec");
    let identity = spec
        .pointer("/mesh/identity")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "this pod has no identity"))?;
    let project: Uuid = row.get("project");
    let (Some(ca_cert), Some(ca_key)) = (row.get::<Option<String>, _>("ca_cert"), row.get::<Option<String>, _>("ca_key"))
    else {
        return Err(ApiError::new(StatusCode::CONFLICT, "this project has no certificate authority"));
    };
    let key_pem = state
        .master
        .open(&ca_key, &ca_context(project))
        .map_err(|e| internal("cannot open a project CA key", e))?;
    let ca = fyrtal_pki::Ca {
        cert_pem: ca_cert,
        key_pem: String::from_utf8(key_pem).map_err(|e| internal("a project CA key is not text", e.into()))?,
    };
    let signed = fyrtal_pki::sign_csr(&ca, identity, &body.csr_pem, CERTIFICATE_VALID_FOR)
        .map_err(|e| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, format!("signing request refused: {e}")))?;
    Ok(Json(json!({
        "identity": identity,
        "cert_pem": signed.cert_pem,
        "ca_pem": ca.cert_pem,
        "not_after": signed.not_after,
    })))
}

/// Certifies a key the host generated for one of its serverless Wasm functions, under that function's identity.
async fn function_certificate(
    State(state): State<AppState>,
    Extension(peer): Extension<Peer>,
    Path(func): Path<String>,
    Json(body): Json<CsrBody>,
) -> ApiResult<Json<Value>> {
    let host = host(&state, &peer).await?;
    let row = sqlx::query(
        "SELECT f.spec, pr.id AS project, pr.ca_cert, pr.ca_key
         FROM functions f JOIN projects pr ON pr.id = f.project_id
         WHERE f.id = $1 AND f.host_id = $2",
    )
    .bind(&func)
    .bind(host)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "this host runs no such function"))?;

    let spec: Value = row.get("spec");
    let identity = spec
        .get("identity")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "this function has no identity"))?;
    let project: Uuid = row.get("project");
    let (Some(ca_cert), Some(ca_key)) = (row.get::<Option<String>, _>("ca_cert"), row.get::<Option<String>, _>("ca_key"))
    else {
        return Err(ApiError::new(StatusCode::CONFLICT, "this project has no certificate authority"));
    };
    let key_pem = state
        .master
        .open(&ca_key, &ca_context(project))
        .map_err(|e| internal("cannot open a project CA key", e))?;
    let ca = fyrtal_pki::Ca {
        cert_pem: ca_cert,
        key_pem: String::from_utf8(key_pem).map_err(|e| internal("a project CA key is not text", e.into()))?,
    };
    let signed = fyrtal_pki::sign_csr(&ca, identity, &body.csr_pem, CERTIFICATE_VALID_FOR)
        .map_err(|e| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, format!("signing request refused: {e}")))?;
    Ok(Json(json!({
        "identity": identity,
        "cert_pem": signed.cert_pem,
        "ca_pem": ca.cert_pem,
        "not_after": signed.not_after,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pod_may_call_what_it_uses_or_routes_to_and_nothing_else() {
        let mut callers = ProjectCallers::default();
        let id = |s: &str| format!("{s}.production.p1.fyrtal.internal");
        add_callers(&mut callers, &json!({ "identity": id("web"), "uses": [{ "name": "api", "identity": id("api"), "local_port": 10000 }],
                                            "routes": [{ "hostname": "x", "path": "/admin", "service": "admin", "identity": id("admin") }] }));
        add_callers(&mut callers, &json!({ "identity": id("api"), "uses": [{ "name": "main", "identity": id("main"), "local_port": 5432 }] }));
        add_callers(&mut callers, &json!({ "identity": id("migrate"), "uses": [{ "name": "main", "identity": id("main"), "local_port": 5432 }] }));
        add_callers(&mut callers, &json!({ "identity": id("main") }));
        let of = |s: &str| callers.of.get(&id(s)).map(|c| c.iter().cloned().collect::<Vec<_>>()).unwrap_or_default();
        assert_eq!(of("api"), vec![id("web")]);
        assert_eq!(of("admin"), vec![id("web")], "a route is a use");
        assert_eq!(of("main"), vec![id("api"), id("migrate")], "the web service does not reach the database");
        assert!(of("web").is_empty());
        assert_eq!(callers.everyone.len(), 4);
    }

    #[test]
    fn version_skew_accepts_older_agent_register_and_status_payloads() {
        // Minimal payload an older fyrtal-agent sends (no role, labels, wasm, agent_version, volume_mb).
        let legacy_register = r#"{
            "name": "host-old",
            "zone": "fsn1",
            "arch": "amd64",
            "cpu_threads": 4,
            "memory_mb": 8192,
            "pod_prefix": "2001:db8:1:2::/64",
            "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----\n-----END CERTIFICATE REQUEST-----"
        }"#;
        let reg: RegisterBody = serde_json::from_str(legacy_register).expect("legacy RegisterBody must parse");
        assert_eq!(reg.role, "compute");
        assert!(!reg.wasm);
        assert!(reg.labels.is_empty());

        // Minimal status report from an older agent (omits edge_generation, edge stats, functions, volumes)
        // plus forward-compat check with unknown future fields.
        let legacy_status = r#"{
            "pods": [],
            "unknown_future_field": { "v": 2 }
        }"#;
        let st: StatusBody = serde_json::from_str(legacy_status).expect("legacy/future StatusBody must parse");
        assert!(st.generation.is_none());
        assert!(st.edge_generation.is_none());
        assert!(st.pods.is_empty());
    }
}
