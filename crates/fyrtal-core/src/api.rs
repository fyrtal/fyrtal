//! The HTTP API.
//!
//! Two kinds of callers use it: people and tools with a user token, and agents
//! with a host token. Every mutation writes an audit record in the same
//! transaction as the change.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use fyrtal_spec::app::Application;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{PgPool, Row};
use tokio::sync::Notify;
use uuid::Uuid;

use crate::schedule::{self, HostCap, Policy};
use crate::{db, deploy, secrets_api};

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub policy: Policy,
    pub enroll_token: Arc<str>,
    pub master: Arc<fyrtal_seal::Key>,
    /// Certifies hosts and the listener agents connect to.
    pub platform: Arc<fyrtal_pki::Ca>,
    /// Questions waiting to be collected by hosts, such as requests for logs.
    pub requests: Arc<crate::requests::Requests>,
    pub prices: crate::cost::Prices,
    /// Woken whenever any host's pods change, so waiting agents re-check at once.
    pub changed: Arc<Notify>,
    /// Woken when a deploy may be able to take its next step.
    pub rollout: Arc<Notify>,
    /// How long one step of a deploy may wait for new pods to become healthy.
    pub rollout_timeout: std::time::Duration,
    /// Woken when a hostname needs a certificate.
    pub certificates: Arc<Notify>,
    /// Domain under which services get their default public hostnames.
    pub apps_domain: Option<Arc<str>>,
    /// The public certificate authority; without it certificates are the installation's own.
    pub acme: Option<Arc<crate::public::Acme>>,
    /// Delegated DNS zone for ACME DNS-01 challenges (e.g. `acme.fyrtal.cloud`).
    pub acme_dns_zone: Option<Arc<str>>,
    /// Optional DNS resolver override for verifying `_acme-challenge` CNAME delegation.
    pub acme_dns_resolver: Option<std::net::SocketAddr>,
    /// Public HTTPS S3 endpoint for platform-managed buckets (e.g. Garage / fyrtal-s3).
    pub s3_endpoint: Option<Arc<str>>,
    /// Region name for platform-managed buckets.
    pub s3_region: Arc<str>,
    /// The name customers point their own hostnames at: the edge's address in DNS.
    pub edge_hostname: Option<Arc<str>>,
    /// Active edge signing key ring (current + optional previous key during rotation overlap).
    pub edge_keys: Arc<std::sync::RwLock<crate::db::EdgeKeyRing>>,
    /// Where the command line's binaries are, to hand out to pipelines.
    pub cli_dir: Option<Arc<std::path::Path>>,
    /// Public hostname of the console, when it is served over HTTPS.
    pub console_hostname: Option<Arc<str>>,
    pub console_tls: crate::console::Slot,
    pub console_attempt: Arc<std::sync::Mutex<Option<std::time::Instant>>>,
    /// The latest report from every pod, kept in memory.
    pub live: Arc<crate::live::Live>,
    /// Terminals being opened or waiting for their host.
    pub terminals: Arc<crate::terminal::Terminals>,
    /// Connections from people's machines to pods' ports, waiting for their host.
    pub proxies: Arc<crate::proxy::Proxies>,
    /// Advertised capabilities (`standalone` vs `cloud`), read by the Console UI.
    pub capabilities: crate::hooks::Capabilities,
    /// Optional commercial/hosting deploy & support hooks (`NoopCloudHooks` in standalone).
    pub hooks: Arc<dyn crate::hooks::CloudHooks>,
    /// Optional transactional mailer for alert emails (`NoopMailer` in standalone).
    pub mail: Arc<dyn crate::hooks::MailSender>,
    /// Optional single-provider OIDC configuration for standalone `fyrtal-control`.
    pub standalone_oidc: Option<Arc<crate::standalone_oidc::StandaloneOidc>>,
}

pub fn router(state: AppState) -> Router {
    router_with_extra(state, Router::new())
}

pub fn router_with_extra(state: AppState, extra: Router<()>) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/capabilities", get(capabilities))
        .merge(crate::ui::routes())
        .route("/v1/platform-ca", get(platform_ca))
        .route("/v1/me", get(me))
        .merge(crate::tokens_api::routes())
        .merge(crate::notify::routes())
        .merge(crate::rbac::routes())
        .merge(crate::gitops::routes())
        .merge(crate::db_ha::routes())
        .merge(crate::db_tools::routes())
        .merge(crate::mcp::routes())
        .merge(crate::doctor::routes())
        .merge(crate::standalone_oidc::routes())
        .route("/v1/projects/{name}/revisions", get(list_revisions))
        .route("/v1/projects/{name}/revisions/{number}", get(get_revision))
        .route("/v1/projects/{name}/layout", get(get_layout).put(put_layout))
        .route("/v1/projects/{name}/pods/{pod}/logs", get(crate::requests::pod_logs))
        .route("/v1/projects/{name}/pods/{pod}/metrics", get(crate::requests::pod_metrics))
        .route("/v1/projects/{name}/metrics", get(crate::prom::project_metrics))
        .route("/v1/projects/{name}/pods/{pod}/exec", axum::routing::post(crate::requests::pod_exec))
        .route("/v1/projects/{name}/pods/{pod}/terminal", axum::routing::post(crate::terminal::open))
        .route("/v1/terminals/{id}", get(crate::terminal::attach))
        .route("/v1/projects/{name}/proxy/{target}", get(crate::proxy::open))
        .route("/v1/projects", get(list_projects))
        .route("/v1/projects/{name}", get(get_project).delete(delete_project))
        .route("/v1/projects/{name}/spec", axum::routing::put(put_spec))
        .route("/v1/projects/{name}/secrets", get(secrets_api::list_secrets).post(secrets_api::import_secrets))
        .route("/v1/import", axum::routing::post(import_spec))
        .route("/v1/projects/{name}/hostnames/{hostname}/dns", get(hostname_dns))
        .route(
            "/v1/projects/{name}/secrets/{secret}",
            axum::routing::put(secrets_api::put_secret).delete(secrets_api::delete_secret),
        )
        .route("/v1/projects/{name}/deploys", get(list_deploys))
        .route("/v1/projects/{name}/deploys/cancel", axum::routing::post(cancel_deploy))
        .route("/v1/projects/{name}/restart", axum::routing::post(restart_project))
        .route("/v1/projects/{name}/rollback", axum::routing::post(rollback_project))
        .route("/v1/projects/{name}/scale", axum::routing::post(scale_service))
        .route("/v1/projects/{name}/jobs", get(crate::jobs::list_runs))
        .route("/v1/projects/{name}/jobs/{job}/run", axum::routing::post(crate::jobs::run_job))
        .route("/v1/projects/{name}/functions/{func}/invoke", axum::routing::post(crate::requests::invoke_function))
        .route("/v1/projects/{name}/databases/{database}/import", axum::routing::post(crate::jobs::import_database))
        .route("/v1/projects/{name}/databases/{database}/backup", axum::routing::post(crate::jobs::backup_database))
        .route("/v1/projects/{name}/databases/{database}/restore", axum::routing::post(crate::jobs::restore_database))
        .route("/v1/projects/{name}/databases/{database}/backup-key", get(crate::jobs::backup_key))
        .route("/v1/projects/{name}/registries", get(crate::registries::list))
        .route(
            "/v1/projects/{name}/registries/{server}",
            axum::routing::put(crate::registries::put).delete(crate::registries::delete),
        )
        .route("/v1/projects/{name}/images/resolve", axum::routing::post(crate::registries::resolve))
        .route("/v1/hosts", get(crate::hosts::list))
        .route("/v1/hosts/{host}/{action}", axum::routing::post(crate::hosts::act))
        .route("/v1/public-ca", get(public_ca))
        .route("/v1/zones", get(list_zones))
        .route("/v1/zone-names", get(zone_names))
        .route("/v1/volumes", get(list_volumes))
        .route("/v1/volumes/{id}", axum::routing::delete(delete_volume))
        .route("/v1/organization/volumes", get(organization_volumes))
        .route("/v1/projects/{name}/volumes/{database}/restore", axum::routing::post(restore_volume))
        .route("/v1/audit", get(list_audit))
        .route("/cli/{file}", get(cli_file))
        .with_state(state.clone())
        .merge(extra)
        .layer(axum::middleware::from_fn_with_state(state.clone(), crate::rbac::hold_to_environment))
        .layer(axum::middleware::from_fn_with_state(state, hold_to_project))
}

async fn capabilities(State(state): State<AppState>) -> Json<crate::hooks::Capabilities> {
    Json(state.capabilities.clone())
}

// ---------- errors ----------

pub struct ApiError {
    status: StatusCode,
    message: String,
    problems: Vec<String>,
}

impl ApiError {
    pub fn with_problems(status: StatusCode, message: impl Into<String>, problems: Vec<String>) -> Self {
        ApiError { status, message: message.into(), problems }
    }

    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
            problems: Vec::new(),
        }
    }

    pub fn status(&self) -> StatusCode {
        self.status
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub fn problems(&self) -> &[String] {
        &self.problems
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut body = json!({ "error": self.message });
        if !self.problems.is_empty() {
            body["problems"] = json!(self.problems);
        }
        (self.status, Json(body)).into_response()
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        // The detail goes to the log, not to the caller.
        eprintln!("fyrtal-control: database error: {e}");
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

// ---------- authentication ----------

pub struct Actor {
    pub token_id: Uuid,
    /// How the audit log names whoever acts: a person's email address, a token's name,
    /// or `"agent <name>, created by <person>"` for an AI agent token.
    pub name: String,
    kind: String,
    pub role: String,
    pub org_id: Option<Uuid>,
    pub org_name: String,
    /// Whether the organization is the one that runs the installation.
    pub operator: bool,
    /// The one project the token is limited to, if it is a single-project token.
    pub project: Option<String>,
    /// Named projects the token is limited to (single-project or multi-project agent token).
    /// `None` means unrestricted across the organization.
    pub projects: Option<Vec<String>>,
    /// True when this token belongs to an AI agent (`fya_...`).
    pub agent: bool,
    /// The person, when this is a person's session (or who created the token).
    pub user_id: Option<Uuid>,
    pub session: bool,
}

impl Actor {
    /// The project's part of its default hostnames. Customers' projects carry
    /// their organization's name, so two organizations may both have a "shop".
    pub(crate) fn hostname_label(&self, project: &str) -> String {
        deploy::hostname_label(project, &self.org_name, self.operator)
    }

    /// Whether this actor is allowed to see or act on `project`.
    pub fn can_access_project(&self, project: &str) -> bool {
        match &self.projects {
            None => true,
            Some(allowed) => allowed.iter().any(|p| p == project),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(role: &str, agent: bool) -> Self {
        Self {
            token_id: Uuid::nil(),
            name: if agent { "agent bot".into() } else { "dev@example.com".into() },
            kind: "token".into(),
            role: role.into(),
            org_id: Some(Uuid::nil()),
            org_name: "acme".into(),
            operator: false,
            project: None,
            projects: None,
            agent,
            user_id: Some(Uuid::nil()),
            session: false,
        }
    }
}

/// Tokens limited to one project start with this, so every other token is
/// recognised as unlimited without a look into the database.
pub const PROJECT_TOKEN_PREFIX: &str = "fyp_";
/// Tokens belonging to an AI agent start with this.
pub const AGENT_TOKEN_PREFIX: &str = "fya_";

/// What a token limited to `projects` may ask for: those projects, `/mcp`, and the
/// few routes that belong to no project and reveal nothing about others.
pub fn within_project(path: &str, project: &str) -> bool {
    within_projects(path, &[project.to_string()])
}

pub fn within_projects(path: &str, projects: &[String]) -> bool {
    if matches!(path, "/mcp" | "/v1/me" | "/v1/capabilities" | "/v1/zone-names" | "/v1/import" | "/v1/projects") {
        return true;
    }
    projects.iter().any(|project| {
        let own = format!("/v1/projects/{project}");
        path == own || path.strip_prefix(&own).is_some_and(|rest| rest.starts_with('/'))
    })
}

/// Holds a token that is limited to specific project(s) to those projects. It sits
/// in front of every route, so a route added later is covered without anyone
/// remembering to check.
async fn hold_to_project(State(state): State<AppState>, request: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let token_str = bearer(request.headers()).ok().or_else(|| session_cookie(request.headers()));
    let limited = token_str.is_some_and(|t| t.starts_with(PROJECT_TOKEN_PREFIX) || t.starts_with(AGENT_TOKEN_PREFIX));
    if limited {
        match authenticate(&state, request.headers()).await {
            Ok(actor) => {
                let path = request.uri().path();
                if let Some(allowed) = &actor.projects {
                    if !within_projects(path, allowed) {
                        if actor.agent {
                            // Agent tokens limited to named projects treat anything else as if it did not exist.
                            if let Some(rest) = path.strip_prefix("/v1/projects/") {
                                let name = rest.split('/').next().unwrap_or("");
                                return ApiError::new(StatusCode::NOT_FOUND, format!("no project named {name:?}")).into_response();
                            }
                            return ApiError::new(StatusCode::FORBIDDEN, "this agent token is limited to its named projects").into_response();
                        }
                        let label = actor.project.as_deref().unwrap_or("its assigned projects");
                        return ApiError::new(StatusCode::FORBIDDEN, format!("this token is limited to the project {label:?}")).into_response();
                    }
                    // For non-agent single-project tokens, keep existing restriction on `/v1/projects` listing.
                    if !actor.agent && path == "/v1/projects" {
                        let label = actor.project.as_deref().unwrap_or("its assigned projects");
                        return ApiError::new(StatusCode::FORBIDDEN, format!("this token is limited to the project {label:?}")).into_response();
                    }
                } else if !actor.agent {
                    // Single-project token whose project was deleted.
                    return ApiError::new(StatusCode::UNAUTHORIZED, "unknown token").into_response();
                }
            }
            Err(e) => return e.into_response(),
        }
    }
    next.run(request).await
}

pub const SESSION_COOKIE: &str = "fyrtal_session";
/// The console sends this with every request. Another site cannot make a
/// browser send it, so a session cookie is honoured only next to it.
pub const CONSOLE_HEADER: &str = "x-fyrtal-console";

/// The session a browser holds, when the request comes from the console itself.
fn session_cookie(headers: &HeaderMap) -> Option<&str> {
    headers.get(CONSOLE_HEADER)?;
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == SESSION_COOKIE)
        .map(|(_, value)| value)
        .filter(|v| !v.is_empty())
}

pub fn bearer(headers: &HeaderMap) -> ApiResult<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "missing bearer token"))
}

pub async fn authenticate(state: &AppState, headers: &HeaderMap) -> ApiResult<Actor> {
    let (token, from_cookie) = match bearer(headers) {
        Ok(token) => (token, false),
        Err(e) => (session_cookie(headers).ok_or(e)?, true),
    };
    // A session's role is the person's role in the organization right now, so
    // a change of role or a removal takes effect at once. Cookies only ever
    // authenticate session tokens, never API tokens.
    let row = sqlx::query(
        "SELECT t.id, t.kind, t.org_id, t.user_id, t.session, t.agent, t.created_by,
                COALESCE(m.role, t.role) AS role,
                COALESCE(u.email, t.name) AS name, COALESCE(o.name, '') AS org_name, COALESCE(o.operator, false) AS operator,
                (SELECT p.name FROM projects p WHERE p.id = t.project_id) AS project,
                (SELECT array_agg(p.name ORDER BY p.name) FROM projects p WHERE p.id = ANY(t.project_ids)) AS projects,
                (t.project_ids IS NOT NULL) AS has_project_ids
         FROM tokens t
         LEFT JOIN organizations o ON o.id = t.org_id
         LEFT JOIN users u ON u.id = t.user_id AND t.session
         LEFT JOIN memberships m ON t.session AND m.user_id = t.user_id AND m.org_id = t.org_id
         WHERE t.hash = $1 AND (t.expires_at IS NULL OR t.expires_at > now())
           AND (NOT t.session OR m.role IS NOT NULL OR t.via = 'standalone-oidc')
           -- An organization that signs its members in through a provider does not take password sessions.
           AND NOT (t.session AND COALESCE(o.sso_required, false) AND t.via = 'password')
           -- A session an organization's own provider opened counts in that organization only.
           AND NOT (t.session AND t.via LIKE 'org:%' AND t.via <> 'org:' || t.org_id::text)
           AND (NOT $2 OR t.session)",
    )
    .bind(db::hash_token(token))
    .bind(from_cookie)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "unknown token"))?;
    let agent: bool = row.get("agent");
    let raw_name: String = row.get("name");
    let created_by: Option<String> = row.get("created_by");
    let name = if agent {
        match created_by.as_deref().filter(|c| !c.is_empty()) {
            Some(creator) => format!("agent {raw_name}, created by {creator}"),
            None => format!("agent {raw_name}"),
        }
    } else {
        raw_name
    };
    let project: Option<String> = row.get("project");
    let has_project_ids: bool = row.get("has_project_ids");
    let multi_projects: Option<Vec<String>> = row.get("projects");
    let projects = if has_project_ids {
        Some(multi_projects.unwrap_or_default())
    } else {
        project.as_ref().map(|p| vec![p.clone()])
    };
    Ok(Actor {
        token_id: row.get("id"),
        name,
        kind: row.get("kind"),
        role: row.get("role"),
        org_id: row.get("org_id"),
        org_name: row.get("org_name"),
        operator: row.get("operator"),
        project,
        projects,
        agent,
        user_id: row.get("user_id"),
        session: row.get("session"),
    })
}

/// An owner of the organization that runs the installation: hosts, zones and
/// other organizations are theirs to see, and nobody else's.
pub async fn operator(state: &AppState, headers: &HeaderMap) -> ApiResult<Actor> {
    let (actor, _) = user(state, headers, OWNER).await?;
    if !actor.operator {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "this is for the operators of the installation"));
    }
    Ok(actor)
}

/// A user token whose role is one of `roles`. Returns the actor and its organization.
pub async fn user(state: &AppState, headers: &HeaderMap, roles: &[&str]) -> ApiResult<(Actor, Uuid)> {
    let actor = authenticate(state, headers).await?;
    let org = actor.org_id;
    match org {
        Some(org) if actor.kind == "user" && roles.contains(&actor.role.as_str()) => Ok((actor, org)),
        _ => Err(ApiError::new(
            StatusCode::FORBIDDEN,
            format!("this needs a user token with role {}", roles.join(" or ")),
        )),
    }
}

pub const READ: &[&str] = &["owner", "developer", "viewer"];
pub const WRITE: &[&str] = &["owner", "developer"];
pub const OWNER: &[&str] = &["owner"];

/// Compares without stopping at the first difference.
pub fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Binds a sealed CA key to its project, so it cannot be opened as another project's.
pub(crate) fn ca_context(project: Uuid) -> String {
    format!("project-ca:{project}")
}

/// The platform CA certificate. It is public: an agent is given it at
/// installation and trusts nothing else when it talks to the control plane.
async fn platform_ca(State(state): State<AppState>) -> String {
    state.platform.cert_pem.clone()
}

/// The certificate authority this installation uses for public hostnames when
/// no public one is configured. Public like any CA certificate.
async fn public_ca(State(state): State<AppState>) -> ApiResult<String> {
    crate::public::own_ca(&state).await.map(|ca| ca.cert_pem).map_err(|e| {
        eprintln!("fyrtal-control: cannot load the CA for public names: {e:#}");
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    })
}

// ---------- projects ----------

#[derive(Deserialize)]
struct ApplyQuery {
    /// Work out what would happen and change nothing.
    #[serde(default)]
    dry_run: bool,
}

/// The resources of a spec and the connections between them, for drawing.
///
/// A public hostname is a resource of its own on the drawing: traffic enters
/// there. `apps_domain` is the domain of the default hostnames.
fn graph(app: &Application, apps_domain: Option<&str>, label: &str) -> Value {
    let s = &app.spec;
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    for (name, svc) in &s.services {
        let default = apps_domain
            .filter(|_| svc.public)
            .map(|domain| deploy::default_hostname(name, label, domain));
        for hostname in svc.host.iter().chain(&default) {
            nodes.push(json!({ "name": hostname, "kind": "ingress", "service": name, "own": svc.host.as_ref() == Some(hostname) }));
            // Browsers connect on 443; the service's supervisor ends TLS and passes the request on.
            edges.push(json!({ "from": hostname, "to": name, "port": 443, "public": true }));
        }
        nodes.push(json!({
            "name": name, "kind": "service", "image": svc.image, "replicas": svc.replicas,
            "port": svc.port, "host": svc.host, "public": svc.is_public(), "public_default": svc.public,
            "cpu": svc.resources.cpu, "memory": svc.resources.memory,
            "volume": svc.volume,
            "protocol": svc.protocol,
            "placement": svc.placement,
            "class": svc.class,
            "files": svc.files.keys().collect::<Vec<_>>(),
            "secret_files": svc.secret_files,
        }));
        edges.extend(svc.uses.ports().into_iter().map(|(to, port)| {
            let is_bucket = s.buckets.contains_key(to);
            json!({ "from": name, "to": to, "port": (!is_bucket).then_some(port), "bucket": is_bucket })
        }));
    }
    for (name, func) in &s.functions {
        let default = apps_domain
            .filter(|_| func.public)
            .map(|domain| deploy::default_hostname(name, label, domain));
        for hostname in func.host.iter().chain(&default) {
            nodes.push(json!({ "name": hostname, "kind": "ingress", "service": name, "own": func.host.as_ref() == Some(hostname) }));
            edges.push(json!({ "from": hostname, "to": name, "port": 443, "public": true }));
        }
        nodes.push(json!({
            "name": name,
            "kind": "function",
            "image": func.image,
            "host": func.host,
            "public": func.is_public(),
            "public_default": func.public,
            "max_memory": func.max_memory,
            "timeout_ms": func.timeout_ms,
            "max_concurrency": func.max_concurrency,
            "egress": func.egress,
            "schedule": func.schedule,
        }));
        edges.extend(func.uses.ports().into_iter().map(|(to, port)| {
            let is_bucket = s.buckets.contains_key(to);
            let is_db = s.databases.contains_key(to)
                || app.read_replica_primary(to).is_some()
                || app.pooler_primary(to).is_some();
            json!({ "from": name, "to": to, "port": (!is_bucket && !is_db).then_some(port), "bucket": is_bucket, "wit": is_db })
        }));
    }
    for (hostname, paths) in &s.routes {
        let owner = app.route_owners().into_iter().find(|(h, _)| h == hostname).map(|(_, s)| s);
        nodes.push(json!({ "name": hostname, "kind": "ingress", "service": owner, "own": true, "routes": paths }));
        for (path, to) in paths {
            edges.push(json!({ "from": hostname, "to": to, "port": 443, "public": true, "path": path }));
        }
    }
    for (name, job) in &s.jobs {
        nodes.push(json!({
            "name": name, "kind": "job", "image": job.image, "run": job.run, "schedule": job.schedule,
            "files": job.files.keys().collect::<Vec<_>>(),
            "secret_files": job.secret_files,
        }));
        edges.extend(job.uses.ports().into_iter().map(|(to, port)| {
            let is_bucket = s.buckets.contains_key(to);
            json!({ "from": name, "to": to, "port": (!is_bucket).then_some(port), "bucket": is_bucket })
        }));
    }
    for (name, db) in &s.databases {
        nodes.push(json!({
            "name": name, "kind": "database", "engine": db.engine.as_str(),
            "version": db.version(),
            "image": db.resolved_image().ok(),
            "storage": db.storage, "cpu": db.resources.cpu, "memory": db.resources.memory,
            "read_replicas": db.read_replicas,
            "read_service": (db.read_replicas > 0).then(|| fyrtal_spec::app::read_replica_service_name(name)),
            "pooler": db.pooler.as_ref().map(|p| json!({
                "mode": p.mode.as_str(),
                "max_client_conn": p.max_client_conn,
                "default_pool_size": p.default_pool_size,
                "replicas": p.replicas,
                "service": fyrtal_spec::app::pooler_service_name(name),
            })),
            "extensions": db.extensions,
            "backup": db.backup,
        }));
        if let Some(backup) = &db.backup {
            edges.push(json!({ "from": name, "to": backup.bucket, "backup": true }));
        }
    }
    for (name, bucket) in &s.buckets {
        nodes.push(json!({
            "name": name, "kind": "bucket",
            "external": bucket.is_external(),
            "endpoint": bucket.endpoint,
            "bucket": bucket.bucket,
            "region": bucket.region,
            "public": bucket.public,
            "max_size": bucket.max_size,
        }));
    }
    json!({ "nodes": nodes, "edges": edges, "secrets": s.secrets })
}

/// What a deploy does, in sentences a person can act on.
fn plan_notes(app: &Application, placed: &deploy::Placement) -> Vec<String> {
    let mut notes = Vec::new();
    let is_database = |name: &String| app.spec.databases.contains_key(name) || app.read_replica_primary(name).is_some();
    let mut seen = std::collections::BTreeSet::new();
    let mut lines = |filter: &dyn Fn(&String) -> bool, notes: &mut Vec<String>| {
        for name in placed.created.iter().chain(&placed.removed) {
            if !filter(name) || !seen.insert(name.clone()) {
                continue;
            }
            let (starts, stops) = (placed.created.contains(name), placed.removed.contains(name));
            let has_volume = app.spec.services.get(name).is_some_and(|svc| svc.volume.is_some());
            if let Some(primary) = app.read_replica_primary(name) {
                notes.push(match (starts, stops) {
                    (true, true) => format!("read replicas of database {primary} are updated on their volumes"),
                    (true, false) => format!("read replicas of database {primary} start streaming from the primary"),
                    (false, true) => format!("read replicas of database {primary} scale down; removed replica volumes are kept, detached"),
                    _ => continue,
                });
                continue;
            }
            if app.spec.functions.contains_key(name) {
                notes.push(match (starts, stops) {
                    (true, true) => format!("function {name} is updated atomically (scale-to-zero, 0.00 EUR/mo idle)"),
                    (true, false) => format!("function {name} is deployed (scale-to-zero, 0.00 EUR/mo idle)"),
                    (false, true) => format!("function {name} is removed"),
                    _ => continue,
                });
                continue;
            }
            notes.push(match (is_database(name), has_volume, starts, stops) {
                (true, _, true, true) => format!("database {name} restarts on its volume: connections to it are interrupted for a moment"),
                (true, _, true, false) => format!("database {name} is created; if its volume already exists, its data is used"),
                (false, true, true, true) => format!("service {name} restarts on its volume: connections to it are interrupted for a moment"),
                (false, true, true, false) => format!("service {name} gets a pod on its volume; if the volume already exists, its data is used"),
                (false, false, true, true) => format!("service {name} is replaced without interruption: new pods start, and the old ones stop once the new ones are healthy"),
                (false, false, true, false) => format!("service {name} gets new pods"),
                (_, _, false, true) if app.spec.services.get(name).is_some_and(|s| s.replicas == 0) => {
                    format!("service {name} is scaled to 0 (paused); its configuration, ports, and volumes are kept")
                }
                (_, _, false, true) if app.spec.services.contains_key(name) => format!("service {name} loses replicas"),
                (_, _, false, true) => format!("{name} is stopped; if it had a volume, its volume is kept, detached"),
                _ => continue,
            });
        }
    };
    // In the order things happen: databases, jobs, services.
    lines(&|n| is_database(n), &mut notes);
    for job in &placed.jobs {
        notes.push(format!("job {job} runs first; if it fails, nothing is replaced"));
    }
    lines(&|n| !is_database(n), &mut notes);
    for hostname in &placed.hostnames {
        notes.push(format!("https://{hostname} leads to the project once its certificate is issued"));
    }
    if let Some(logs) = &app.spec.logs {
        if let Some(loki) = &logs.loki {
            notes.push(format!("the logs of every pod are also sent to service {loki}, as Loki takes them; no pod is replaced for that"));
        } else if let Some(vlogs) = &logs.victoria_logs {
            notes.push(format!("the logs of every pod are also sent to service {vlogs}, as VictoriaLogs takes them; no pod is replaced for that"));
        } else if let Some(url) = &logs.url {
            let fmt = logs.format.unwrap_or_default().as_str();
            notes.push(format!("the logs of every pod are shipped externally to {url} ({fmt}); no pod is replaced for that"));
        }
    }
    notes
}

#[derive(Default, Clone, Copy)]
pub(crate) struct ApplyOptions {
    /// When set, refuses with 409 Conflict unless the project's current revision
    /// (checked inside the project lock) equals this value.
    pub(crate) based_on: Option<i32>,
    /// Set by `approve_change` when a human approves a queued destructive change.
    pub(crate) approving_id: Option<Uuid>,
}

async fn put_spec(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(q): Query<ApplyQuery>,
    body: String,
) -> ApiResult<Response> {
    let (actor, org) = user(&state, &headers, WRITE).await?;
    let answer = apply_spec_inner(&state, &actor, org, &name, &body, q.dry_run, ApplyOptions::default()).await?;
    let status = if answer.get("status").and_then(Value::as_str) == Some("waiting_for_approval") {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(answer)).into_response())
}

pub(crate) async fn apply_spec_inner(
    state: &AppState,
    actor: &Actor,
    org: Uuid,
    name: &str,
    body: &str,
    dry_run: bool,
    opts: ApplyOptions,
) -> ApiResult<Value> {
    if !actor.can_access_project(name) {
        return Err(ApiError::new(StatusCode::NOT_FOUND, format!("no project named {name:?}")));
    }
    let app = Application::parse(body).map_err(|e| ApiError {
        status: StatusCode::UNPROCESSABLE_ENTITY,
        message: "the spec is not valid".to_string(),
        problems: e.0,
    })?;
    let caps = crate::rbac::caps(state, actor).await?;
    // The environment the spec asks for, which may not be the one the project is in now:
    // moving a project into `production` needs the right to deploy there.
    crate::rbac::allow(actor, &caps, &app.spec.environment, "developer")?;
    if app.name() != name {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("metadata.name is {:?} but the request is for project {name:?}", app.name()),
        ));
    }
    let need = app.reservation();

    let mut tx = state.pool.begin().await?;
    deploy::lock_project(&mut tx, org, name).await?;
    let project = deploy::ensure_project(&mut tx, state, org, name).await?;

    // Load the running spec under the project lock and fail closed if it cannot be parsed.
    let running_text = deploy::current_spec(&mut tx, &project).await?;
    let running: Option<Application> = match running_text.as_deref() {
        Some(text) => Some(Application::parse(text).map_err(|e| {
            eprintln!("fyrtal-control: running spec for project {name:?} could not be parsed: {:?}", e.0);
            ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "running project spec cannot be parsed")
        })?),
        None => None,
    };

    // Per-environment RBAC on the project's *current* environment as well, so a member
    // capped to viewer in `production` cannot modify a production project by changing
    // `spec.environment` to `staging` (via either MCP or REST).
    if let Some(current) = &running {
        crate::rbac::allow(actor, &caps, &current.spec.environment, "developer")?;
    }

    // Optimistic concurrency check inside the project lock so concurrent applies cannot race.
    if let Some(expected) = opts.based_on {
        if project.revision != expected {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                format!(
                    "The spec is at revision {}, not {expected}; read it again with get_spec before applying",
                    project.revision
                ),
            ));
        }
    }

    let same_spec = running_text.as_deref() == Some(body);
    // The same spec again is a new attempt only if the last one did not get through.
    let last_ended_badly = sqlx::query("SELECT state FROM deploys WHERE project_id = $1 ORDER BY id DESC LIMIT 1")
        .bind(project.id)
        .fetch_optional(&mut *tx)
        .await?
        .is_some_and(|r| matches!(r.get::<String, _>(0).as_str(), "failed" | "cancelled"));
    if same_spec && !last_ended_badly {
        return Ok(json!({
            "project": name, "revision": project.revision, "changed": false, "applied": false,
            "plan": { "create": [], "remove": [], "jobs": [], "notes": ["this is the spec that is already running"] },
            "graph": graph(&app, state.apps_domain.as_deref(), &actor.hostname_label(name)),
        }));
    }

    // A database's data must stay usable under the new spec (hard-blocked for humans AND agents
    // before the approval gate so an un-approvable change is never queued in pending_approvals).
    if let Some(current) = &running {
        let problems = app.unsafe_database_changes(current);
        if !problems.is_empty() {
            return Err(ApiError::with_problems(StatusCode::CONFLICT, "this would make a database's data unusable", problems));
        }
    }

    let destructive_reasons = running
        .as_ref()
        .map(|current| app.destructive_changes(current))
        .unwrap_or_default();
    let needs_approval = actor.agent && !destructive_reasons.is_empty() && opts.approving_id.is_none();

    let previous_cost: f64 = sqlx::query("SELECT cpu, memory_mb, volume_mb FROM projects WHERE id = $1")
        .bind(project.id)
        .fetch_one(&mut *tx)
        .await
        .map(|r| state.prices.monthly(r.get("cpu"), r.get::<i64, _>("memory_mb") as f64, r.get::<i64, _>("volume_mb") as f64))?;

    // Pods never start without the secrets their spec lists, so a deploy that
    // names a secret nobody has set is refused here, before anything changes.
    let known = deploy::secret_versions(&mut tx, project.id).await?;
    let missing: Vec<String> = app
        .spec
        .secrets
        .iter()
        .filter(|s| !known.contains_key(*s))
        .map(|s| format!("secret {s} is listed in the spec but has no value"))
        .collect();
    if !missing.is_empty() {
        return Err(ApiError {
            status: StatusCode::CONFLICT,
            message: "the spec needs secrets that are not set".to_string(),
            problems: missing,
        });
    }

    // When an agent submits a destructive change, run planning inside a savepoint so we
    // capture the exact validated plan without committing any revision, pods, or deploy.
    if needs_approval && !dry_run {
        sqlx::query("SAVEPOINT fyrtal_agent_plan").execute(&mut *tx).await?;
    }

    // A new spec is numbered after the highest revision there is, not after the one
    // running: a deploy that failed went back to the revision before it, and its own
    // number stays taken.
    // The spec of a revision that failed, applied again, is another attempt at that revision.
    let failed_before: Option<i32> = if same_spec {
        None
    } else {
        sqlx::query("SELECT number FROM revisions WHERE project_id = $1 AND number > $2 AND spec = $3 ORDER BY number DESC LIMIT 1")
            .bind(project.id)
            .bind(project.revision)
            .bind(body)
            .fetch_optional(&mut *tx)
            .await?
            .map(|r| r.get(0))
    };
    let retry = same_spec || failed_before.is_some();
    let revision: i32 = match failed_before {
        Some(number) => number,
        None if same_spec => project.revision,
        None => sqlx::query("SELECT COALESCE(max(number), 0) + 1 FROM revisions WHERE project_id = $1").bind(project.id).fetch_one(&mut *tx).await?.get(0),
    };
    if !retry {
        sqlx::query("INSERT INTO revisions (project_id, number, spec, created_by) VALUES ($1, $2, $3, $4)")
            .bind(project.id)
            .bind(revision)
            .bind(body)
            .bind(actor.token_id)
            .execute(&mut *tx)
            .await?;
    }
    let request = deploy::Request {
        reason: if retry { "retry" } else { "spec" },
        run_jobs: true,
        move_to: None,
        actor: &actor.name,
    };
    let placed = deploy::start_deploy(&mut tx, state, &project, name, &app, revision, request).await?;
    let mut answer = json!({
        "project": name,
        "revision": revision,
        "changed": true,
        "applied": !dry_run && !needs_approval,
        "deploy": placed.deploy,
        "host": placed.host,
        "hosts": placed.hosts,
        "zone": placed.zone,
        "reserved": { "cpu": need.cpu, "memory_mb": need.memory_mb, "volume_mb": need.volume_mb },
        "cost": {
            "monthly": state.prices.breakdown(&app)["monthly"],
            "previous_monthly": previous_cost,
            "currency": crate::cost::CURRENCY,
        },
        "pods_created": placed.created.len(),
        "pods_removed": placed.removed.len(),
        "pods_kept": placed.kept,
        "plan": {
            "create": placed.created, "remove": placed.removed, "jobs": placed.jobs,
            "hostnames": placed.hostnames, "notes": plan_notes(&app, &placed),
        },
        "graph": graph(&app, state.apps_domain.as_deref(), &actor.hostname_label(name)),
        "not_yet_applied": app.not_yet_applied(),
    });
    if dry_run {
        if needs_approval {
            answer["requires_human_approval"] = json!(true);
            answer["approval_reasons"] = json!(destructive_reasons);
        }
        // The plan was produced by planning the deploy for real inside a
        // transaction that is now abandoned, so it is exactly what applying would do.
        tx.rollback().await?;
        return Ok(answer);
    }

    if needs_approval {
        sqlx::query("ROLLBACK TO SAVEPOINT fyrtal_agent_plan").execute(&mut *tx).await?;
        sqlx::query("RELEASE SAVEPOINT fyrtal_agent_plan").execute(&mut *tx).await?;

        // Deduplicate identical retries; otherwise supersede older pending approvals for this project.
        let existing_same: Option<Uuid> = sqlx::query(
            "SELECT id FROM pending_approvals
             WHERE project_id = $1 AND state = 'pending' AND based_on = $2 AND spec = $3
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(project.id)
        .bind(project.revision)
        .bind(body)
        .fetch_optional(&mut *tx)
        .await?
        .map(|r| r.get(0));

        let approval_id = match existing_same {
            Some(id) => id,
            None => {
                sqlx::query(
                    "UPDATE pending_approvals
                     SET state = 'superseded', decided_by = $2, decided_at = now()
                     WHERE project_id = $1 AND state = 'pending'",
                )
                .bind(project.id)
                .bind(&actor.name)
                .execute(&mut *tx)
                .await?;
                let id = Uuid::new_v4();
                sqlx::query(
                    "INSERT INTO pending_approvals
                        (id, org_id, project_id, project_name, based_on, spec, reasons, plan, requested_by, token_id)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
                )
                .bind(id)
                .bind(org)
                .bind(project.id)
                .bind(name)
                .bind(project.revision)
                .bind(body)
                .bind(json!(&destructive_reasons))
                .bind(&answer)
                .bind(&actor.name)
                .bind(actor.token_id)
                .execute(&mut *tx)
                .await?;
                db::audit(
                    &mut tx,
                    Some(actor.token_id),
                    &actor.name,
                    "approval.request",
                    name,
                    json!({ "approval_id": id, "based_on": project.revision, "reasons": destructive_reasons }),
                )
                .await?;
                id
            }
        };
        tx.commit().await?;
        let approval_url = crate::mcp::approval_url(state, name);
        return Ok(json!({
            "project": name,
            "status": "waiting_for_approval",
            "applied": false,
            "approval_id": approval_id,
            "based_on": project.revision,
            "reasons": destructive_reasons,
            "approval_url": approval_url,
            "message": "This change can lose data and requires a human to approve it in the console. Call wait_for_deploy to check status.",
        }));
    }

    state.hooks.may_deploy(&mut tx, org).await?;
    crate::scheduler::sync(&mut tx, project.id, &app).await?;
    // Any older undecided agent approvals are invalidated once a new spec applies.
    sqlx::query(
        "UPDATE pending_approvals
         SET state = 'superseded', decided_by = $2, decided_at = now()
         WHERE project_id = $1 AND state = 'pending' AND ($3::uuid IS NULL OR id <> $3)",
    )
    .bind(project.id)
    .bind(&actor.name)
    .bind(opts.approving_id)
    .execute(&mut *tx)
    .await?;
    // Settings that reach supervisors while pods run, such as where logs go, change with the spec even when no pod does.
    db::bump_for_project(&mut tx, project.id).await?;
    db::audit(
        &mut tx,
        Some(actor.token_id),
        &actor.name,
        "project.apply",
        name,
        json!({ "revision": revision, "deploy": placed.deploy, "host": placed.host, "pods_created": placed.created.len(), "pods_removed": placed.removed.len() }),
    )
    .await?;
    tx.commit().await?;
    state.rollout.notify_one();
    state.certificates.notify_one();
    Ok(answer)
}

/// A deploy as the API shows it.
pub(crate) fn deploy_json(r: &sqlx::postgres::PgRow) -> Value {
    json!({
        // The project's own count of deploys.
        "id": r.get::<i32, _>("number"),
        "revision": r.get::<i32, _>("revision"),
        "reason": r.get::<String, _>("reason"),
        "state": r.get::<String, _>("state"),
        "phase": r.get::<String, _>("phase"),
        "step": r.get::<Option<String>, _>("step"),
        "message": r.get::<Option<String>, _>("message"),
        "by": r.get::<String, _>("created_by"),
        "events": r.get::<Value, _>("events"),
        "started_at": r.get::<f64, _>("started_at"),
        "finished_at": r.get::<Option<f64>, _>("finished_at"),
    })
}

pub(crate) const DEPLOYS: &str = "
    SELECT number, revision, reason, state, phase, step, message, created_by, events,
           extract(epoch FROM started_at)::double precision AS started_at,
           extract(epoch FROM finished_at)::double precision AS finished_at
    FROM deploys WHERE project_id = $1 ORDER BY id DESC";

pub(crate) async fn list_deploys(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult<Json<Value>> {
    let (_, org) = user(&state, &headers, READ).await?;
    let project = project_id(&state, org, &name).await?;
    let deploys: Vec<Value> = sqlx::query(sqlx::AssertSqlSafe(format!("{DEPLOYS} LIMIT 50")))
        .bind(project)
        .fetch_all(&state.pool)
        .await?
        .iter()
        .map(deploy_json)
        .collect();
    Ok(Json(json!({ "project": name, "deploys": deploys })))
}

#[derive(Deserialize, Default)]
struct RestartBody {
    /// Optional single service to rolling-restart; when omitted, restarts every service in the project.
    #[serde(default)]
    service: Option<String>,
}

/// Rolling-restarts one service (or every service) of a project without restarting databases,
/// clearing cached image pull markers so updated mutable tags are freshly pulled.
async fn restart_project(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    body: Option<Json<RestartBody>>,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, WRITE).await?;
    let target_service = body.and_then(|Json(b)| b.service).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());

    let mut tx = state.pool.begin().await?;
    deploy::lock_project(&mut tx, org, &name).await?;
    let project_row = sqlx::query("SELECT id, host_id, revision, placement, service_restarts FROM projects WHERE org_id = $1 AND name = $2")
        .bind(org)
        .bind(&name)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no project named {name:?}")))?;
    let project = deploy::Project::from_row(&project_row);
    if deploy::running_deploy(&mut tx, project.id).await?.is_some() {
        return Err(ApiError::new(StatusCode::CONFLICT, "a deploy is already running; wait for it to finish or cancel it first"));
    }
    let spec_text = deploy::current_spec(&mut tx, &project)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "this project has no running spec yet"))?;
    let app = Application::parse(&spec_text).map_err(|e| ApiError::with_problems(StatusCode::UNPROCESSABLE_ENTITY, "running spec cannot be parsed", e.0))?;
    crate::rbac::allow(&actor, &crate::rbac::caps(&state, &actor).await?, &app.spec.environment, "developer")?;
    state.hooks.may_deploy(&mut tx, org).await?;

    let mut restarts: BTreeMap<String, i32> = serde_json::from_value(project_row.get::<Value, _>("service_restarts")).unwrap_or_default();
    let targets: Vec<String> = match &target_service {
        Some(svc) => {
            if !app.spec.services.contains_key(svc) {
                return Err(ApiError::new(StatusCode::NOT_FOUND, format!("project {name:?} has no service {svc:?}")));
            }
            vec![svc.clone()]
        }
        None => {
            if app.spec.services.is_empty() {
                return Err(ApiError::new(StatusCode::CONFLICT, "this project declares no services to restart"));
            }
            app.spec.services.keys().cloned().collect()
        }
    };
    let mut images: Vec<String> = Vec::new();
    for svc in &targets {
        let next = restarts.get(svc).copied().unwrap_or(0).saturating_add(1);
        restarts.insert(svc.clone(), next);
        if let Some(s) = app.spec.services.get(svc) {
            images.push(s.image.clone());
        }
    }
    images.sort();
    images.dedup();
    sqlx::query("UPDATE projects SET service_restarts = $2 WHERE id = $1")
        .bind(project.id)
        .bind(serde_json::to_value(&restarts).unwrap_or_else(|_| json!({})))
        .execute(&mut *tx)
        .await?;

    let active_hosts: Vec<Uuid> = sqlx::query("SELECT id FROM hosts WHERE zone = $1 AND state = 'active'")
        .bind(&app.spec.zone)
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .map(|r| r.get(0))
        .collect();

    let request = deploy::Request {
        reason: "restart",
        run_jobs: false,
        move_to: None,
        actor: &actor.name,
    };
    let placed = deploy::start_deploy(&mut tx, &state, &project, &name, &app, project.revision, request).await?;
    db::bump_for_project(&mut tx, project.id).await?;
    db::audit(
        &mut tx,
        Some(actor.token_id),
        &actor.name,
        "project.restart",
        &name,
        json!({ "services": targets, "deploy": placed.deploy, "revision": project.revision }),
    )
    .await?;
    tx.commit().await?;

    let sample_identity = fyrtal_pki::service_identity(&project.id.simple().to_string(), &app.spec.environment, "s");
    let scope = fyrtal_pki::scope_of(&sample_identity).unwrap_or_default().to_string();
    for hid in active_hosts {
        state.requests.tell(hid, json!({ "kind": "forget_images", "scope": scope, "images": images }));
    }
    state.changed.notify_waiters();
    state.rollout.notify_one();
    Ok(Json(json!({
        "project": name,
        "services": targets,
        "revision": project.revision,
        "deploy": placed.deploy,
        "pods_created": placed.created.len(),
        "pods_removed": placed.removed.len(),
    })))
}

#[derive(Deserialize, Default)]
struct RollbackBody {
    /// Revision number to roll back to; defaults to the most recent earlier successful revision.
    #[serde(default)]
    revision: Option<i32>,
}

/// Rolls a project back to a previous revision (creating a new monotonic revision
/// carrying that spec) without re-running deploy-time migration jobs.
async fn rollback_project(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    body: Option<Json<RollbackBody>>,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, WRITE).await?;
    let requested = body.and_then(|Json(b)| b.revision);

    let mut tx = state.pool.begin().await?;
    deploy::lock_project(&mut tx, org, &name).await?;
    let project_row = sqlx::query("SELECT id, host_id, revision, placement FROM projects WHERE org_id = $1 AND name = $2")
        .bind(org)
        .bind(&name)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no project named {name:?}")))?;
    let project = deploy::Project::from_row(&project_row);
    if deploy::running_deploy(&mut tx, project.id).await?.is_some() {
        return Err(ApiError::new(StatusCode::CONFLICT, "a deploy is already running; wait for it to finish or cancel it first"));
    }

    let (target_revision, target_spec): (i32, String) = match requested {
        Some(rev) => {
            if rev == project.revision {
                return Err(ApiError::new(StatusCode::CONFLICT, format!("project {name:?} is already on revision {rev}")));
            }
            let row = sqlx::query("SELECT number, spec FROM revisions WHERE project_id = $1 AND number = $2")
                .bind(project.id)
                .bind(rev)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("project {name:?} has no revision {rev}")))?;
            (row.get("number"), row.get("spec"))
        }
        None => {
            let row = sqlx::query(
                "SELECT r.number, r.spec
                 FROM revisions r
                 WHERE r.project_id = $1 AND r.number < $2
                   AND EXISTS (
                       SELECT 1 FROM deploys d
                       WHERE d.project_id = r.project_id AND d.revision = r.number AND d.state = 'done'
                   )
                 ORDER BY r.number DESC LIMIT 1",
            )
            .bind(project.id)
            .bind(project.revision)
            .fetch_optional(&mut *tx)
            .await?;
            let row = match row {
                Some(r) => r,
                None => sqlx::query("SELECT number, spec FROM revisions WHERE project_id = $1 AND number < $2 ORDER BY number DESC LIMIT 1")
                    .bind(project.id)
                    .bind(project.revision)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "this project has no earlier revision to roll back to"))?,
            };
            (row.get("number"), row.get("spec"))
        }
    };

    let app = Application::parse(&target_spec).map_err(|e| {
        ApiError::with_problems(StatusCode::UNPROCESSABLE_ENTITY, format!("revision {target_revision} cannot be parsed"), e.0)
    })?;
    crate::rbac::allow(&actor, &crate::rbac::caps(&state, &actor).await?, &app.spec.environment, "developer")?;
    let running = deploy::current_spec(&mut tx, &project).await?.and_then(|text| Application::parse(&text).ok());
    if let Some(running) = running.as_ref() {
        let problems = app.unsafe_database_changes(running);
        if !problems.is_empty() {
            return Err(ApiError::with_problems(StatusCode::CONFLICT, "rolling back would make a database's data unusable", problems));
        }
    }
    check_agent_rollback(&actor, &app, running.as_ref())?;
    let known = deploy::secret_versions(&mut tx, project.id).await?;
    let missing: Vec<String> = app
        .spec
        .secrets
        .iter()
        .filter(|s| !known.contains_key(*s))
        .map(|s| format!("secret {s} is listed in revision {target_revision} but has no value"))
        .collect();
    if !missing.is_empty() {
        return Err(ApiError::with_problems(StatusCode::CONFLICT, "the target revision needs secrets that are not set", missing));
    }
    state.hooks.may_deploy(&mut tx, org).await?;

    let new_revision: i32 = sqlx::query("SELECT COALESCE(max(number), 0) + 1 FROM revisions WHERE project_id = $1")
        .bind(project.id)
        .fetch_one(&mut *tx)
        .await?
        .get(0);
    sqlx::query("INSERT INTO revisions (project_id, number, spec, created_by) VALUES ($1, $2, $3, $4)")
        .bind(project.id)
        .bind(new_revision)
        .bind(&target_spec)
        .bind(actor.token_id)
        .execute(&mut *tx)
        .await?;

    let request = deploy::Request {
        reason: "rollback",
        run_jobs: false,
        move_to: None,
        actor: &actor.name,
    };
    let placed = deploy::start_deploy(&mut tx, &state, &project, &name, &app, new_revision, request).await?;
    sqlx::query(
        "UPDATE pending_approvals
         SET state = 'superseded', decided_by = $2, decided_at = now()
         WHERE project_id = $1 AND state = 'pending'",
    )
    .bind(project.id)
    .bind(&actor.name)
    .execute(&mut *tx)
    .await?;
    crate::scheduler::sync(&mut tx, project.id, &app).await?;
    db::bump_for_project(&mut tx, project.id).await?;
    db::audit(
        &mut tx,
        Some(actor.token_id),
        &actor.name,
        "project.rollback",
        &name,
        json!({
            "from_revision": project.revision,
            "target_revision": target_revision,
            "revision": new_revision,
            "deploy": placed.deploy,
        }),
    )
    .await?;
    tx.commit().await?;
    state.changed.notify_waiters();
    state.rollout.notify_one();
    state.certificates.notify_one();
    Ok(Json(json!({
        "project": name,
        "from_revision": project.revision,
        "target_revision": target_revision,
        "revision": new_revision,
        "deploy": placed.deploy,
        "pods_created": placed.created.len(),
        "pods_removed": placed.removed.len(),
    })))
}

#[derive(Deserialize)]
struct ScaleBody {
    service: String,
    replicas: u32,
}

/// Scales a single service's replica count (including `0` to pause it) by
/// producing a new revision from the running spec and starting a deploy.
async fn scale_service(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<ScaleBody>,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, WRITE).await?;
    let service = body.service.trim().to_string();
    if service.is_empty() {
        return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "service name is required"));
    }

    let mut tx = state.pool.begin().await?;
    deploy::lock_project(&mut tx, org, &name).await?;
    let project_row = sqlx::query("SELECT id, host_id, revision, placement FROM projects WHERE org_id = $1 AND name = $2")
        .bind(org)
        .bind(&name)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no project named {name:?}")))?;
    let project = deploy::Project::from_row(&project_row);
    if deploy::running_deploy(&mut tx, project.id).await?.is_some() {
        return Err(ApiError::new(StatusCode::CONFLICT, "a deploy is already running; wait for it to finish or cancel it first"));
    }
    let spec_text = deploy::current_spec(&mut tx, &project)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "this project has no running spec yet"))?;
    let mut app = Application::parse(&spec_text)
        .map_err(|e| ApiError::with_problems(StatusCode::UNPROCESSABLE_ENTITY, "running spec cannot be parsed", e.0))?;
    crate::rbac::allow(&actor, &crate::rbac::caps(&state, &actor).await?, &app.spec.environment, "developer")?;
    let Some(svc) = app.spec.services.get_mut(&service) else {
        return Err(ApiError::new(StatusCode::NOT_FOUND, format!("project {name:?} has no service {service:?}")));
    };
    let previous_replicas = svc.replicas;
    if previous_replicas == body.replicas {
        return Ok(Json(json!({
            "project": name,
            "service": service,
            "previous_replicas": previous_replicas,
            "replicas": body.replicas,
            "revision": project.revision,
            "changed": false,
        })));
    }
    svc.replicas = body.replicas;
    let new_yaml = app
        .to_yaml()
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, format!("cannot serialize scaled spec: {e}")))?;
    let validated = Application::parse(&new_yaml)
        .map_err(|e| ApiError::with_problems(StatusCode::UNPROCESSABLE_ENTITY, "scaled spec is not valid", e.0))?;
    state.hooks.may_deploy(&mut tx, org).await?;

    let new_revision: i32 = sqlx::query("SELECT COALESCE(max(number), 0) + 1 FROM revisions WHERE project_id = $1")
        .bind(project.id)
        .fetch_one(&mut *tx)
        .await?
        .get(0);
    sqlx::query("INSERT INTO revisions (project_id, number, spec, created_by) VALUES ($1, $2, $3, $4)")
        .bind(project.id)
        .bind(new_revision)
        .bind(&new_yaml)
        .bind(actor.token_id)
        .execute(&mut *tx)
        .await?;

    let request = deploy::Request {
        reason: "scale",
        run_jobs: false,
        move_to: None,
        actor: &actor.name,
    };
    let placed = deploy::start_deploy(&mut tx, &state, &project, &name, &validated, new_revision, request).await?;
    db::bump_for_project(&mut tx, project.id).await?;
    db::audit(
        &mut tx,
        Some(actor.token_id),
        &actor.name,
        "project.scale",
        &name,
        json!({
            "service": service,
            "previous_replicas": previous_replicas,
            "replicas": body.replicas,
            "revision": new_revision,
            "deploy": placed.deploy,
        }),
    )
    .await?;
    tx.commit().await?;
    state.changed.notify_waiters();
    state.rollout.notify_one();
    Ok(Json(json!({
        "project": name,
        "service": service,
        "previous_replicas": previous_replicas,
        "replicas": body.replicas,
        "revision": new_revision,
        "changed": true,
        "deploy": placed.deploy,
        "pods_created": placed.created.len(),
        "pods_removed": placed.removed.len(),
    })))
}

/// Stops the deploy that is going on. Pods that already serve stay; what the
/// deploy had only reserved or started is given back.
pub(crate) async fn cancel_deploy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, WRITE).await?;
    let project = project_id(&state, org, &name).await?;
    let mut tx = state.pool.begin().await?;
    deploy::lock_project(&mut tx, org, &name).await?;
    let Some((id, phase)) = deploy::running_deploy(&mut tx, project).await? else {
        return Err(ApiError::new(StatusCode::CONFLICT, format!("project {name:?} has no deploy going on")));
    };
    crate::rollout::end(&mut tx, &state, id, project, "cancelled", &format!("by {}", actor.name))
        .await
        .map_err(|e| {
            eprintln!("fyrtal-control: cannot cancel a deploy: {e:#}");
            ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        })?;
    db::audit(&mut tx, Some(actor.token_id), &actor.name, "deploy.cancel", &name, json!({ "deploy": id, "phase": phase })).await?;
    tx.commit().await?;
    state.changed.notify_waiters();
    Ok(Json(json!({ "project": name, "deploy": id, "cancelled": true })))
}

pub(crate) async fn list_projects(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, READ).await?;
    let caps = crate::rbac::caps(&state, &actor).await?;
    let rows = sqlx::query(
        "SELECT p.name, p.revision, p.cpu, p.memory_mb, p.volume_mb, h.name AS host, h.zone,
                (SELECT count(*) FROM pods WHERE project_id = p.id) AS pods,
                (SELECT spec FROM revisions WHERE project_id = p.id AND number = p.revision) AS spec
         FROM projects p LEFT JOIN hosts h ON h.id = p.host_id
         WHERE p.org_id = $1 ORDER BY p.name",
    )
    .bind(org)
    .fetch_all(&state.pool)
    .await?;
    let projects: Vec<Value> = rows
        .iter()
        .filter_map(|r| {
            let name: String = r.get("name");
            if !actor.can_access_project(&name) {
                return None;
            }
            let environment = r.get::<Option<String>, _>("spec").and_then(|s| Application::parse(&s).ok()).map(|app| app.spec.environment);
            // An environment the person may not see is left out, as if its projects were not there.
            if environment.as_deref().is_some_and(|e| !crate::rbac::sees(&actor, &caps, e)) {
                return None;
            }
            Some(json!({
                "name": name,
                "environment": environment,
                "revision": r.get::<i32, _>("revision"),
                "host": r.get::<Option<String>, _>("host"),
                "zone": r.get::<Option<String>, _>("zone"),
                "pods": r.get::<i64, _>("pods"),
                "reserved": { "cpu": r.get::<f64, _>("cpu"), "memory_mb": r.get::<i64, _>("memory_mb") },
                "cost_monthly": state.prices.monthly(
                    r.get("cpu"),
                    r.get::<i64, _>("memory_mb") as f64,
                    r.get::<i64, _>("volume_mb") as f64,
                ),
            }))
        })
        .collect();
    Ok(Json(json!({ "projects": projects })))
}

pub(crate) async fn get_project(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, READ).await?;
    let p = sqlx::query(
        "SELECT p.id, p.revision, p.cpu, p.memory_mb, p.volume_mb, h.name AS host, h.zone, h.arch,
                (SELECT spec FROM revisions WHERE project_id = p.id AND number = p.revision) AS spec
         FROM projects p LEFT JOIN hosts h ON h.id = p.host_id
         WHERE p.org_id = $1 AND p.name = $2",
    )
    .bind(org)
    .bind(&name)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no project named {name:?}")))?;

    let pods = sqlx::query(
        "SELECT p.id, p.service, p.idx, p.revision, p.address, p.service_address, p.status, p.kind, p.state, p.leaving,
                p.spec->'resources' AS resources,
                h.name AS host, h.down_since IS NOT NULL AS host_down, COALESCE(p.status_at > p.state_at, false) AS fresh,
                extract(epoch FROM now() - p.status_at)::double precision AS status_age
         FROM pods p JOIN hosts h ON h.id = p.host_id
         WHERE p.project_id = $1 AND p.state <> 'planned' ORDER BY p.kind, p.service, p.idx, p.id",
    )
    .bind(p.get::<Uuid, _>("id"))
    .fetch_all(&state.pool)
    .await?;
    let pods: Vec<Value> = pods
        .iter()
        .map(|r| {
            // The newest report is in memory; the database has the last one that changed something.
            let id: String = r.get("id");
            let (status, age) = match state.live.pod(&id) {
                Some((status, age)) => (Some(status), Some(age)),
                None => (r.get::<Option<Value>, _>("status"), r.get::<Option<f64>, _>("status_age")),
            };
            let field = |key: &str| status.as_ref().and_then(|s| s.get(key)).cloned().unwrap_or(Value::Null);
            let host_down: bool = r.get("host_down");
            json!({
                "id": id,
                "service": r.get::<String, _>("service"),
                "kind": r.get::<String, _>("kind"),
                // Where the pod is in a deploy: starting, active or draining.
                "state": r.get::<String, _>("state"),
                "leaving": r.get::<bool, _>("leaving"),
                "host": r.get::<String, _>("host"),
                "index": r.get::<i32, _>("idx"),
                "revision": r.get::<i32, _>("revision"),
                "address": r.get::<String, _>("address"),
                "service_address": r.get::<Option<String>, _>("service_address"),
                // "pending" until the host's agent has reported on the pod.
                // "lost" while its host is not heard from: what it last said is no longer known to be so.
                "phase": if host_down { json!("lost") } else if status.is_some() { field("phase") } else { json!("pending") },
                "health": if host_down { json!("unknown") } else { field("health") },
                "host_down": host_down,
                "restarts": field("restarts"),
                "last_exit_code": field("last_exit_code"),
                "last_exit_reason": field("last_exit_reason"),
                // vCPU and memory in use, as last measured on the host.
                "usage": field("usage"),
                "traffic": field("traffic"),
                "resources": r.get::<Option<Value>, _>("resources"),
                "error": field("error"),
                "status_age_secs": age.map(f64::round),
            })
        })
        .collect();

    let flows = flows(&pods);
    let volumes: Vec<Value> = sqlx::query(sqlx::AssertSqlSafe(format!("{VOLUMES} WHERE v.project_id = $1 ORDER BY v.name")))
        .bind(p.get::<Uuid, _>("id"))
        .fetch_all(&state.pool)
        .await?
        .iter()
        .map(volume_json)
        .collect();

    let id: Uuid = p.get("id");
    let last_deploy: Option<Value> = sqlx::query(sqlx::AssertSqlSafe(format!("{DEPLOYS} LIMIT 1")))
        .bind(id)
        .fetch_optional(&state.pool)
        .await?
        .as_ref()
        .map(deploy_json);
    let hostnames: Vec<Value> = sqlx::query(
        "SELECT hostname, service, kind, state, issuer, error,
                extract(epoch FROM not_after)::double precision AS not_after
         FROM hostnames WHERE project_id = $1 ORDER BY hostname",
    )
    .bind(id)
    .fetch_all(&state.pool)
    .await?
    .iter()
    .map(|r| {
        let hostname: String = r.get("hostname");
        let kind: String = r.get("kind");
        let acme_cname = acme_cname_for(state.acme_dns_zone.as_deref(), id, &hostname, &kind);
        json!({
            "hostname": hostname,
            "service": r.get::<String, _>("service"),
            "kind": kind,
            // pending, issued or failed
            "certificate": r.get::<String, _>("state"),
            // "acme" for a public authority, "own" for this installation's.
            "issuer": r.get::<Option<String>, _>("issuer"),
            "error": r.get::<Option<String>, _>("error"),
            "not_after": r.get::<Option<f64>, _>("not_after"),
            "acme_cname": acme_cname,
        })
    })
    .collect();
    let buckets: Vec<Value> = sqlx::query(
        "SELECT id, name, external, endpoint, bucket_name, region, public, max_size_mb, state
         FROM buckets WHERE project_id = $1 ORDER BY name",
    )
    .bind(id)
    .fetch_all(&state.pool)
    .await?
    .iter()
    .map(|r| {
        json!({
            "id": r.get::<String, _>("id"),
            "name": r.get::<String, _>("name"),
            "external": r.get::<bool, _>("external"),
            "endpoint": r.get::<String, _>("endpoint"),
            "bucket": r.get::<String, _>("bucket_name"),
            "region": r.get::<String, _>("region"),
            "public": r.get::<bool, _>("public"),
            "max_size_mb": r.get::<i64, _>("max_size_mb"),
            "state": r.get::<String, _>("state"),
        })
    })
    .collect();
    let jobs = crate::jobs::latest_runs(&state, id).await?;
    let functions: Vec<Value> = sqlx::query(
        "SELECT f.id, f.name, f.revision, f.service_address, f.state, f.leaving, f.spec, f.status,
                h.name AS host,
                extract(epoch FROM now() - f.status_at)::double precision AS status_age
         FROM functions f JOIN hosts h ON h.id = f.host_id
         WHERE f.project_id = $1 AND f.state <> 'planned' ORDER BY f.name, f.id",
    )
    .bind(id)
    .fetch_all(&state.pool)
    .await?
    .iter()
    .map(|r| {
        let spec: Value = r.get("spec");
        let status: Option<Value> = r.get("status");
        let field = |k: &str| status.as_ref().and_then(|s| s.get(k)).cloned().unwrap_or(Value::Null);
        json!({
            "id": r.get::<String, _>("id"),
            "name": r.get::<String, _>("name"),
            "state": r.get::<String, _>("state"),
            "leaving": r.get::<bool, _>("leaving"),
            "host": r.get::<String, _>("host"),
            "revision": r.get::<i32, _>("revision"),
            "service_address": r.get::<String, _>("service_address"),
            "image": spec["image"],
            "max_memory_mb": spec["max_memory_mb"],
            "timeout_ms": spec["timeout_ms"],
            "max_concurrency": spec["max_concurrency"],
            "phase": field("phase"),
            "health": field("health"),
            "digest": field("digest"),
            "requests_total": field("requests_total"),
            "errors_total": field("errors_total"),
            "timeouts_total": field("timeouts_total"),
            "oom_total": field("oom_total"),
            "error": field("error"),
            "status_age_secs": r.get::<Option<f64>, _>("status_age").map(f64::round),
        })
    })
    .collect();

    let spec: Option<String> = p.get("spec");
    let app = spec.as_deref().and_then(|s| Application::parse(s).ok());
    let not_yet_applied = app.as_ref().map(|a| a.not_yet_applied()).unwrap_or_default();
    let monthly = state.prices.monthly(
        p.get("cpu"),
        p.get::<i64, _>("memory_mb") as f64,
        p.get::<i64, _>("volume_mb") as f64,
    );
    let mut project_hosts: Vec<String> = pods
        .iter()
        .filter_map(|p| p["host"].as_str().map(str::to_string))
        .collect();
    project_hosts.sort();
    project_hosts.dedup();
    Ok(Json(json!({
        "project": name,
        "revision": p.get::<i32, _>("revision"),
        "host": p.get::<Option<String>, _>("host"),
        "hosts": project_hosts,
        "zone": p.get::<Option<String>, _>("zone"),
        "arch": p.get::<Option<String>, _>("arch"),
        "reserved": {
            "cpu": p.get::<f64, _>("cpu"),
            "memory_mb": p.get::<i64, _>("memory_mb"),
            "volume_mb": p.get::<i64, _>("volume_mb"),
        },
        "spec": spec,
        "graph": app.as_ref().map(|a| graph(a, state.apps_domain.as_deref(), &actor.hostname_label(&name))),
        // Resource by resource when the spec can be read; the plain total otherwise.
        "cost": app
            .as_ref()
            .map(|a| state.prices.breakdown(a))
            .unwrap_or_else(|| json!({ "monthly": monthly, "currency": crate::cost::CURRENCY, "items": [] })),
        "pods": pods,
        "functions": functions,
        // What flows along each connection right now, added up over the pods of the calling service.
        "flows": flows,
        "volumes": volumes,
        "buckets": buckets,
        "deploy": last_deploy,
        "hostnames": hostnames,
        "edge_hostname": state.edge_hostname.as_deref(),
        "acme_dns_zone": state.acme_dns_zone.as_deref(),
        "s3_managed": state.s3_endpoint.is_some(),
        "jobs": jobs,
        "schedules": crate::scheduler::of_project(&state, id).await?,
        "approvals": crate::mcp::pending_approvals_for_project(&state, id).await?,
        "not_yet_applied": not_yet_applied,
    })))
}

/// Traffic per connection of the map: from each service to each thing it
/// uses, and from the public to each service, summed over the service's pods.
fn flows(pods: &[Value]) -> Vec<Value> {
    let mut total: BTreeMap<(String, String), [f64; 5]> = BTreeMap::new();
    let mut add = |from: &str, to: &str, flow: &Value, outward: bool| {
        let get = |key: &str| flow.get(key).and_then(Value::as_f64).unwrap_or(0.0);
        // Seen from the caller: what it sends, and what comes back.
        let (sent, received) = if outward { ("from_app_bps", "to_app_bps") } else { ("to_app_bps", "from_app_bps") };
        let sums = total.entry((from.to_string(), to.to_string())).or_default();
        for (slot, value) in sums.iter_mut().zip([get("open"), get(sent), get(received), get("failed"), get("opened_per_sec")]) {
            *slot += value;
        }
    };
    for pod in pods {
        let (Some(service), Some(traffic)) = (pod["service"].as_str(), pod.get("traffic").filter(|t| t.is_object())) else {
            continue;
        };
        for (to, flow) in traffic.get("uses").and_then(Value::as_object).into_iter().flatten() {
            add(service, to, flow, true);
        }
        // Only for services the public has actually reached.
        if let Some(public) = traffic.get("public").filter(|f| f.get("opened").and_then(Value::as_u64).unwrap_or(0) > 0) {
            add("public", service, public, false);
        }
    }
    total
        .into_iter()
        .map(|((from, to), [open, sent, received, failed, per_sec])| {
            // Requests, errors and duration, where the supervisor sees HTTP: from the public.
            let http = if from == "public" { crate::prom::http_summary(pods, &to) } else { None };
            json!({
                "from": from, "to": to, "open": open as u64, "failed": failed as u64,
                "sent_bps": sent, "received_bps": received, "opened_per_sec": per_sec,
                "http": http,
            })
        })
        .collect()
}

async fn delete_project(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, OWNER).await?;
    let mut tx = state.pool.begin().await?;
    deploy::lock_project(&mut tx, org, &name).await?;
    // Its hosts are told before the rows that name them are gone.
    if let Some(id) = sqlx::query("SELECT id FROM projects WHERE org_id = $1 AND name = $2")
        .bind(org)
        .bind(&name)
        .fetch_optional(&mut *tx)
        .await?
    {
        let project_id: Uuid = id.get(0);
        db::bump_for_project(&mut tx, project_id).await?;
        sqlx::query("UPDATE volumes SET state = 'detached' WHERE project_id = $1")
            .bind(project_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE buckets SET state = 'detached' WHERE project_id = $1")
            .bind(project_id)
            .execute(&mut *tx)
            .await?;
    }
    let row = sqlx::query("DELETE FROM projects WHERE org_id = $1 AND name = $2 RETURNING host_id, revision")
        .bind(org)
        .bind(&name)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no project named {name:?}")))?;
    db::audit(
        &mut tx,
        Some(actor.token_id),
        &actor.name,
        "project.delete",
        &name,
        json!({ "last_revision": row.get::<i32, _>("revision") }),
    )
    .await?;
    tx.commit().await?;
    state.changed.notify_waiters();
    Ok(Json(json!({ "project": name, "deleted": true })))
}

// ---------- volumes ----------

const VOLUMES: &str = "
    SELECT v.id, v.name, v.size_mb, v.state, v.status, v.restore_id, v.restore_snapshot_ms, h.name AS host, h.zone, p.name AS project,
           extract(epoch FROM now())::double precision * 1000 AS now_ms,
           extract(epoch FROM now() - v.status_at)::double precision AS status_age,
           extract(epoch FROM v.created_at)::double precision AS created_at
    FROM volumes v JOIN hosts h ON h.id = v.host_id LEFT JOIN projects p ON p.id = v.project_id";

/// A volume as the API shows it, from a row of [`VOLUMES`].
fn volume_json(r: &sqlx::postgres::PgRow) -> Value {
    let status: Option<Value> = r.get("status");
    let field = |key: &str| status.as_ref().and_then(|s| s.get(key)).cloned().unwrap_or(Value::Null);
    let now: f64 = r.get("now_ms");
    let age = |ms: f64| ((now - ms) / 1000.0).round();
    // The latest restore asked for, and whether the host has carried it out.
    let asked: i64 = r.get("restore_id");
    let done = field("restored");
    let restore = (asked > 0).then(|| {
        let reported = done["id"].as_i64() == Some(asked);
        json!({
            "snapshot_ms": r.get::<Option<i64>, _>("restore_snapshot_ms"),
            "state": if !reported { "waiting" } else if done["ok"] == json!(true) { "done" } else { "failed" },
            "error": if reported { done["error"].clone() } else { Value::Null },
        })
    });
    let snapshot_ages: Vec<f64> = field("snapshot_times_ms")
        .as_array()
        .map(|times| times.iter().filter_map(Value::as_f64).map(age).collect())
        .unwrap_or_default();
    json!({
        "id": r.get::<String, _>("id"),
        "database": r.get::<String, _>("name"),
        // `None` once the project is deleted: the volume and its data remain.
        "project": r.get::<Option<String>, _>("project"),
        "host": r.get::<String, _>("host"),
        "zone": r.get::<String, _>("zone"),
        "size_mb": r.get::<i64, _>("size_mb"),
        "used_mb": field("used_mb"),
        // Whether the host actually holds the volume to its size.
        "limited": field("limited"),
        "state": r.get::<String, _>("state"),
        "created_at": r.get::<f64, _>("created_at"),
        "snapshots": field("snapshots"),
        // How much would be lost if the volume had to be restored right now.
        "latest_snapshot_age_secs": field("latest_snapshot_ms").as_f64().map(age),
        "oldest_snapshot_age_secs": field("oldest_snapshot_ms").as_f64().map(age),
        // Newest first; at most the last thirty.
        "snapshot_ages_secs": snapshot_ages,
        // The same snapshots by the time they were taken, which is what a restore names.
        "snapshot_times_ms": field("snapshot_times_ms"),
        "restore": restore,
        "reported_secs_ago": r.get::<Option<f64>, _>("status_age").map(f64::round),
    })
}

#[derive(Deserialize)]
struct RestoreBody {
    /// The time the snapshot was taken, as the volume lists it.
    snapshot_ms: i64,
}

/// Puts a database back to one of its snapshots. The database is stopped,
/// its data replaced, and started again; what it held just before is kept as
/// a snapshot, so this can be undone the same way.
async fn restore_volume(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, database)): Path<(String, String)>,
    Json(body): Json<RestoreBody>,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, OWNER).await?;
    let mut tx = state.pool.begin().await?;
    deploy::lock_project(&mut tx, org, &name).await?;
    let project = project_id(&state, org, &name).await?;
    if deploy::running_deploy(&mut tx, project).await?.is_some() {
        return Err(ApiError::new(StatusCode::CONFLICT, "a deploy is going on; restore once it has ended"));
    }
    let volume = sqlx::query("SELECT id, status FROM volumes WHERE project_id = $1 AND name = $2 AND state = 'attached' FOR UPDATE")
        .bind(project)
        .bind(&database)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("project {name:?} has no database {database:?} with a volume")))?;
    // Checked against what the host last reported, so a mistyped time is refused here and not on the host.
    let status: Option<Value> = volume.get("status");
    let known = status
        .as_ref()
        .and_then(|s| s["snapshot_times_ms"].as_array())
        .is_some_and(|times| times.iter().any(|t| t.as_i64() == Some(body.snapshot_ms)));
    if !known {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "the volume has no snapshot taken at that time; list them again, older ones are deleted as new ones are taken"));
    }
    let id: String = volume.get("id");
    sqlx::query("UPDATE volumes SET restore_id = restore_id + 1, restore_snapshot_ms = $2 WHERE id = $1")
        .bind(&id)
        .bind(body.snapshot_ms)
        .execute(&mut *tx)
        .await?;
    db::bump_for_project(&mut tx, project).await?;
    db::audit(&mut tx, Some(actor.token_id), &actor.name, "volume.restore", &format!("{name}/{database}"), json!({ "snapshot_ms": body.snapshot_ms })).await?;
    tx.commit().await?;
    state.changed.notify_waiters();
    Ok(Json(json!({ "project": name, "database": database, "snapshot_ms": body.snapshot_ms })))
}

/// The volumes of the caller's organization, across its projects (including detached volumes whose project was deleted).
async fn organization_volumes(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let (_, org) = user(&state, &headers, READ).await?;
    let volumes: Vec<Value> = sqlx::query(sqlx::AssertSqlSafe(format!("{VOLUMES} WHERE COALESCE(v.org_id, p.org_id) = $1 ORDER BY p.name NULLS LAST, v.name")))
        .bind(org)
        .fetch_all(&state.pool)
        .await?
        .iter()
        .map(volume_json)
        .collect();
    Ok(Json(json!({ "volumes": volumes })))
}

/// Permanently deletes a detached volume and instructs its host to remove its snapshots and subvolume.
async fn delete_volume(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, OWNER).await?;
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query(
        "SELECT v.id, v.name, v.state, v.host_id, v.project_id, COALESCE(v.org_id, p.org_id) AS owner_org, p.name AS project_name
         FROM volumes v LEFT JOIN projects p ON p.id = v.project_id
         WHERE v.id = $1 FOR UPDATE OF v",
    )
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no volume {id:?}")))?;

    let owner_org: Option<Uuid> = row.get("owner_org");
    if !actor.operator && owner_org != Some(org) {
        return Err(ApiError::new(StatusCode::NOT_FOUND, format!("no volume {id:?}")));
    }
    if let Some(proj_name) = row.get::<Option<String>, _>("project_name") {
        if actor.project.as_deref().is_some_and(|limited| limited != proj_name) {
            return Err(ApiError::new(StatusCode::FORBIDDEN, "this token cannot delete another project's volume"));
        }
    }
    let vol_state: String = row.get("state");
    if vol_state != "detached" {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "only a detached volume can be deleted; remove the database or service from the spec first",
        ));
    }
    let in_use = sqlx::query(
        "SELECT 1 FROM pods WHERE host_id = $1 AND EXISTS (SELECT 1 FROM jsonb_array_elements(COALESCE(spec->'volumes', '[]'::jsonb)) elem WHERE elem->>'id' = $2) LIMIT 1",
    )
    .bind(row.get::<Uuid, _>("host_id"))
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await?
    .is_some();
    if in_use {
        return Err(ApiError::new(StatusCode::CONFLICT, "a pod is still stopping on this volume; try again in a few seconds"));
    }

    let host_id: Uuid = row.get("host_id");
    let vol_name: String = row.get("name");
    sqlx::query("DELETE FROM volumes WHERE id = $1").bind(&id).execute(&mut *tx).await?;
    sqlx::query("UPDATE hosts SET generation = generation + 1 WHERE id = $1").bind(host_id).execute(&mut *tx).await?;
    db::audit(
        &mut tx,
        Some(actor.token_id),
        &actor.name,
        "volume.delete",
        &id,
        json!({ "database": vol_name, "project": row.get::<Option<String>, _>("project_name") }),
    )
    .await?;
    tx.commit().await?;

    state.requests.tell(host_id, json!({ "kind": "delete_volume", "volume": id }));
    state.changed.notify_waiters();
    Ok(Json(json!({ "volume": id, "deleted": true })))
}

/// Every volume on every host, including those whose project is gone. For operators.
async fn list_volumes(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    operator(&state, &headers).await?;
    let volumes: Vec<Value> = sqlx::query(sqlx::AssertSqlSafe(format!("{VOLUMES} ORDER BY h.name, v.name")))
        .fetch_all(&state.pool)
        .await?
        .iter()
        .map(volume_json)
        .collect();
    Ok(Json(json!({ "volumes": volumes })))
}

// ---------- history, layout, identity ----------

/// The project's id, if the caller's organization has such a project.
pub(crate) async fn project_id(state: &AppState, org: Uuid, name: &str) -> ApiResult<Uuid> {
    Ok(sqlx::query("SELECT id FROM projects WHERE org_id = $1 AND name = $2")
        .bind(org)
        .bind(name)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no project named {name:?}")))?
        .get(0))
}

async fn list_revisions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult<Json<Value>> {
    let (_, org) = user(&state, &headers, READ).await?;
    let project = project_id(&state, org, &name).await?;
    let rows = sqlx::query(
        "SELECT r.number, extract(epoch FROM r.created_at)::double precision AS created_at, t.name AS author,
                r.number = p.revision AS running
         FROM revisions r JOIN projects p ON p.id = r.project_id LEFT JOIN tokens t ON t.id = r.created_by
         WHERE r.project_id = $1 ORDER BY r.number DESC LIMIT 200",
    )
    .bind(project)
    .fetch_all(&state.pool)
    .await?;
    let revisions: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "number": r.get::<i32, _>("number"),
                "created_at": r.get::<f64, _>("created_at"),
                "author": r.get::<Option<String>, _>("author"),
                "running": r.get::<bool, _>("running"),
            })
        })
        .collect();
    Ok(Json(json!({ "project": name, "revisions": revisions })))
}

async fn get_revision(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, number)): Path<(String, i32)>,
) -> ApiResult<Json<Value>> {
    let (_, org) = user(&state, &headers, READ).await?;
    let project = project_id(&state, org, &name).await?;
    let spec: String = sqlx::query("SELECT spec FROM revisions WHERE project_id = $1 AND number = $2")
        .bind(project)
        .bind(number)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("project {name:?} has no revision {number}")))?
        .get(0);
    Ok(Json(json!({ "project": name, "number": number, "spec": spec })))
}

async fn get_layout(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult<Json<Value>> {
    let (_, org) = user(&state, &headers, READ).await?;
    let project = project_id(&state, org, &name).await?;
    let positions: Option<Value> = sqlx::query("SELECT positions FROM layouts WHERE project_id = $1")
        .bind(project)
        .fetch_optional(&state.pool)
        .await?
        .map(|r| r.get(0));
    Ok(Json(json!({ "positions": positions.unwrap_or_else(|| json!({})) })))
}

/// Stores where the resources sit on the map: `{ "name": { "x": 1, "y": 2 } }`.
async fn put_layout(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let (_, org) = user(&state, &headers, WRITE).await?;
    let project = project_id(&state, org, &name).await?;
    let positions = body.get("positions").and_then(Value::as_object);
    let valid = positions.is_some_and(|map| {
        map.len() <= 500
            && map.iter().all(|(key, at)| {
                key.len() <= 64
                    && at.as_object().is_some_and(|o| o.len() == 2)
                    && ["x", "y"].iter().all(|axis| at.get(*axis).and_then(Value::as_f64).is_some_and(f64::is_finite))
            })
    });
    if !valid {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "positions must map resource names to { x, y } numbers",
        ));
    }
    sqlx::query(
        "INSERT INTO layouts (project_id, positions) VALUES ($1, $2)
         ON CONFLICT (project_id) DO UPDATE SET positions = EXCLUDED.positions, updated_at = now()",
    )
    .bind(project)
    .bind(&body["positions"])
    .execute(&state.pool)
    .await?;
    Ok(Json(json!({ "saved": true })))
}

/// Who the caller is, so the interface can show what this token may do.
async fn me(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, READ).await?;
    // A token held to one project has no business with tickets.
    let tickets_waiting = if actor.project.is_some() { 0 } else { state.hooks.tickets_waiting(&actor, org).await? };
    // The organizations a person can switch between; a token has only its own.
    let organizations: Vec<Value> = match actor.user_id.filter(|_| actor.session) {
        Some(user_id) => sqlx::query(
            "SELECT o.name, m.role FROM memberships m JOIN organizations o ON o.id = m.org_id WHERE m.user_id = $1 ORDER BY o.name",
        )
        .bind(user_id)
        .fetch_all(&state.pool)
        .await?
        .iter()
        .map(|r| json!({ "name": r.get::<String, _>("name"), "role": r.get::<String, _>("role") }))
        .collect(),
        None => vec![json!({ "name": actor.org_name, "role": actor.role })],
    };
    // Only a person has an address to confirm, and only an installation that sends mail asks for it.
    let email_confirmed: Option<bool> = match actor.user_id.filter(|_| actor.session && state.mail.enabled()) {
        Some(user_id) => sqlx::query("SELECT email_verified_at IS NOT NULL FROM users WHERE id = $1").bind(user_id).fetch_optional(&state.pool).await?.map(|r| r.get(0)),
        None => None,
    };
    // A person who asked for their account to be deleted is reminded until it is, or until they take it back.
    let delete_after: Option<f64> = match actor.user_id.filter(|_| actor.session) {
        Some(user_id) => sqlx::query("SELECT extract(epoch FROM delete_after)::double precision FROM users WHERE id = $1").bind(user_id).fetch_optional(&state.pool).await?.and_then(|r| r.get(0)),
        None => None,
    };
    Ok(Json(json!({
        "name": actor.name, "role": actor.role, "organization": actor.org_name, "operator": actor.operator, "project": actor.project,
        "person": actor.session, "organizations": organizations,
        // Support tickets where it is this side's turn.
        "tickets_waiting": tickets_waiting,
        "email_confirmed": email_confirmed,
        "delete_after": delete_after,
        "capabilities": state.capabilities,
    })))
}

// ---------- operators ----------

/// The addresses a name resolves to right now, sorted; empty when it does not resolve.
async fn addresses_of(name: &str) -> Vec<std::net::IpAddr> {
    let looked_up = tokio::time::timeout(std::time::Duration::from_secs(5), tokio::net::lookup_host((name, 443))).await;
    let mut found: Vec<std::net::IpAddr> = match looked_up {
        Ok(Ok(addresses)) => addresses.map(|a| a.ip()).collect(),
        _ => Vec::new(),
    };
    found.sort();
    found.dedup();
    found
}

/// Whether one of a project's hostnames points at this installation's edge,
/// asked of DNS at this moment. For the step of a migration where traffic is
/// switched over.
async fn hostname_dns(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, hostname)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let (_, org) = user(&state, &headers, READ).await?;
    // Only names the project holds are looked up, so this is no general resolver.
    let project_id: Uuid = sqlx::query(
        "SELECT p.id FROM hostnames x JOIN projects p ON p.id = x.project_id WHERE p.org_id = $1 AND p.name = $2 AND x.hostname = $3",
    )
    .bind(org)
    .bind(&name)
    .bind(&hostname)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("project {name:?} has no hostname {hostname:?}")))?
    .get(0);
    let acme_cname = match state.acme_dns_zone.as_deref() {
        Some(zone) => {
            let cname_name = crate::acme_dns::challenge_name(&hostname);
            let target = crate::acme_dns::target(zone, Some(project_id), &hostname);
            let found_cname = crate::acme_dns::lookup_cname(&cname_name, state.acme_dns_resolver).await;
            let ready = found_cname.as_deref().is_some_and(|f| f.eq_ignore_ascii_case(&target));
            Some(json!({ "name": cname_name, "target": target, "found": found_cname, "ready": ready }))
        }
        None => None,
    };
    let found = addresses_of(&hostname).await;
    let Some(edge) = state.edge_hostname.as_deref() else {
        return Ok(Json(json!({ "hostname": hostname, "found": found, "edge": null, "expected": [], "points_here": null, "acme_cname": acme_cname })));
    };
    let expected = addresses_of(edge).await;
    // It points here when every address it has is one of the edge's.
    let points_here = (!expected.is_empty()).then(|| !found.is_empty() && found.iter().all(|a| expected.contains(a)));
    Ok(Json(json!({ "hostname": hostname, "found": found, "edge": edge, "expected": expected, "points_here": points_here, "acme_cname": acme_cname })))
}

#[derive(Deserialize)]
struct ImportBody {
    /// The name the new project will have.
    project: String,
    /// "compose", "heroku", "fly" or "kubernetes"; guessed from the text when absent.
    #[serde(default)]
    source: Option<String>,
    /// docker-compose.yml, a Procfile, fly.toml or Kubernetes manifests.
    main: String,
    /// For Heroku: app.json.
    #[serde(default)]
    extra: Option<String>,
    /// The image to use where the source names none.
    #[serde(default)]
    image: Option<String>,
    #[serde(default)]
    zone: Option<String>,
}

/// Turns another platform's configuration into a spec. Nothing is stored or
/// deployed: the answer is a draft for a person to read, with notes on what
/// did not carry over and the secrets found in the text.
async fn import_spec(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<ImportBody>) -> ApiResult<Json<Value>> {
    user(&state, &headers, WRITE).await?;
    let bad = |m: String| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, m);
    if body.main.len() > 512 * 1024 || body.extra.as_ref().is_some_and(|e| e.len() > 512 * 1024) {
        return Err(bad("a file to import may be at most 512 kB".to_string()));
    }
    let source = match body.source.as_deref().filter(|s| !s.is_empty()) {
        Some("compose") => fyrtal_import::Source::Compose,
        Some("heroku") => fyrtal_import::Source::Heroku,
        Some("fly") => fyrtal_import::Source::Fly,
        Some("kubernetes") => fyrtal_import::Source::Kubernetes,
        Some(other) => return Err(bad(format!("{other:?} is not a source; use compose, heroku, fly or kubernetes"))),
        None => fyrtal_import::detect(&body.main)
            .ok_or_else(|| bad("this does not look like a docker-compose file, a Procfile, a fly.toml or Kubernetes manifests; say which it is".to_string()))?,
    };
    let zone = match body.zone.filter(|z| !z.is_empty()) {
        Some(zone) => zone,
        None => sqlx::query("SELECT zone FROM hosts WHERE state = 'active' ORDER BY zone LIMIT 1")
            .fetch_optional(&state.pool)
            .await?
            .map(|r| r.get(0))
            .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "this installation has no zone to place a project in yet"))?,
    };
    let image = body.image.as_deref().map(str::trim).filter(|i| !i.is_empty());
    let input = fyrtal_import::Input {
        project: body.project.trim(),
        zone: &zone,
        source,
        main: &body.main,
        extra: body.extra.as_deref().filter(|e| !e.trim().is_empty()),
        image,
    };
    let imported = fyrtal_import::import(&input).map_err(bad)?;
    // The draft is checked the way an applied spec would be, so the answer says at once what is left to fix.
    let problems = Application::parse(&imported.spec).err().map(|e| e.0).unwrap_or_default();
    Ok(Json(json!({
        "source": source, "spec": imported.spec, "secrets": imported.secrets, "notes": imported.notes, "problems": problems,
    })))
}

/// Prevents AI agent tokens from bypassing human approval via `/rollback` when
/// rolling back removes a database or stateful volume present in the running spec.
fn check_agent_rollback(actor: &Actor, target: &Application, running: Option<&Application>) -> ApiResult<()> {
    if !actor.agent {
        return Ok(());
    }
    if let Some(cur) = running {
        let reasons = target.destructive_changes(cur);
        if !reasons.is_empty() {
            return Err(ApiError::with_problems(
                StatusCode::FORBIDDEN,
                "AI agent tokens cannot roll back when the rollback makes destructive changes; submit the spec through PUT /v1/projects/{name}/spec for human approval",
                reasons,
            ));
        }
    }
    Ok(())
}

/// Computes the DNS-01 ACME CNAME delegation record for custom project hostnames.
fn acme_cname_for(acme_dns_zone: Option<&str>, project_id: Uuid, hostname: &str, kind: &str) -> Option<Value> {
    acme_dns_zone.filter(|_| kind == "custom").map(|zone| {
        json!({
            "name": crate::acme_dns::challenge_name(hostname),
            "target": crate::acme_dns::target(zone, Some(project_id), hostname),
        })
    })
}

/// The `fyrtal` command line for one system, as `fyrtal-<os>-<arch>`. A
/// pipeline downloads it from the installation it deploys to, so the two
/// always match. Needs no token: it is the same program for everyone.
fn cli_file_valid(file: &str) -> bool {
    file.strip_prefix("fyrtal-").is_some_and(|rest| {
        let base = rest.strip_suffix(".exe").unwrap_or(rest);
        !base.is_empty()
            && rest.len() <= 40
            && base.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

async fn cli_file(State(state): State<AppState>, Path(file): Path<String>) -> ApiResult<Response> {
    let missing = || ApiError::new(StatusCode::NOT_FOUND, "this installation does not hand out the command line for that system");
    // Only names of the expected shape, so the path cannot lead anywhere else.
    let shaped = cli_file_valid(&file);
    let dir = state.cli_dir.as_deref().filter(|_| shaped).ok_or_else(missing)?;
    let bytes = tokio::fs::read(dir.join(&file)).await.map_err(|_| missing())?;
    let download_name = if file.ends_with(".exe") { "fyrtal.exe" } else { "fyrtal" };
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{download_name}\"")),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
        ],
        bytes,
    )
        .into_response())
}

/// The zones a project can be placed in: names only, for anyone who writes a spec.
async fn zone_names(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    user(&state, &headers, READ).await?;
    let zones: Vec<String> = sqlx::query("SELECT DISTINCT zone FROM hosts WHERE state = 'active' ORDER BY zone")
        .fetch_all(&state.pool)
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    Ok(Json(json!({ "zones": zones })))
}

/// Zone status per architecture. Operator view: it exposes capacity figures.
async fn list_zones(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    operator(&state, &headers).await?;
    let mut tx = state.pool.begin().await?;
    let hosts = db::hosts_with_reservations(&mut tx, None).await?;
    tx.commit().await?;

    let mut groups: BTreeMap<(String, String), Vec<&HostCap>> = BTreeMap::new();
    for h in &hosts {
        groups.entry((h.zone.clone(), h.arch.clone())).or_default().push(h);
    }
    let policy = state.policy;
    let zones: Vec<Value> = groups
        .into_iter()
        .map(|((zone, arch), hs)| {
            let placeable: Vec<&HostCap> = hs.iter().copied().filter(|h| h.accepts_placements()).collect();
            let sum = |f: &dyn Fn(&HostCap) -> f64| placeable.iter().map(|h| f(h)).sum::<f64>();
            let largest = schedule::largest_fit(&hs, policy);
            json!({
                "zone": zone,
                "arch": arch,
                "state": match largest {
                    None => "full",
                    Some((cpu, mem)) if cpu < 1.0 || mem < 1024 => "limited",
                    Some(_) => "open",
                },
                "hosts": hs.iter().map(|h| json!({
                    "name": h.name,
                    "state": h.state,
                    "seen": h.seen,
                    "free": { "cpu": h.free_cpu(policy), "memory_mb": h.free_memory_mb(), "volume_mb": h.free_volume_mb() },
                })).collect::<Vec<_>>(),
                "capacity": {
                    "cpu": {
                        "sellable": sum(&|h| h.sellable_cpu(policy)),
                        "reserved": sum(&|h| h.reserved_cpu),
                        "free": sum(&|h| h.free_cpu(policy)),
                    },
                    "memory_mb": {
                        "sellable": sum(&|h| h.sellable_memory_mb() as f64),
                        "reserved": sum(&|h| h.reserved_memory_mb as f64),
                        "free": sum(&|h| h.free_memory_mb() as f64),
                    },
                    "volume_mb": {
                        "sellable": sum(&|h| h.sellable_volume_mb() as f64),
                        "reserved": sum(&|h| h.reserved_volume_mb as f64),
                        "free": sum(&|h| h.free_volume_mb() as f64),
                    },
                },
                "largest_project_that_fits": largest.map(|(cpu, mem)| json!({ "cpu": cpu, "memory_mb": mem })),
            })
        })
        .collect();
    Ok(Json(json!({ "zones": zones })))
}

#[derive(Deserialize)]
struct AuditQuery {
    #[serde(default = "default_limit")]
    limit: i64,
}

fn default_limit() -> i64 {
    100
}

async fn list_audit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, OWNER).await?;
    // An organization reads its own entries; operators also read what the installation did by itself.
    let rows = sqlx::query(
        "SELECT id, extract(epoch FROM at)::double precision AS at, actor_name, action, target, detail
         FROM audit_log WHERE org_id = $2 OR ($3 AND org_id IS NULL) ORDER BY id DESC LIMIT $1",
    )
    .bind(q.limit.clamp(1, 1000))
    .bind(org)
    .bind(actor.operator)
    .fetch_all(&state.pool)
    .await?;
    let entries: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "id": r.get::<i64, _>("id"),
                "at": r.get::<f64, _>("at"),
                "actor": r.get::<String, _>("actor_name"),
                "action": r.get::<String, _>("action"),
                "target": r.get::<String, _>("target"),
                "detail": r.get::<Value, _>("detail"),
            })
        })
        .collect();
    Ok(Json(json!({ "entries": entries })))
}

#[cfg(test)]
mod tests {
    use super::{acme_cname_for, check_agent_rollback, cli_file_valid, Actor};
    use axum::http::StatusCode;
    use fyrtal_spec::app::Application;
    use uuid::Uuid;

    #[test]
    fn cli_file_names_allow_cross_platform_and_reject_traversal() {
        assert!(cli_file_valid("fyrtal-linux-amd64"));
        assert!(cli_file_valid("fyrtal-linux-arm64"));
        assert!(cli_file_valid("fyrtal-darwin-arm64"));
        assert!(cli_file_valid("fyrtal-darwin-amd64"));
        assert!(cli_file_valid("fyrtal-windows-amd64.exe"));
        assert!(!cli_file_valid("fyrtal-"));
        assert!(!cli_file_valid("fyrtal-.exe"));
        assert!(!cli_file_valid("fyrtal-../etc/passwd"));
        assert!(!cli_file_valid("fyrtal-linux-amd64.sh"));
        assert!(!cli_file_valid("fyrtal-windows-amd64.exe.exe"));
        assert!(!cli_file_valid("other-linux-amd64"));
    }

    #[test]
    fn acme_cname_is_returned_for_custom_hostnames_only() {
        let pid = Uuid::nil();
        let custom = acme_cname_for(Some("acme.example.com"), pid, "app.customer.org", "custom");
        assert!(custom.is_some());
        assert_eq!(custom.unwrap()["name"], "_acme-challenge.app.customer.org");
        assert!(acme_cname_for(Some("acme.example.com"), pid, "web-shop.apps.example.com", "default").is_none());
        assert!(acme_cname_for(None, pid, "app.customer.org", "custom").is_none());
    }

    #[test]
    fn agent_rollback_blocks_destructive_changes_and_allows_safe_rollbacks() {
        let running = Application::parse(
            "apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: shop
spec:
  zone: fsn1
  services:
    web: { image: ghcr.io/acme/web:2, port: 8080 }
  databases:
    main: { engine: postgres, storage: 10Gi }
",
        )
        .unwrap();
        let drops_db = Application::parse(
            "apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: shop
spec:
  zone: fsn1
  services:
    web: { image: ghcr.io/acme/web:1, port: 8080 }
",
        )
        .unwrap();
        let safe_prev = Application::parse(
            "apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: shop
spec:
  zone: fsn1
  services:
    web: { image: ghcr.io/acme/web:1, port: 8080 }
  databases:
    main: { engine: postgres, storage: 10Gi }
",
        )
        .unwrap();

        let agent = Actor::for_test("developer", true);
        let human = Actor::for_test("developer", false);

        let err = check_agent_rollback(&agent, &drops_db, Some(&running)).unwrap_err();
        assert_eq!(err.status(), StatusCode::FORBIDDEN);
        assert!(check_agent_rollback(&agent, &safe_prev, Some(&running)).is_ok());
        assert!(check_agent_rollback(&human, &drops_db, Some(&running)).is_ok());
    }
}
