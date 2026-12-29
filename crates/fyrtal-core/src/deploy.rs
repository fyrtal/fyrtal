//! Turning a project's spec into pods on a host.
//!
//! Used by a deploy and by a change to a secret: both end in "work out which
//! pods the project should have now, and replace the ones that differ".

use std::collections::{BTreeMap, HashSet};
use std::net::Ipv6Addr;

use axum::http::StatusCode;
use fyrtal_spec::app::Application;
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::api::{ca_context, ApiError, ApiResult, AppState};
use crate::db;
use crate::schedule::{self, HostCap, Need};

pub struct Project {
    pub id: Uuid,
    pub host: Option<Uuid>,
    /// 0 until the first spec is accepted.
    pub revision: i32,
    /// How often the project was moved to another host.
    pub placement: i32,
}

impl Project {
    pub fn from_row(r: &sqlx::postgres::PgRow) -> Self {
        Project {
            id: r.get("id"),
            host: r.get("host_id"),
            revision: r.get("revision"),
            placement: r.get("placement"),
        }
    }
}

/// What a deploy is going to do. Nothing has happened on any host yet: the
/// rollout carries it out step by step.
pub struct Placement {
    pub deploy: i64,
    /// Primary host (database/volume host, or first host running the project).
    pub host: String,
    /// Every distinct host running pods of this project after the deploy.
    pub hosts: Vec<String>,
    pub zone: String,
    /// The service or database of every pod that is started.
    pub created: Vec<String>,
    /// The service or database of every pod that is stopped.
    pub removed: Vec<String>,
    pub kept: usize,
    /// Jobs that run before anything is replaced.
    pub jobs: Vec<String>,
    /// Public hostnames the project has after the deploy.
    pub hostnames: Vec<String>,
}

/// Why a deploy starts and what it includes.
pub struct Request<'a> {
    /// `spec`, `secret`, `retry` or `move`.
    pub reason: &'a str,
    /// Whether the jobs marked `beforeDeploy` run.
    pub run_jobs: bool,
    /// Place the project's pods on this host instead of its current one.
    pub move_to: Option<Uuid>,
    pub actor: &'a str,
}

fn internal(what: &str, e: anyhow::Error) -> ApiError {
    eprintln!("fyrtal-control: {what}: {e:#}");
    ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

/// Serialises everything that changes one project: its deploys, its secrets,
/// the steps of its rollout. Projects do not wait for each other.
///
/// The lock is named after the organization and the project's name, not its
/// id, so it can be taken before the project exists.
pub async fn lock_project(tx: &mut Transaction<'_, Postgres>, org: Uuid, name: &str) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("project:{org}/{name}"))
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Serialises the choice of hosts and addresses, so two projects cannot both
/// take the last free space on a host. Held only while a deploy is planned,
/// and always taken after [`lock_project`], never before.
pub async fn lock_placement(tx: &mut Transaction<'_, Postgres>) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(7041)").execute(&mut **tx).await?;
    Ok(())
}

fn key_context(project: Uuid) -> String {
    format!("project-key:{project}")
}

/// Binds a sealed secret to its project and its name.
pub fn secret_context(project: Uuid, name: &str) -> String {
    format!("secret:{project}:{name}")
}

/// Finds the project or creates it with its own certificate authority and its
/// own key for secrets.
pub async fn ensure_project(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    org: Uuid,
    name: &str,
) -> ApiResult<Project> {
    let existing = sqlx::query("SELECT id, host_id, revision, placement FROM projects WHERE org_id = $1 AND name = $2")
        .bind(org)
        .bind(name)
        .fetch_optional(&mut **tx)
        .await?;
    if let Some(r) = existing {
        return Ok(Project::from_row(&r));
    }
    if name.is_empty() || name.len() > 40 || !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
        return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, format!("{name:?} is not a valid project name")));
    }

    let id = Uuid::new_v4();
    let born = (|| {
        let ca = fyrtal_pki::create_ca(&format!("project {}", id.simple()))?;
        let ca_key = state.master.seal(ca.key_pem.as_bytes(), &ca_context(id))?;
        let key = state.master.seal(fyrtal_seal::Key::generate()?.to_hex().as_bytes(), &key_context(id))?;
        anyhow::Ok((ca.cert_pem, ca_key, key))
    })();
    let (ca_cert, ca_key, key) = born.map_err(|e| internal("cannot create keys for a new project", e))?;
    sqlx::query("INSERT INTO projects (id, org_id, name, ca_cert, ca_key, secret_key) VALUES ($1, $2, $3, $4, $5, $6)")
        .bind(id)
        .bind(org)
        .bind(name)
        .bind(ca_cert)
        .bind(ca_key)
        .bind(key)
        .execute(&mut **tx)
        .await?;
    Ok(Project {
        id,
        host: None,
        revision: 0,
        placement: 0,
    })
}

/// Opens a project's key for secrets from its sealed form.
pub fn open_project_key(state: &AppState, project: Uuid, sealed: &str) -> ApiResult<fyrtal_seal::Key> {
    state
        .master
        .open(sealed, &key_context(project))
        .and_then(|bytes| fyrtal_seal::Key::from_hex(&String::from_utf8(bytes)?))
        .map_err(|e| internal("cannot open a project's key for secrets", e))
}

pub async fn project_key(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    project: Uuid,
) -> ApiResult<fyrtal_seal::Key> {
    let sealed: Option<String> = sqlx::query("SELECT secret_key FROM projects WHERE id = $1")
        .bind(project)
        .fetch_one(&mut **tx)
        .await?
        .get(0);
    let sealed = sealed.ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "this project has no key for secrets"))?;
    open_project_key(state, project, &sealed)
}

/// Binds a sealed registry password to its project and registry.
pub fn registry_context(project: Uuid, server: &str) -> String {
    format!("registry:{project}:{server}")
}

/// Name under which a database's generated password is kept.
pub fn database_password_name(database: &str) -> String {
    format!("database-password:{database}")
}

/// Names under which a platform-managed bucket's generated S3 credentials are kept.
pub fn bucket_access_key_name(bucket: &str) -> String {
    format!("bucket-access-key:{bucket}")
}

pub fn bucket_secret_key_name(bucket: &str) -> String {
    format!("bucket-secret-key:{bucket}")
}

/// Ensures a platform-managed bucket has generated S3 credentials in `internal_secrets`.
async fn ensure_bucket_credentials(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    project: Uuid,
    bucket: &str,
) -> ApiResult<()> {
    for (name, prefix) in [
        (bucket_access_key_name(bucket), "FYB_"),
        (bucket_secret_key_name(bucket), ""),
    ] {
        let exists = sqlx::query("SELECT 1 FROM internal_secrets WHERE project_id = $1 AND name = $2")
            .bind(project)
            .bind(&name)
            .fetch_optional(&mut **tx)
            .await?
            .is_some();
        if exists {
            continue;
        }
        let key = project_key(tx, state, project).await?;
        let sealed = fyrtal_seal::Key::generate()
            .and_then(|raw| {
                let val = format!("{prefix}{}", &raw.to_hex()[..if prefix.is_empty() { 40 } else { 24 }]);
                key.seal(val.as_bytes(), &internal_context(project, &name))
            })
            .map_err(|e| internal("cannot generate bucket credentials", e))?;
        sqlx::query("INSERT INTO internal_secrets (project_id, name, value) VALUES ($1, $2, $3)")
            .bind(project)
            .bind(&name)
            .bind(sealed)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

/// Makes the project's S3 bucket rows match `app.spec.buckets`.
/// Like volumes, removed buckets are marked `detached` and never deleted automatically.
pub(crate) async fn sync_buckets(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    project: Uuid,
    app: &Application,
) -> ApiResult<()> {
    let mut attached_ids: Vec<String> = Vec::new();
    let short_proj = &project.simple().to_string()[..12];
    for (name, b) in &app.spec.buckets {
        let id = format!("{short_proj}-{name}");
        let (external, endpoint, bucket_name, region, max_size_mb) = if b.is_external() {
            (
                true,
                b.endpoint.clone().unwrap_or_default(),
                b.bucket.clone().unwrap_or_else(|| name.clone()),
                b.region.clone().unwrap_or_else(|| "auto".to_string()),
                0i64,
            )
        } else {
            let Some(ep) = state.s3_endpoint.as_deref() else {
                return Err(ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    format!(
                        "buckets.{name}: this installation has no platform S3 backend configured; \
                         set buckets.{name}.endpoint, bucket, accessKeySecret and secretKeySecret to use a 3rd-party S3 provider (AWS S3, R2, Hetzner, B2)"
                    ),
                ));
            };
            let max_mb = b
                .max_size
                .as_deref()
                .and_then(|s| fyrtal_spec::app::parse_size_mb(s).ok())
                .unwrap_or(0) as i64;
            (
                false,
                ep.to_string(),
                format!("fy-{short_proj}-{name}"),
                b.region.clone().unwrap_or_else(|| state.s3_region.to_string()),
                max_mb,
            )
        };
        sqlx::query(
            "INSERT INTO buckets (id, project_id, name, external, endpoint, bucket_name, region, public, max_size_mb, state)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'attached')
             ON CONFLICT (id) DO UPDATE SET
               external = EXCLUDED.external,
               endpoint = EXCLUDED.endpoint,
               bucket_name = EXCLUDED.bucket_name,
               region = EXCLUDED.region,
               public = EXCLUDED.public,
               max_size_mb = EXCLUDED.max_size_mb,
               state = 'attached'",
        )
        .bind(&id)
        .bind(project)
        .bind(name)
        .bind(external)
        .bind(&endpoint)
        .bind(&bucket_name)
        .bind(&region)
        .bind(b.public)
        .bind(max_size_mb)
        .execute(&mut **tx)
        .await?;
        if !external {
            ensure_bucket_credentials(tx, state, project, name).await?;
        }
        attached_ids.push(id);
    }
    sqlx::query("UPDATE buckets SET state = 'detached' WHERE project_id = $1 AND NOT (id = ANY($2))")
        .bind(project)
        .bind(&attached_ids)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Binds a sealed generated secret to its project and its name.
pub fn internal_context(project: Uuid, name: &str) -> String {
    format!("internal:{project}:{name}")
}

/// Generates a secret the platform keeps for a project, such as a database's password
/// or backup key, the first time it is needed: 32 random bytes as 64 hexadecimal
/// characters. It reaches only the pods that need it.
async fn ensure_generated(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    project: Uuid,
    name: &str,
) -> ApiResult<()> {
    let name = name.to_string();
    let exists = sqlx::query("SELECT 1 FROM internal_secrets WHERE project_id = $1 AND name = $2")
        .bind(project)
        .bind(&name)
        .fetch_optional(&mut **tx)
        .await?
        .is_some();
    if exists {
        return Ok(());
    }
    let key = project_key(tx, state, project).await?;
    // A fresh key's hex form is 64 random characters, safe inside a URL.
    let sealed = fyrtal_seal::Key::generate()
        .and_then(|password| key.seal(password.to_hex().as_bytes(), &internal_context(project, &name)))
        .map_err(|e| internal("cannot generate a secret", e))?;
    sqlx::query("INSERT INTO internal_secrets (project_id, name, value) VALUES ($1, $2, $3)")
        .bind(project)
        .bind(&name)
        .bind(sealed)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// The current version of each of the project's secrets.
pub async fn secret_versions(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
) -> Result<BTreeMap<String, i32>, sqlx::Error> {
    Ok(sqlx::query("SELECT name, version FROM secrets WHERE project_id = $1")
        .bind(project)
        .fetch_all(&mut **tx)
        .await?
        .into_iter()
        .map(|r| (r.get("name"), r.get("version")))
        .collect())
}

/// The spec the project is running, if it has one.
pub async fn current_spec(
    tx: &mut Transaction<'_, Postgres>,
    project: &Project,
) -> Result<Option<String>, sqlx::Error> {
    if project.revision == 0 {
        return Ok(None);
    }
    Ok(sqlx::query("SELECT spec FROM revisions WHERE project_id = $1 AND number = $2")
        .bind(project.id)
        .bind(project.revision)
        .fetch_optional(&mut **tx)
        .await?
        .map(|r| r.get(0)))
}

/// The deploy of this project that is still going on, if there is one.
pub async fn running_deploy(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
) -> Result<Option<(i64, String)>, sqlx::Error> {
    Ok(sqlx::query("SELECT id, phase FROM deploys WHERE project_id = $1 AND state = 'running'")
        .bind(project)
        .fetch_optional(&mut **tx)
        .await?
        .map(|r| (r.get("id"), r.get("phase"))))
}

/// The hostname a service gets under the installation's own domain.
pub fn default_hostname(service: &str, project: &str, domain: &str) -> String {
    format!("{service}-{project}.{domain}")
}

/// The project's part of a default hostname. The operators' own projects use
/// the bare name; a customer's carry the organization, so that two
/// organizations may each have a project called "shop".
pub fn hostname_label(project: &str, org: &str, operator: bool) -> String {
    if operator {
        project.to_string()
    } else {
        format!("{project}-{org}")
    }
}

/// Refuses a deploy that would take the organization's projects, together,
/// past what the organization may reserve. A project that does not grow is
/// never refused, so a redeploy still works after a quota was lowered.
async fn check_quota(tx: &mut Transaction<'_, Postgres>, project: Uuid, need: &Need) -> ApiResult<()> {
    let r = sqlx::query(
        "SELECT o.cpu_quota, o.memory_quota_mb, o.volume_quota_mb, p.cpu, p.memory_mb, p.volume_mb,
                COALESCE((SELECT sum(cpu) FROM projects WHERE org_id = o.id AND id <> p.id), 0)::double precision AS other_cpu,
                COALESCE((SELECT sum(memory_mb) FROM projects WHERE org_id = o.id AND id <> p.id), 0)::bigint AS other_memory,
                COALESCE((SELECT sum(volume_mb) FROM projects WHERE org_id = o.id AND id <> p.id), 0)::bigint AS other_volume
         FROM projects p JOIN organizations o ON o.id = p.org_id WHERE p.id = $1",
    )
    .bind(project)
    .fetch_one(&mut **tx)
    .await?;
    let over = |what: &str, unit: &str, quota: Option<f64>, now: f64, others: f64, wanted: f64| {
        let quota = quota?;
        (wanted > now + 1e-9 && others + wanted > quota + 1e-9).then(|| {
            format!(
                "this would reserve {} {unit} of {what} across the organization's projects, and its limit is {} {unit}",
                (others + wanted) as f32,
                quota as f32
            )
        })
    };
    let problems: Vec<String> = [
        over("CPU", "vCPU", r.get("cpu_quota"), r.get("cpu"), r.get("other_cpu"), need.cpu),
        over(
            "memory",
            "MB",
            r.get::<Option<i64>, _>("memory_quota_mb").map(|q| q as f64),
            r.get::<i64, _>("memory_mb") as f64,
            r.get::<i64, _>("other_memory") as f64,
            need.memory_mb as f64,
        ),
        over(
            "storage",
            "MB",
            r.get::<Option<i64>, _>("volume_quota_mb").map(|q| q as f64),
            r.get::<i64, _>("volume_mb") as f64,
            r.get::<i64, _>("other_volume") as f64,
            need.volume_mb as f64,
        ),
    ]
    .into_iter()
    .flatten()
    .collect();
    if problems.is_empty() {
        return Ok(());
    }
    Err(ApiError::with_problems(StatusCode::CONFLICT, "the organization's limit does not allow this", problems))
}

/// Makes the project's public hostnames match `app`. A hostname belongs to one
/// project: a name another project holds is refused.
pub(crate) async fn sync_hostnames(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    project: Uuid,
    name: &str,
    app: &Application,
) -> ApiResult<Vec<String>> {
    let owner = sqlx::query("SELECT o.name, o.operator FROM organizations o JOIN projects p ON p.org_id = o.id WHERE p.id = $1")
        .bind(project)
        .fetch_one(&mut **tx)
        .await?;
    let label = hostname_label(name, &owner.get::<String, _>("name"), owner.get("operator"));
    let route_owners = app.route_owners();
    let mut wanted: Vec<(String, String, &str)> = Vec::new();
    let check_custom_host = |host: &str, at: &str| -> ApiResult<()> {
        let lower = host.to_ascii_lowercase();
        if let Some(domain) = state.apps_domain.as_deref() {
            let d = domain.to_ascii_lowercase();
            if lower == d || lower.ends_with(&format!(".{d}")) {
                return Err(ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    format!("{at} cannot claim a name under the platform domain {domain}; use public: true instead"),
                ));
            }
        }
        if let Some(console) = state.console_hostname.as_deref() {
            if lower == console.to_ascii_lowercase() {
                return Err(ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    format!("{at} cannot use the console hostname {console}"),
                ));
            }
        }
        Ok(())
    };
    for (service, svc) in &app.spec.services {
        if let Some(host) = &svc.host {
            check_custom_host(host, &format!("services.{service}.host"))?;
            wanted.push((host.clone(), service.clone(), "custom"));
        }
        if svc.public {
            let domain = state.apps_domain.as_deref().ok_or_else(|| {
                ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    format!("services.{service}.public needs a domain for default hostnames, and this installation has none; set services.{service}.host instead"),
                )
            })?;
            let hostname = default_hostname(service, &label, domain);
            if hostname.split('.').next().is_some_and(|label| label.len() > 63) {
                return Err(ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    format!("the default hostname {hostname} is too long; shorten the service or project name, or set host"),
                ));
            }
            wanted.push((hostname, service.clone(), "default"));
        }
    }
    for (func_name, func) in &app.spec.functions {
        if let Some(host) = &func.host {
            check_custom_host(host, &format!("functions.{func_name}.host"))?;
            wanted.push((host.clone(), func_name.clone(), "custom"));
        }
        if func.public {
            let domain = state.apps_domain.as_deref().ok_or_else(|| {
                ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    format!("functions.{func_name}.public needs a domain for default hostnames, and this installation has none; set functions.{func_name}.host instead"),
                )
            })?;
            let hostname = default_hostname(func_name, &label, domain);
            if hostname.split('.').next().is_some_and(|label| label.len() > 63) {
                return Err(ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    format!("the default hostname {hostname} is too long; shorten the function or project name, or set host"),
                ));
            }
            wanted.push((hostname, func_name.clone(), "default"));
        }
    }
    for (hostname, service) in route_owners {
        check_custom_host(&hostname, &format!("routes.{hostname}"))?;
        wanted.push((hostname, service, "custom"));
    }
    for (i, (hostname, _, _)) in wanted.iter().enumerate() {
        if wanted[..i].iter().any(|(other, _, _)| other == hostname) {
            return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, format!("hostname {hostname} is used by two services")));
        }
    }
    let names: Vec<&str> = wanted.iter().map(|(h, _, _)| h.as_str()).collect();
    let deleted = sqlx::query("DELETE FROM hostnames WHERE project_id = $1 AND NOT (hostname = ANY($2))")
        .bind(project)
        .bind(&names)
        .execute(&mut **tx)
        .await?
        .rows_affected();
    if deleted > 0 {
        db::bump_edge(tx).await?;
    }
    for (hostname, service, kind) in &wanted {
        let owner: Option<Uuid> = sqlx::query("SELECT project_id FROM hostnames WHERE hostname = $1")
            .bind(hostname)
            .fetch_optional(&mut **tx)
            .await?
            .map(|r| r.get(0));
        match owner {
            Some(other) if other != project => {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    format!("hostname {hostname} already belongs to another project"),
                ));
            }
            Some(_) => {
                sqlx::query("UPDATE hostnames SET service = $2, kind = $3 WHERE hostname = $1")
                    .bind(hostname)
                    .bind(service)
                    .bind(kind)
                    .execute(&mut **tx)
                    .await?;
            }
            None => {
                sqlx::query("INSERT INTO hostnames (hostname, project_id, service, kind) VALUES ($1, $2, $3, $4)")
                    .bind(hostname)
                    .bind(project)
                    .bind(service)
                    .bind(kind)
                    .execute(&mut **tx)
                    .await?;
            }
        }
    }
    Ok(wanted.into_iter().map(|(h, _, _)| h).collect())
}

/// Plans a deploy: decides the host, reserves the new pods with their addresses
/// and marks the pods that will go. Nothing is sent to a host here; the rollout
/// (see `rollout.rs`) starts the new pods, waits for them and only then lets
/// the old ones go.
///
/// The caller holds [`lock_project`] and commits the transaction.
pub async fn start_deploy(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    project: &Project,
    name: &str,
    app: &Application,
    revision: i32,
    request: Request<'_>,
) -> ApiResult<Placement> {
    let conflict = |m: String| ApiError::new(StatusCode::CONFLICT, m);
    if let Some((_, phase)) = running_deploy(tx, project.id).await? {
        return Err(conflict(format!(
            "a deploy of project {name:?} is still going on (phase: {phase}); wait for it to finish or cancel it"
        )));
    }

    let reserved = app.reservation();
    let need = Need {
        cpu: reserved.cpu,
        memory_mb: reserved.memory_mb as i64,
        volume_mb: reserved.volume_mb as i64,
    };
    let arch = app.spec.arch.map(|a| a.as_str());

    lock_placement(tx).await?;
    check_quota(tx, project.id, &need).await?;
    let hosts = db::hosts_with_reservations(tx, Some(project.id)).await?;
    let host_map: BTreeMap<Uuid, &HostCap> = hosts.iter().map(|h| (h.id, h)).collect();

    // If a move is explicitly requested (`move_to` or draining re-placement), bump placement
    // so moved pods get distinct IDs and can start beside the old ones during rollout.
    let placement = project.placement + i32::from(request.move_to.is_some() || request.reason == "move");

    // Compute pods and plan per-pod multi-host placement BEFORE mutating any database tables,
    // so a refused deploy leaves no partial changes even in a shared transaction.
    let versions = secret_versions(tx, project.id).await?;
    let proj_state = sqlx::query("SELECT service_restarts, volume_overrides FROM projects WHERE id = $1")
        .bind(project.id)
        .fetch_one(&mut **tx)
        .await?;
    let restarts: BTreeMap<String, i32> = serde_json::from_value(proj_state.get("service_restarts")).unwrap_or_default();
    let volume_overrides: BTreeMap<String, String> = serde_json::from_value(proj_state.get("volume_overrides")).unwrap_or_default();
    let salt = project.id.to_string();
    let mut templates = app.pods_with_state(&salt, placement, &versions, &restarts, &volume_overrides);

    let existing_rows = sqlx::query(
        "SELECT id, service, host_id, kind,
                COALESCE((spec->'resources'->>'cpu')::double precision, 0) AS cpu,
                COALESCE((spec->'resources'->>'memory_mb')::bigint, 0) AS memory_mb
         FROM pods
         WHERE project_id = $1 AND kind <> 'job' AND state NOT IN ('planned', 'starting', 'replaced')",
    )
    .bind(project.id)
    .fetch_all(&mut **tx)
    .await?;
    let existing: Vec<(String, String, Uuid, f64, i64)> = existing_rows
        .iter()
        .map(|r| (r.get("id"), r.get("service"), r.get("host_id"), r.get("cpu"), r.get("memory_mb")))
        .collect();
    let existing_volumes: BTreeMap<String, Uuid> = sqlx::query("SELECT id, host_id FROM volumes WHERE project_id = $1")
        .bind(project.id)
        .fetch_all(&mut **tx)
        .await?
        .into_iter()
        .map(|r| (r.get("id"), r.get("host_id")))
        .collect();

    let wanted: HashSet<String> = templates.iter().map(|t| t.id.clone()).collect();
    let mut kept_ids: HashSet<String> = HashSet::new();
    let mut kept_service_hosts: BTreeMap<String, Vec<Uuid>> = BTreeMap::new();
    let mut work_hosts = hosts.clone();
    let mut kept_vol_ids: HashSet<String> = HashSet::new();
    for (id, service, hid, cpu, mem) in &existing {
        if wanted.contains(id) {
            kept_ids.insert(id.clone());
            kept_service_hosts.entry(service.clone()).or_default().push(*hid);
            if let Some(primary) = app.read_replica_primary(service) {
                kept_service_hosts.entry(primary.to_string()).or_default().push(*hid);
            }
            if let Some(h) = work_hosts.iter_mut().find(|h| h.id == *hid) {
                h.reserved_cpu += *cpu;
                h.reserved_memory_mb += *mem;
            }
            if let Some(t) = templates.iter().find(|t| t.id == *id) {
                if let Some(v) = &t.volume {
                    kept_vol_ids.insert(v.id.clone());
                    if let Some(h) = work_hosts.iter_mut().find(|h| h.id == *hid) {
                        h.reserved_volume_mb += v.size_mb as i64;
                    }
                }
            }
        }
    }
    // Account for detached/existing volumes of this project still consuming space on their hosts.
    for (vid, vhost) in &existing_volumes {
        if !kept_vol_ids.contains(vid) && !templates.iter().any(|t| t.volume.as_ref().is_some_and(|v| &v.id == vid)) {
            let size: i64 = sqlx::query("SELECT size_mb FROM volumes WHERE id = $1")
                .bind(vid)
                .fetch_optional(&mut **tx)
                .await?
                .map(|r| r.get(0))
                .unwrap_or(0);
            if let Some(h) = work_hosts.iter_mut().find(|h| h.id == *vhost) {
                h.reserved_volume_mb += size;
            }
        }
    }

    // Determine host assignment for every new pod using the Filter → Score scheduler.
    let mut pod_hosts: BTreeMap<String, Uuid> = BTreeMap::new();
    let mut locked_arch: Option<String> = arch.map(str::to_string);
    if let Some(prev_host_id) = project.host {
        if let Some(prev_host) = host_map.get(&prev_host_id) {
            if prev_host.zone != app.spec.zone {
                return Err(conflict(format!(
                    "project {name:?} lives in zone {:?}; moving it to {:?} is not supported yet",
                    prev_host.zone, app.spec.zone
                )));
            }
            if arch.is_some_and(|a| a != prev_host.arch) {
                return Err(conflict(format!(
                    "project {name:?} runs on {} hosts; changing architecture is not supported yet",
                    prev_host.arch
                )));
            }
            if locked_arch.is_none() {
                locked_arch = Some(prev_host.arch.clone());
            }
        }
    }

    let mut new_needs: Vec<schedule::PodNeed> = Vec::new();
    for t in templates.iter().filter(|t| !kept_ids.contains(&t.id)) {
        let pinned_host = if let Some(target) = request.move_to {
            let h = host_map
                .get(&target)
                .ok_or_else(|| conflict("the target host is no longer registered".to_string()))?;
            if !h.accepts_placements() {
                return Err(conflict(format!("host {:?} is not accepting new placements", h.name)));
            }
            Some(target)
        } else if let Some(v) = &t.volume {
            existing_volumes.get(&v.id).copied()
        } else {
            None
        };
        new_needs.push(schedule::PodNeed {
            id: t.id.clone(),
            service: t.service.clone(),
            cpu: t.cpu,
            memory_mb: t.memory_mb as i64,
            volume_mb: t.volume.as_ref().map_or(0, |v| v.size_mb as i64),
            pinned_host,
            placement: t.placement,
            class: t.class.clone(),
            uses: t.uses.iter().map(|(u, _, _)| u.clone()).collect(),
            replicas: t.replicas,
            spread_group: t.spread_group.clone(),
        });
    }

    if !new_needs.is_empty() {
        let (planned_map, chosen_arch) = schedule::plan_pods(
            &work_hosts,
            &app.spec.zone,
            locked_arch.as_deref(),
            &new_needs,
            &kept_service_hosts,
            state.policy,
        )
        .map_err(conflict)?;
        pod_hosts = planned_map;
        locked_arch = Some(chosen_arch);
    }

    // Choose the project's primary host (volume/database host, else first active pod's host, else choose_host for job-only specs).
    let primary_host_id: Uuid = if let Some(target) = request.move_to {
        target
    } else if let Some(vol_host) = templates
        .iter()
        .find(|t| t.volume.is_some())
        .and_then(|t| pod_hosts.get(&t.id).copied().or_else(|| existing.iter().find(|(id, _, _, _, _)| id == &t.id).map(|(_, _, hid, _, _)| *hid)))
    {
        vol_host
    } else if let Some(first_new) = templates.iter().find_map(|t| pod_hosts.get(&t.id).copied()) {
        first_new
    } else if let Some(first_kept) = existing.iter().find(|(id, _, _, _, _)| kept_ids.contains(id)).map(|(_, _, hid, _, _)| *hid) {
        first_kept
    } else if let Some(prev_id) = project.host.filter(|id| host_map.get(id).is_some_and(|h| h.accepts_placements())) {
        prev_id
    } else {
        schedule::choose_host(&work_hosts, &app.spec.zone, locked_arch.as_deref(), Need { cpu: 0.0, memory_mb: 0, volume_mb: 0 }, state.policy)
            .map_err(conflict)?
            .id
    };
    let primary_host = *host_map
        .get(&primary_host_id)
        .ok_or_else(|| conflict("the chosen host is no longer registered".to_string()))?;

    // Verify per-host surge capacity for services whose old and new pods overlap on the same host.
    if project.host.is_some() && request.move_to.is_none() {
        use fyrtal_spec::app::PodKind;
        let removed_on_host: HashSet<(&str, Uuid)> = existing
            .iter()
            .filter(|(id, _, _, _, _)| !kept_ids.contains(id))
            .map(|(_, s, hid, _, _)| (s.as_str(), *hid))
            .collect();
        let mut per_host_assigned: BTreeMap<Uuid, (f64, i64, i64)> = BTreeMap::new();
        let mut per_host_replacements: BTreeMap<Uuid, BTreeMap<&str, (f64, i64)>> = BTreeMap::new();
        for t in &templates {
            let hid = pod_hosts
                .get(&t.id)
                .copied()
                .or_else(|| existing.iter().find(|(id, _, _, _, _)| id == &t.id).map(|(_, _, h, _, _)| *h))
                .unwrap_or(primary_host_id);
            let entry = per_host_assigned.entry(hid).or_default();
            entry.0 += t.cpu;
            entry.1 += t.memory_mb as i64;
            entry.2 += t.volume.as_ref().map_or(0, |v| v.size_mb as i64);
            if !kept_ids.contains(&t.id)
                && t.kind == PodKind::Service
                && t.volume.is_none()
                && removed_on_host.contains(&(t.service.as_str(), hid))
            {
                let r = per_host_replacements.entry(hid).or_default().entry(t.service.as_str()).or_default();
                r.0 += t.cpu;
                r.1 += t.memory_mb as i64;
            }
        }
        let job_needs: Vec<(f64, i64)> = if request.run_jobs {
            app.jobs_before_deploy()
                .into_iter()
                .map(|j| {
                    let spec = &app.spec.jobs[j];
                    let mem = fyrtal_spec::app::parse_size_mb(&spec.resources.memory).unwrap_or(fyrtal_spec::app::MIN_MEMORY_MB) as i64;
                    (spec.resources.cpu, mem)
                })
                .collect()
        } else {
            Vec::new()
        };
        for (hid, (acpu, amem, avol)) in &per_host_assigned {
            let Some(h) = host_map.get(hid) else { continue };
            let reps: Vec<(f64, i64)> = per_host_replacements
                .get(hid)
                .map(|m| m.values().copied().collect())
                .unwrap_or_default();
            let jobs_here = if *hid == primary_host_id { job_needs.as_slice() } else { &[] };
            let (scpu, smem) = schedule::surge(&reps, jobs_here);
            let during = Need { cpu: acpu + scpu, memory_mb: amem + smem, volume_mb: *avol };
            if !h.fits(during, state.policy) {
                return Err(conflict(format!(
                    "host {:?} has room for project {name:?} but not for replacing it while it runs: old and new pods \
                     together need {:.1} vCPU and {} MB of memory more for the time of the deploy, and the host has \
                     {:.1} vCPU and {} MB free beyond the project",
                    h.name,
                    scpu,
                    smem,
                    (h.free_cpu(state.policy) - acpu).max(0.0),
                    (h.free_memory_mb() - amem).max(0),
                )));
            }
        }
    }

    let prev = sqlx::query("SELECT host_id, revision, cpu, memory_mb, volume_mb, placement, volume_overrides FROM projects WHERE id = $1")
        .bind(project.id)
        .fetch_one(&mut **tx)
        .await?;

    let deploy: i64 = sqlx::query(
        "INSERT INTO deploys (project_id, revision, reason, created_by, number,
                              prev_host_id, prev_revision, prev_cpu, prev_memory_mb, prev_volume_mb, prev_placement, prev_volume_overrides)
         VALUES ($1, $2, $3, $4, (SELECT COALESCE(max(number), 0) + 1 FROM deploys WHERE project_id = $1),
                 $5, $6, $7, $8, $9, $10, $11)
         RETURNING id",
    )
    .bind(project.id)
    .bind(revision)
    .bind(request.reason)
    .bind(request.actor)
    .bind(prev.get::<Option<Uuid>, _>("host_id"))
    .bind(prev.get::<i32, _>("revision"))
    .bind(prev.get::<f64, _>("cpu"))
    .bind(prev.get::<i64, _>("memory_mb"))
    .bind(prev.get::<i64, _>("volume_mb"))
    .bind(prev.get::<i32, _>("placement"))
    .bind(prev.get::<serde_json::Value, _>("volume_overrides"))
    .fetch_one(&mut **tx)
    .await?
    .get(0);

    let hostnames = sync_hostnames(tx, state, project.id, name, app).await?;
    sync_buckets(tx, state, project.id, app).await?;

    // Volumes and generated passwords come before the pods that need them.
    let org_id: Uuid = sqlx::query("SELECT org_id FROM projects WHERE id = $1")
        .bind(project.id)
        .fetch_one(&mut **tx)
        .await?
        .get(0);
    let mut attached_vol_ids: Vec<String> = Vec::new();
    for t in &templates {
        let Some(claim) = &t.volume else { continue };
        let vol_host = pod_hosts
            .get(&t.id)
            .copied()
            .or_else(|| existing_volumes.get(&claim.id).copied())
            .unwrap_or(primary_host_id);
        attached_vol_ids.push(claim.id.clone());
        // An existing volume keeps its host and never shrinks below its current size.
        sqlx::query(
            "INSERT INTO volumes (id, project_id, org_id, name, host_id, size_mb, uid, gid) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (id) DO UPDATE SET
               name = EXCLUDED.name,
               org_id = COALESCE(EXCLUDED.org_id, volumes.org_id),
               size_mb = GREATEST(volumes.size_mb, EXCLUDED.size_mb),
               uid = COALESCE(EXCLUDED.uid, volumes.uid),
               gid = COALESCE(EXCLUDED.gid, volumes.gid),
               state = 'attached'",
        )
        .bind(&claim.id)
        .bind(project.id)
        .bind(org_id)
        .bind(&claim.name)
        .bind(vol_host)
        .bind(claim.size_mb as i64)
        .bind(claim.uid.map(|u| u as i32))
        .bind(claim.gid.map(|g| g as i32))
        .execute(&mut **tx)
        .await?;
        if let Some(db) = app.spec.databases.get(&claim.name) {
            ensure_generated(tx, state, project.id, &database_password_name(&claim.name)).await?;
            // The key backups are encrypted with. Made once and kept: a new one would
            // leave every backup taken before it unreadable.
            if db.backup.is_some() {
                ensure_generated(tx, state, project.id, &fyrtal_spec::app::backup_key_name(&claim.name)).await?;
            }
        }
    }
    for (db_name, db) in &app.spec.databases {
        ensure_generated(tx, state, project.id, &database_password_name(db_name)).await?;
        // The key backups are encrypted with. Made once and kept: a new one would
        // leave every backup taken before it unreadable.
        if db.backup.is_some() {
            ensure_generated(tx, state, project.id, &fyrtal_spec::app::backup_key_name(db_name)).await?;
        }
    }
    // Keep existing volumes of paused stateful services (`replicas: 0`) attached
    // so they remain reserved on their host and cannot be accidentally deleted
    // until the service itself leaves the spec.
    for vid in app.declared_volume_ids_with_overrides(&salt, &volume_overrides) {
        if existing_volumes.contains_key(&vid) && !attached_vol_ids.contains(&vid) {
            attached_vol_ids.push(vid);
        }
    }
    // A volume whose database/service left the spec keeps its data; it is only marked.
    sqlx::query("UPDATE volumes SET state = 'detached' WHERE project_id = $1 AND NOT (id = ANY($2))")
        .bind(project.id)
        .bind(&attached_vol_ids)
        .execute(&mut **tx)
        .await?;

    // Leftovers of a deploy that failed: pods it reserved but never used.
    sqlx::query("DELETE FROM pods WHERE project_id = $1 AND state IN ('planned', 'starting', 'replaced')")
        .bind(project.id)
        .execute(&mut **tx)
        .await?;

    let mut removed = Vec::new();
    for (id, service, _, _, _) in &existing {
        if kept_ids.contains(id) {
            // Also brings back a pod that an earlier deploy was about to stop.
            sqlx::query("UPDATE pods SET revision = $2, leaving = false, state = 'active' WHERE id = $1")
                .bind(id)
                .bind(revision)
                .execute(&mut **tx)
                .await?;
        } else {
            sqlx::query("UPDATE pods SET leaving = true WHERE id = $1").bind(id).execute(&mut **tx).await?;
            removed.push(service.clone());
        }
    }

    // Jobs that run before the deploy are pods like any other, used once.
    let mut jobs = Vec::new();
    if request.run_jobs {
        for job in app.jobs_before_deploy() {
            let run = format!("deploy-{deploy}");
            let template = app.job_pod(&salt, placement, job, &run).expect("the job is in the spec");
            let timeout = app.spec.jobs[job].timeout_seconds.unwrap_or(fyrtal_spec::app::DEFAULT_JOB_TIMEOUT_SECS);
            sqlx::query(
                "INSERT INTO job_runs (project_id, job, revision, deploy_id, pod_id, host_id, trigger, timeout_secs)
                 VALUES ($1, $2, $3, $4, $5, $6, 'deploy', $7)",
            )
            .bind(project.id)
            .bind(job)
            .bind(revision)
            .bind(deploy)
            .bind(&template.id)
            .bind(primary_host_id)
            .bind(timeout as i64)
            .execute(&mut **tx)
            .await?;
            pod_hosts.insert(template.id.clone(), primary_host_id);
            jobs.push(job.to_string());
            templates.push(template);
        }
    }

    let mut by_host: BTreeMap<Uuid, Vec<fyrtal_spec::app::PodTemplate>> = BTreeMap::new();
    for t in templates.into_iter().filter(|t| !kept_ids.contains(&t.id)) {
        let hid = pod_hosts.get(&t.id).copied().unwrap_or(primary_host_id);
        by_host.entry(hid).or_default().push(t);
    }
    let mut created = Vec::new();
    for (hid, batch) in by_host {
        let mut names_here = insert_pods(tx, project.id, hid, revision, Some(deploy), "planned", batch).await?;
        created.append(&mut names_here);
    }

    // Serverless Wasm functions: compile, diff against active functions, and plan placements.
    // Clean up any leftover planned functions from an earlier failed deploy first.
    sqlx::query("DELETE FROM functions WHERE project_id = $1 AND state IN ('planned', 'starting')")
        .bind(project.id)
        .execute(&mut **tx)
        .await?;
    let existing_fns: Vec<(String, String, Uuid)> = sqlx::query(
        "SELECT id, name, host_id FROM functions WHERE project_id = $1 AND state = 'active'",
    )
    .bind(project.id)
    .fetch_all(&mut **tx)
    .await?
    .into_iter()
    .map(|r| (r.get("id"), r.get("name"), r.get("host_id")))
    .collect();

    let project_label = project.id.simple().to_string();
    let fn_identity_of = |environment: &str, svc: &str| fyrtal_pki::service_identity(&project_label, environment, svc);
    let compiled_fns = app.compile_functions(&salt, &versions, fn_identity_of);

    let mut fn_hosts_used: Vec<String> = Vec::new();
    let mut kept_fn_ids: HashSet<String> = HashSet::new();
    if !compiled_fns.is_empty() {
        // Prefer every active compute host in the zone advertising `wasm = true`; fall back
        // to `primary_host_id` so single-host/dev setups work without extra host flags.
        let mut target_hosts: Vec<(Uuid, String, String)> = sqlx::query(
            "SELECT id, name, pod_prefix FROM hosts
             WHERE zone = $1 AND role = 'compute' AND state = 'active' AND wasm = true
             ORDER BY name",
        )
        .bind(&app.spec.zone)
        .fetch_all(&mut **tx)
        .await?
        .into_iter()
        .map(|r| (r.get("id"), r.get("name"), r.get("pod_prefix")))
        .collect();
        if target_hosts.is_empty() {
            let row = sqlx::query("SELECT id, name, pod_prefix FROM hosts WHERE id = $1")
                .bind(primary_host_id)
                .fetch_one(&mut **tx)
                .await?;
            target_hosts.push((row.get("id"), row.get("name"), row.get("pod_prefix")));
        }

        let existing_fn_ids: HashSet<String> = existing_fns.iter().map(|(id, _, _)| id.clone()).collect();
        let multi_host = target_hosts.len() > 1;
        for (hid, hname, prefix_text) in &target_hosts {
            fn_hosts_used.push(hname.clone());
            let prefix = schedule::parse_prefix(prefix_text)
                .map_err(|m| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, m))?;
            let service_address = fyrtal_spec::func::wasm_host_address(prefix).to_string();
            for cf in &compiled_fns {
                let row_id = if multi_host {
                    format!("{}-{}", cf.spec.id, &hid.simple().to_string()[..6])
                } else {
                    cf.spec.id.clone()
                };
                if existing_fn_ids.contains(&row_id) {
                    kept_fn_ids.insert(row_id.clone());
                    sqlx::query("UPDATE functions SET revision = $2, leaving = false, state = 'active' WHERE id = $1")
                        .bind(&row_id)
                        .bind(revision)
                        .execute(&mut **tx)
                        .await?;
                } else {
                    let mut spec = cf.spec.clone();
                    spec.id = row_id.clone();
                    let spec_json = serde_json::to_value(&spec).expect("function spec serializes");
                    let derived_json = serde_json::to_value(&cf.derived).expect("derived secrets serialize");
                    sqlx::query(
                        "INSERT INTO functions (id, project_id, host_id, name, revision, service_address, spec, derived, state, leaving, deploy_id)
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'planned', false, $9)",
                    )
                    .bind(&row_id)
                    .bind(project.id)
                    .bind(hid)
                    .bind(&cf.spec.name)
                    .bind(revision)
                    .bind(&service_address)
                    .bind(spec_json)
                    .bind(derived_json)
                    .bind(deploy)
                    .execute(&mut **tx)
                    .await?;
                    if !created.contains(&cf.spec.name) {
                        created.push(cf.spec.name.clone());
                    }
                }
            }
        }
    }
    for (id, fn_name, _) in &existing_fns {
        if !kept_fn_ids.contains(id) {
            sqlx::query("UPDATE functions SET leaving = true WHERE id = $1")
                .bind(id)
                .execute(&mut **tx)
                .await?;
            if !removed.contains(fn_name) {
                removed.push(fn_name.clone());
            }
        }
    }

    sqlx::query(
        "UPDATE projects SET host_id = $2, revision = $3, cpu = $4, memory_mb = $5, volume_mb = $6, placement = $7 WHERE id = $1",
    )
    .bind(project.id)
    .bind(primary_host_id)
    .bind(revision)
    .bind(need.cpu)
    .bind(need.memory_mb)
    .bind(need.volume_mb)
    .bind(placement)
    .execute(&mut **tx)
    .await?;

    let mut used_host_names: Vec<String> = kept_service_hosts
        .values()
        .flatten()
        .chain(pod_hosts.values())
        .filter_map(|hid| host_map.get(hid).map(|h| h.name.clone()))
        .chain(fn_hosts_used)
        .collect();
    if used_host_names.is_empty() {
        used_host_names.push(primary_host.name.clone());
    }
    used_host_names.sort();
    used_host_names.dedup();

    let kept = kept_ids.len() + kept_fn_ids.len();
    Ok(Placement {
        deploy,
        host: primary_host.name.clone(),
        hosts: used_host_names,
        zone: primary_host.zone.clone(),
        created: created.into_iter().filter(|s| !jobs.contains(s)).collect(),
        removed,
        kept,
        jobs,
        hostnames,
    })
}

/// Stores new pods on a host, giving each its two addresses and its identity.
/// Returns the service, database or job of each.
pub async fn insert_pods(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    host: Uuid,
    revision: i32,
    deploy: Option<i64>,
    pod_state: &str,
    templates: Vec<fyrtal_spec::app::PodTemplate>,
) -> ApiResult<Vec<String>> {
    let prefix_text: String = sqlx::query("SELECT pod_prefix FROM hosts WHERE id = $1")
        .bind(host)
        .fetch_one(&mut **tx)
        .await?
        .get(0);
    let prefix = schedule::parse_prefix(&prefix_text)
        .map_err(|m| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, m))?;
    let mut taken: HashSet<Ipv6Addr> = sqlx::query(
        "SELECT address AS a FROM pods WHERE host_id = $1
         UNION SELECT service_address FROM pods WHERE host_id = $1 AND service_address IS NOT NULL",
    )
    .bind(host)
    .fetch_all(&mut **tx)
    .await?
    .into_iter()
    .filter_map(|r| r.get::<String, _>("a").parse().ok())
    .collect();
    let project_label = project.simple().to_string();
    let identity_of = |environment: &str, service: &str| fyrtal_pki::service_identity(&project_label, environment, service);

    let mut created = Vec::new();
    for template in templates {
        // Two addresses per pod: one inside it, one on the host's side for its supervisor.
        let address = schedule::allocate_address(prefix, &template.id, &taken);
        taken.insert(address);
        let service_address = schedule::allocate_address(prefix, &format!("{}/service", template.id), &taken);
        taken.insert(service_address);
        let (id, service, index, kind) = (template.id.clone(), template.service.clone(), template.index as i32, template.kind);
        let compiled = template.into_pod_spec(address, service_address, identity_of);
        let spec = serde_json::to_value(&compiled.spec).expect("pod spec serializes");
        let derived = serde_json::to_value(&compiled.derived).expect("derived secrets serialize");
        sqlx::query(
            "INSERT INTO pods (id, project_id, host_id, service, idx, revision, address, spec, service_address, derived, kind, state, deploy_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
        )
        .bind(&id)
        .bind(project)
        .bind(host)
        .bind(&service)
        .bind(index)
        .bind(revision)
        .bind(address.to_string())
        .bind(spec)
        .bind(service_address.to_string())
        .bind(derived)
        .bind(kind.as_str())
        .bind(pod_state)
        .bind(deploy)
        .execute(&mut **tx)
        .await?;
        created.push(service);
    }
    Ok(created)
}
