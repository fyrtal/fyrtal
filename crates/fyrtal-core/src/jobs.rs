//! Jobs: pods that run once.
//!
//! A job marked `beforeDeploy` runs as part of every deploy (see `rollout.rs`).
//! Any job can also be started by hand. Either way a run is a pod of its own,
//! and its outcome is kept after the pod is gone.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use fyrtal_spec::app::Application;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::api::{project_id, user, ApiError, ApiResult, AppState, READ, WRITE};
use crate::{db, deploy};

const RUNS: &str = "
    SELECT j.id, j.job, j.revision, j.deploy_id, j.pod_id, j.trigger, j.state, j.exit_code, j.message,
           extract(epoch FROM j.created_at)::double precision AS created_at,
           extract(epoch FROM j.started_at)::double precision AS started_at,
           extract(epoch FROM j.finished_at)::double precision AS finished_at,
           COALESCE(j.finished_at, now()) > now() - interval '1 hour' AS log_kept
    FROM job_runs j";

fn run_json(r: &sqlx::postgres::PgRow) -> Value {
    json!({
        "id": r.get::<i64, _>("id"),
        "job": r.get::<String, _>("job"),
        "revision": r.get::<i32, _>("revision"),
        "deploy": r.get::<Option<i64>, _>("deploy_id"),
        "pod": r.get::<String, _>("pod_id"),
        // "deploy" or "manual"
        "trigger": r.get::<String, _>("trigger"),
        // waiting, running, succeeded or failed
        "state": r.get::<String, _>("state"),
        "exit_code": r.get::<Option<i32>, _>("exit_code"),
        "message": r.get::<Option<String>, _>("message"),
        "created_at": r.get::<f64, _>("created_at"),
        "started_at": r.get::<Option<f64>, _>("started_at"),
        "finished_at": r.get::<Option<f64>, _>("finished_at"),
        // The host keeps a finished pod's log for an hour.
        "log_kept": r.get::<bool, _>("log_kept"),
    })
}

/// The most recent run of each of the project's jobs.
pub async fn latest_runs(state: &AppState, project: Uuid) -> ApiResult<Vec<Value>> {
    Ok(sqlx::query(sqlx::AssertSqlSafe(format!(
        "{RUNS} WHERE j.id IN (SELECT max(id) FROM job_runs WHERE project_id = $1 GROUP BY job) ORDER BY j.job"
    )))
    .bind(project)
    .fetch_all(&state.pool)
    .await?
    .iter()
    .map(run_json)
    .collect())
}

pub async fn list_runs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult<Json<Value>> {
    let (_, org) = user(&state, &headers, READ).await?;
    let project = project_id(&state, org, &name).await?;
    let runs: Vec<Value> = sqlx::query(sqlx::AssertSqlSafe(format!("{RUNS} WHERE j.project_id = $1 ORDER BY j.id DESC LIMIT 100")))
        .bind(project)
        .fetch_all(&state.pool)
        .await?
        .iter()
        .map(run_json)
        .collect();
    Ok(Json(json!({ "project": name, "runs": runs })))
}

/// Starts one run of a job from the spec that is running.
/// Starts one run of a job of the running spec: a pod of its own on the
/// project's host. `trigger` says who asked: a person ("manual") or the clock
/// ("schedule"). The caller holds the project's lock and the placement lock.
pub async fn start_run(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    project: &deploy::Project,
    host: Uuid,
    app: &Application,
    job: &str,
    trigger: &str,
) -> ApiResult<(i64, String)> {
    let Some(spec) = app.spec.jobs.get(job) else {
        return Err(ApiError::new(StatusCode::NOT_FOUND, format!("the running spec has no job {job:?}")));
    };
    // A migration started while another is running is rarely what anyone wants.
    let busy = sqlx::query("SELECT 1 FROM job_runs WHERE project_id = $1 AND job = $2 AND state IN ('waiting', 'running')")
        .bind(project.id)
        .bind(job)
        .fetch_optional(&mut **tx)
        .await?
        .is_some();
    if busy {
        return Err(ApiError::new(StatusCode::CONFLICT, format!("job {job} is already running")));
    }
    let run: i64 = sqlx::query(
        "INSERT INTO job_runs (project_id, job, revision, pod_id, host_id, trigger, timeout_secs)
         VALUES ($1, $2, $3, '', $4, $5, $6) RETURNING id",
    )
    .bind(project.id)
    .bind(job)
    .bind(project.revision)
    .bind(host)
    .bind(trigger)
    .bind(spec.timeout_seconds.unwrap_or(fyrtal_spec::app::DEFAULT_JOB_TIMEOUT_SECS) as i64)
    .fetch_one(&mut **tx)
    .await?
    .get(0);
    let template = app
        .job_pod(&project.id.to_string(), project.placement, job, &format!("{trigger}-{run}"))
        .expect("the job is in the spec");
    let pod = template.id.clone();
    sqlx::query("UPDATE job_runs SET pod_id = $2 WHERE id = $1").bind(run).bind(&pod).execute(&mut **tx).await?;
    deploy::insert_pods(tx, project.id, host, project.revision, None, "planned", vec![template]).await?;
    crate::rollout::start_job(tx, run, &pod).await?;
    db::bump_for_project(tx, project.id).await?;
    Ok((run, pod))
}

/// Starts one run of the built-in S3 backup job for `database` (called by schedule or on demand).
pub async fn start_backup_run(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    project: &deploy::Project,
    host: Uuid,
    app: &Application,
    database: &str,
    trigger: &str,
) -> ApiResult<(i64, String)> {
    start_dbtool_run(tx, project, host, app, database, trigger, None).await
}

/// A run of the backup job, or with `restore` (what `fyrtal-dbtool restore` takes), of the restore job.
/// The two never run at once for one database.
async fn start_dbtool_run(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    project: &deploy::Project,
    host: Uuid,
    app: &Application,
    database: &str,
    trigger: &str,
    restore: Option<&[String]>,
) -> ApiResult<(i64, String)> {
    let Some(db) = app.spec.databases.get(database) else {
        return Err(ApiError::new(StatusCode::NOT_FOUND, format!("the running spec has no database {database:?}")));
    };
    if db.backup.is_none() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!("databases.{database} has no backup bucket configured in the spec"),
        ));
    }
    let backup_job = fyrtal_spec::app::backup_job_name(database);
    let restore_job = fyrtal_spec::app::restore_job_name(database);
    let job = if restore.is_some() { restore_job.clone() } else { backup_job.clone() };
    let busy: Option<String> = sqlx::query("SELECT job FROM job_runs WHERE project_id = $1 AND job = ANY($2) AND state IN ('waiting', 'running')")
        .bind(project.id)
        .bind(vec![backup_job, restore_job.clone()])
        .fetch_optional(&mut **tx)
        .await?
        .map(|r| r.get(0));
    if let Some(running) = busy {
        let what = if running == restore_job { "a restore" } else { "a backup" };
        return Err(ApiError::new(StatusCode::CONFLICT, format!("{what} of {database} is running; wait for it to end")));
    }
    let run: i64 = sqlx::query(
        "INSERT INTO job_runs (project_id, job, revision, pod_id, host_id, trigger, timeout_secs)
         VALUES ($1, $2, $3, '', $4, $5, $6) RETURNING id",
    )
    .bind(project.id)
    .bind(&job)
    .bind(project.revision)
    .bind(host)
    .bind(trigger)
    .bind(fyrtal_spec::app::BACKUP_TIMEOUT_SECS as i64)
    .fetch_one(&mut **tx)
    .await?
    .get(0);
    let label = format!("{trigger}-{run}");
    let template = match restore {
        Some(point) => app.restore_pod(&project.id.to_string(), project.placement, database, &label, point),
        None => app.backup_pod(&project.id.to_string(), project.placement, database, &label),
    }
    .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, format!("databases.{database} backup bucket is missing")))?;
    let pod = template.id.clone();
    sqlx::query("UPDATE job_runs SET pod_id = $2 WHERE id = $1").bind(run).bind(&pod).execute(&mut **tx).await?;
    deploy::insert_pods(tx, project.id, host, project.revision, None, "planned", vec![template]).await?;
    crate::rollout::start_job(tx, run, &pod).await?;
    db::bump_for_project(tx, project.id).await?;
    Ok((run, pod))
}

/// Triggers an on-demand S3 backup for `database` using the bucket configured in `databases.<name>.backup`.
pub async fn backup_database(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, database)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let (actor, _) = user(&state, &headers, WRITE).await?;
    let (run, pod) = dbtool_job(&state, &headers, &name, &database, None, 512).await?;
    let mut tx = state.pool.begin().await?;
    db::audit(&mut tx, Some(actor.token_id), &actor.name, "database.backup", &format!("{name}/{database}"), json!({ "run": run, "pod": pod })).await?;
    tx.commit().await?;
    Ok(Json(json!({ "project": name, "database": database, "job": fyrtal_spec::app::backup_job_name(&database), "run": run, "pod": pod })))
}

#[derive(Deserialize)]
pub struct RestoreBody {
    /// A dump's name, as `fyrtal-dbtool list` and the backup job's log show it.
    #[serde(default)]
    dump: Option<String>,
    /// A moment to bring the database back to, such as `2026-11-28T15:13:07Z`; needs `pointInTime`.
    #[serde(default)]
    time: Option<String>,
}

/// What a restore is asked to bring back, as `fyrtal-dbtool restore` takes it.
pub fn restore_point(body: &RestoreBody, point_in_time: bool) -> Result<Vec<String>, String> {
    let plain = |s: &str, extra: &[char]| !s.is_empty() && s.len() <= 120 && s.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(&c));
    match (body.dump.as_deref().map(str::trim).filter(|d| !d.is_empty()), body.time.as_deref().map(str::trim).filter(|t| !t.is_empty())) {
        (Some(_), Some(_)) => Err("give a dump or a time, not both".into()),
        (Some(dump), None) if plain(dump, &['.', '-', '_']) => Ok(vec!["--dump".into(), dump.into()]),
        (Some(dump), None) => Err(format!("{dump:?} is not a dump's name")),
        (None, Some(_)) if !point_in_time => Err("bringing a database back to a moment needs backup.pointInTime in its spec".into()),
        (None, Some(time)) if plain(time, &['-', ':', '+', '.', ' ', 'T', 'Z']) => Ok(vec!["--time".into(), time.into()]),
        (None, Some(time)) => Err(format!("{time:?} is not a time; write 2026-11-28T15:13:07Z")),
        (None, None) => Ok(vec!["--latest".into()]),
    }
}

/// Brings a database back from its bucket: the latest dump, a named one, or a moment.
/// A dump of its present contents is kept first; then the restored copy takes its place.
pub async fn restore_database(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, database)): Path<(String, String)>,
    Json(body): Json<RestoreBody>,
) -> ApiResult<Json<Value>> {
    let (actor, _) = user(&state, &headers, crate::api::OWNER).await?;
    let (run, pod) = dbtool_job(&state, &headers, &name, &database, Some(&body), 1024).await?;
    let mut tx = state.pool.begin().await?;
    db::audit(
        &mut tx,
        Some(actor.token_id),
        &actor.name,
        "database.restore",
        &format!("{name}/{database}"),
        json!({ "run": run, "pod": pod, "dump": body.dump, "time": body.time }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "project": name, "database": database, "job": fyrtal_spec::app::restore_job_name(&database), "run": run, "pod": pod })))
}

/// The key a database's backups are encrypted with, for an owner to keep somewhere
/// else: without it, the backups in the bucket cannot be read.
pub async fn backup_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, database)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, crate::api::OWNER).await?;
    let mut tx = state.pool.begin().await?;
    let project: Uuid = sqlx::query("SELECT id FROM projects WHERE org_id = $1 AND name = $2")
        .bind(org)
        .bind(&name)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no project named {name:?}")))?
        .get(0);
    let key_name = fyrtal_spec::app::backup_key_name(&database);
    let sealed: String = sqlx::query("SELECT value FROM internal_secrets WHERE project_id = $1 AND name = $2")
        .bind(project)
        .bind(&key_name)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("{database} has no backups configured yet")))?
        .get(0);
    let key = deploy::project_key(&mut tx, &state, project).await?;
    let value = key
        .open(&sealed, &deploy::internal_context(project, &key_name))
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or_else(|| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "cannot open the backup key"))?;
    db::audit(&mut tx, Some(actor.token_id), &actor.name, "database.backup_key", &format!("{name}/{database}"), json!({})).await?;
    tx.commit().await?;
    Ok(Json(json!({
        "database": database,
        "key": value,
        "use": "FYRTAL_BACKUP_KEY for fyrtal-dbtool; keep it apart from the bucket",
    })))
}

/// Starts the backup job, or the restore job with `restore`, after the same checks.
async fn dbtool_job(state: &AppState, headers: &HeaderMap, name: &str, database: &str, restore: Option<&RestoreBody>, memory_mb: i64) -> ApiResult<(i64, String)> {
    let (_, org) = user(state, headers, WRITE).await?;
    let mut tx = state.pool.begin().await?;
    state.hooks.may_deploy(&mut tx, org).await?;
    deploy::lock_project(&mut tx, org, name).await?;
    deploy::lock_placement(&mut tx).await?;
    let row = sqlx::query("SELECT id, host_id, revision, placement FROM projects WHERE org_id = $1 AND name = $2")
        .bind(org)
        .bind(name)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no project named {name:?}")))?;
    let project = deploy::Project::from_row(&row);
    let conflict = |m: String| ApiError::new(StatusCode::CONFLICT, m);
    if deploy::running_deploy(&mut tx, project.id).await?.is_some() {
        return Err(conflict("a deploy is going on; wait for it to end".to_string()));
    }
    let app = deploy::current_spec(&mut tx, &project)
        .await?
        .and_then(|spec| Application::parse(&spec).ok())
        .ok_or_else(|| conflict(format!("project {name:?} has no spec yet")))?;
    let Some(host) = project.host else {
        return Err(conflict(format!("project {name:?} is not placed on a host yet")));
    };
    let hosts = db::hosts_with_reservations(&mut tx, None).await?;
    let Some(h) = hosts.iter().find(|h| h.id == host) else {
        return Err(conflict("the project's host is no longer registered".to_string()));
    };
    let need = crate::schedule::Need { cpu: 0.5, memory_mb, volume_mb: 0 };
    if !h.fits(need, state.policy) {
        return Err(conflict(format!("host {:?} has no room to run this for {database:?} right now", h.name)));
    }
    let point = match restore {
        Some(body) => {
            let point_in_time = app.spec.databases.get(database).and_then(|d| d.backup.as_ref()).is_some_and(|b| b.point_in_time);
            Some(restore_point(body, point_in_time).map_err(|e| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, e))?)
        }
        None => None,
    };
    let trigger = if restore.is_some() { "restore" } else { "backup" };
    let started = start_dbtool_run(&mut tx, &project, host, &app, database, trigger, point.as_deref()).await?;
    tx.commit().await?;
    state.changed.notify_waiters();
    Ok(started)
}

pub async fn run_job(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, job)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, WRITE).await?;
    let mut tx = state.pool.begin().await?;
    state.hooks.may_deploy(&mut tx, org).await?;
    deploy::lock_project(&mut tx, org, &name).await?;
    // A job's pod takes addresses on the host, like a deploy's.
    deploy::lock_placement(&mut tx).await?;
    let row = sqlx::query("SELECT id, host_id, revision, placement FROM projects WHERE org_id = $1 AND name = $2")
        .bind(org)
        .bind(&name)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no project named {name:?}")))?;
    let project = deploy::Project::from_row(&row);
    let conflict = |m: String| ApiError::new(StatusCode::CONFLICT, m);
    if deploy::running_deploy(&mut tx, project.id).await?.is_some() {
        return Err(conflict("a deploy is going on; run jobs once it has ended".to_string()));
    }
    let app = deploy::current_spec(&mut tx, &project)
        .await?
        .and_then(|spec| Application::parse(&spec).ok())
        .ok_or_else(|| conflict(format!("project {name:?} has no spec yet")))?;
    let Some(host) = project.host else {
        return Err(conflict(format!("project {name:?} is not placed on a host yet")));
    };
    if let Some(spec) = app.spec.jobs.get(&job) {
        let need = crate::schedule::Need {
            cpu: spec.resources.cpu,
            memory_mb: fyrtal_spec::app::parse_size_mb(&spec.resources.memory).unwrap_or(fyrtal_spec::app::MIN_MEMORY_MB) as i64,
            volume_mb: 0,
        };
        let hosts = db::hosts_with_reservations(&mut tx, None).await?;
        let Some(h) = hosts.iter().find(|h| h.id == host) else {
            return Err(conflict("the project's host is no longer registered".to_string()));
        };
        if !h.fits(need, state.policy) {
            return Err(conflict(format!("host {:?} has no room to run job {job:?} right now", h.name)));
        }
    }
    let (run, pod) = start_run(&mut tx, &project, host, &app, &job, "manual").await?;
    db::audit(&mut tx, Some(actor.token_id), &actor.name, "job.run", &format!("{name}/{job}"), json!({ "run": run, "pod": pod })).await?;
    tx.commit().await?;
    state.changed.notify_waiters();
    Ok(Json(json!({ "project": name, "job": job, "run": run, "pod": pod })))
}

#[derive(serde::Deserialize)]
pub struct ImportBody {
    /// `postgres://user:password@host:port/database` of the database to copy from.
    source: String,
}

/// The address without what must not be recorded: `host:port/database`.
fn without_credentials(source: &str) -> String {
    let rest = source.split_once("://").map(|(_, r)| r).unwrap_or(source);
    let rest = rest.rsplit_once('@').map(|(_, r)| r).unwrap_or(rest);
    rest.split('?').next().unwrap_or(rest).to_string()
}

/// Validates a PostgreSQL connection URI for `pg_dump --dbname=...`.
/// Rejects CLI flag injection, multi-host URIs, dangerous libpq file/host parameters,
/// percent-encoded host/key smuggling, and non-public literal IPs (including IPv4-mapped IPv6).
fn validate_import_source(source: &str) -> Result<(), &'static str> {
    let rest = source
        .strip_prefix("postgres://")
        .or_else(|| source.strip_prefix("postgresql://"))
        .ok_or("the address to copy from looks like postgres://user:password@host:5432/database")?;
    if source.len() > 2048 || source.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("the address to copy from looks like postgres://user:password@host:5432/database");
    }
    let (authority_and_path, query) = rest.split_once('?').unwrap_or((rest, ""));
    let authority = authority_and_path.split('/').next().unwrap_or("");
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    if hostport.is_empty() {
        return Err("the database address must include a host name");
    }
    // Reject libpq multi-host lists (e.g. `example.com,127.0.0.1:5432`) and percent-encoded host smuggling.
    if hostport.contains(',') || hostport.contains('%') {
        return Err("the database address must name a single external host");
    }
    let host = if let Some(after) = hostport.strip_prefix('[') {
        let (ip, _) = after.split_once(']').ok_or("malformed IPv6 host in database address")?;
        ip
    } else {
        hostport.split(':').next().unwrap_or("")
    };
    let lower_host = host.to_ascii_lowercase();
    if lower_host.is_empty()
        || lower_host == "localhost"
        || lower_host.ends_with(".localhost")
        || lower_host.ends_with(".internal")
        || lower_host.ends_with(".local")
    {
        return Err("the database address must point to an external host");
    }
    if let Ok(ip) = lower_host.parse::<std::net::IpAddr>() {
        if crate::outbound::private(ip) {
            return Err("the database address cannot point to a local or private IP address");
        }
    }
    for param in query.split('&').filter(|p| !p.is_empty()) {
        let key = param.split('=').next().unwrap_or("").to_ascii_lowercase();
        if key.contains('%') {
            return Err("disallowed connection parameter in database address");
        }
        if matches!(
            key.as_str(),
            "host" | "hostaddr" | "passfile" | "pgpassfile" | "service" | "sslkey" | "sslcert" | "sslrootcert" | "sslcrl" | "sslcrldir" | "sslpassword" | "krbsrvname"
        ) {
            return Err("disallowed connection parameter in database address");
        }
    }
    Ok(())
}

/// Copies another PostgreSQL database into one of the project's, as a job.
///
/// The address to copy from holds a password. It is kept sealed, like the
/// passwords the platform makes itself, only while the copy runs; no route
/// returns it and the audit log records the address without it.
pub async fn import_database(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, database)): Path<(String, String)>,
    Json(body): Json<ImportBody>,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, WRITE).await?;
    let source = body.source.trim();
    if let Err(msg) = validate_import_source(source) {
        return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, msg));
    }
    let mut tx = state.pool.begin().await?;
    state.hooks.may_deploy(&mut tx, org).await?;
    deploy::lock_project(&mut tx, org, &name).await?;
    deploy::lock_placement(&mut tx).await?;
    let row = sqlx::query("SELECT id, host_id, revision, placement FROM projects WHERE org_id = $1 AND name = $2")
        .bind(org)
        .bind(&name)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no project named {name:?}")))?;
    let project = deploy::Project::from_row(&row);
    let conflict = |m: String| ApiError::new(StatusCode::CONFLICT, m);
    let app = deploy::current_spec(&mut tx, &project)
        .await?
        .and_then(|spec| Application::parse(&spec).ok())
        .ok_or_else(|| conflict(format!("project {name:?} has no spec yet")))?;
    let Some(host) = project.host else {
        return Err(conflict(format!("project {name:?} is not placed on a host yet")));
    };
    let job = fyrtal_spec::app::import_job_name(&database);
    let run_tag = |run: i64| format!("import-{run}");
    let Some(sample_pod) = app.import_pod("", 0, &database, "") else {
        return Err(ApiError::new(StatusCode::NOT_FOUND, format!("the running spec has no database {database:?}")));
    };
    let hosts = db::hosts_with_reservations(&mut tx, None).await?;
    let Some(h) = hosts.iter().find(|h| h.id == host) else {
        return Err(conflict("the project's host is no longer registered".to_string()));
    };
    let need = crate::schedule::Need {
        cpu: sample_pod.cpu,
        memory_mb: sample_pod.memory_mb as i64,
        volume_mb: 0,
    };
    if !h.fits(need, state.policy) {
        return Err(conflict(format!("host {:?} has no room to import into {database:?} right now", h.name)));
    }
    if deploy::running_deploy(&mut tx, project.id).await?.is_some() {
        return Err(conflict("a deploy is going on; copy the data in once it has ended".to_string()));
    }
    let busy = sqlx::query("SELECT 1 FROM job_runs WHERE project_id = $1 AND job = $2 AND state IN ('waiting', 'running')")
        .bind(project.id)
        .bind(&job)
        .fetch_optional(&mut *tx)
        .await?
        .is_some();
    if busy {
        return Err(conflict(format!("data is already being copied into {database}")));
    }

    let kept = fyrtal_spec::app::import_source_name(&database);
    let key = deploy::project_key(&mut tx, &state, project.id).await?;
    let sealed = key.seal(source.as_bytes(), &deploy::internal_context(project.id, &kept)).map_err(|e| {
        eprintln!("fyrtal-control: cannot seal an import's source: {e:#}");
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    })?;
    sqlx::query(
        "INSERT INTO internal_secrets (project_id, name, value) VALUES ($1, $2, $3)
         ON CONFLICT (project_id, name) DO UPDATE SET value = EXCLUDED.value",
    )
    .bind(project.id)
    .bind(&kept)
    .bind(sealed)
    .execute(&mut *tx)
    .await?;

    let run: i64 = sqlx::query(
        "INSERT INTO job_runs (project_id, job, revision, pod_id, host_id, trigger, timeout_secs)
         VALUES ($1, $2, $3, '', $4, 'import', $5) RETURNING id",
    )
    .bind(project.id)
    .bind(&job)
    .bind(project.revision)
    .bind(host)
    .bind(fyrtal_spec::app::IMPORT_TIMEOUT_SECS as i64)
    .fetch_one(&mut *tx)
    .await?
    .get(0);
    let template = app
        .import_pod(&project.id.to_string(), project.placement, &database, &run_tag(run))
        .expect("the database is in the spec");
    let pod = template.id.clone();
    sqlx::query("UPDATE job_runs SET pod_id = $2 WHERE id = $1").bind(run).bind(&pod).execute(&mut *tx).await?;
    deploy::insert_pods(&mut tx, project.id, host, project.revision, None, "planned", vec![template]).await?;
    crate::rollout::start_job(&mut tx, run, &pod).await?;
    db::bump_for_project(&mut tx, project.id).await?;
    db::audit(
        &mut tx,
        Some(actor.token_id),
        &actor.name,
        "database.import",
        &format!("{name}/{database}"),
        json!({ "run": run, "from": without_credentials(source) }),
    )
    .await?;
    tx.commit().await?;
    state.changed.notify_waiters();
    Ok(Json(json!({ "project": name, "database": database, "job": job, "run": run, "pod": pod })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_recorded_without_its_password() {
        assert_eq!(without_credentials("postgres://app:s3cret@db.example.com:5432/shop?sslmode=require"), "db.example.com:5432/shop");
        assert_eq!(without_credentials("postgresql://u:p%40ss@[2001:db8::1]:5432/x"), "[2001:db8::1]:5432/x");
        assert_eq!(without_credentials("postgres://db.example.com/shop"), "db.example.com/shop");
        assert_eq!(without_credentials("postgres://user:pw@rd@host/shop"), "host/shop", "an unescaped @ in a password still hides it");
    }

    fn body(dump: Option<&str>, time: Option<&str>) -> RestoreBody {
        RestoreBody { dump: dump.map(str::to_string), time: time.map(str::to_string) }
    }

    #[test]
    fn a_restore_asks_for_one_thing_in_plain_words() {
        assert_eq!(restore_point(&body(None, None), false).unwrap(), vec!["--latest"]);
        assert_eq!(restore_point(&body(Some("20261128T020000Z.pgdump.enc"), None), false).unwrap(), vec!["--dump", "20261128T020000Z.pgdump.enc"]);
        assert_eq!(restore_point(&body(None, Some("2026-11-28T15:13:07Z")), true).unwrap(), vec!["--time", "2026-11-28T15:13:07Z"]);
        assert!(restore_point(&body(None, Some("2026-11-28T15:13:07Z")), false).unwrap_err().contains("pointInTime"));
        assert!(restore_point(&body(Some("a"), Some("b")), true).is_err());
        assert!(restore_point(&body(Some("../other/x"), None), true).is_err(), "a name cannot reach another database's backups");
        assert!(restore_point(&body(None, Some("now; rm -rf /")), true).is_err());
    }

    #[test]
    fn import_source_rejects_multihost_ipv4_mapped_and_encoded_param_bypasses() {
        assert!(validate_import_source("postgres://app:secret@db.example.com:5432/prod?sslmode=require").is_ok());
        assert!(validate_import_source("postgresql://u:p@[2001:db8::5]:5432/prod").is_ok());
        for bad in [
            "postgres://u:p@example.com,127.0.0.1:5432/db",
            "postgres://u:p@[::ffff:127.0.0.1]:5432/db",
            "postgres://u:p@[::ffff:169.254.169.254]:5432/db",
            "postgres://u:p@127.0.0.1:5432/db",
            "postgres://u:p@db.INTERNAL:5432/db",
            "postgres://u:p@db.LOCAL:5432/db",
            "postgres://u:p@sub.localhost:5432/db",
            "postgres://u:p@127.0.0.%31:5432/db",
            "postgres://u:p@db.example.com:5432/db?%68ost=127.0.0.1",
            "postgres://u:p@db.example.com:5432/db?pg%70assfile=/etc/passwd",
            "postgres://u:p@db.example.com:5432/db?hostaddr=127.0.0.1",
        ] {
            assert!(validate_import_source(bad).is_err(), "expected {bad} to be rejected");
        }
    }
}
