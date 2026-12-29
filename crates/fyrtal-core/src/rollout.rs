//! Carrying out deploys, one step at a time.
//!
//! A deploy is planned in one transaction (see `deploy.rs`) and then carried
//! out here over many small ones. Everything a step needs is in the database,
//! so a control plane that restarts in the middle of a deploy continues it.
//!
//! The order is always the same:
//!
//! 1. **databases.** A database owns its volume, so its old pod is stopped
//!    before the new one starts. This is the only step with an interruption.
//! 2. **jobs** marked `beforeDeploy`, one after another. A job that fails stops
//!    the deploy while the old version is still serving.
//! 3. **services**, each after the services it uses. The new pods start next to
//!    the old ones, and nobody is sent to them yet. Once all of them are
//!    healthy, the callers' address lists switch to them in one step and the
//!    old pods are told apart as draining.
//! 4. **cleanup.** Draining pods are stopped once every host has the new
//!    address lists and a few seconds have passed for requests in flight.
//!
//! A deploy that fails leaves the pods that were serving in place.

use std::collections::BTreeMap;
use std::time::Duration;

use fyrtal_spec::app::Application;
use serde_json::{json, Value};
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::api::AppState;
use crate::{db, deploy};

/// A draining pod is stopped this long after callers were given the new
/// addresses. Supervisors and edges re-read their address lists every second
/// or two; the rest is for connections that were just being opened.
const DRAIN_SECS: f64 = 5.0;
/// A draining pod is stopped after this long even if a host never confirmed
/// the new addresses, so one silent host cannot hold a deploy forever.
const DRAIN_AT_MOST_SECS: f64 = 60.0;
/// A new pod whose container exited this often is not going to become healthy.
const GIVE_UP_AFTER_RESTARTS: i64 = 3;

type Tx<'a> = Transaction<'a, Postgres>;

/// Runs until the process ends.
pub async fn run(state: AppState) {
    loop {
        tokio::select! {
            _ = state.rollout.notified() => {}
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
        if let Err(e) = tick(&state).await {
            eprintln!("fyrtal-control: rollout step failed: {e:#}");
        }
    }
}

async fn tick(state: &AppState) -> anyhow::Result<()> {
    // Every project with something to move forward: a deploy, a job, pods to
    // stop, or a deploy that is waiting for the one before it.
    let busy = sqlx::query(
        "SELECT p.id, p.org_id, p.name FROM projects p
         WHERE p.redeploy
            OR EXISTS (SELECT 1 FROM deploys d WHERE d.project_id = p.id AND d.state = 'running')
            OR EXISTS (SELECT 1 FROM job_runs j WHERE j.project_id = p.id AND j.state = 'running')
            OR EXISTS (SELECT 1 FROM pods x WHERE x.project_id = p.id AND x.state = 'draining')",
    )
    .fetch_all(&state.pool)
    .await?;
    if busy.is_empty() {
        return Ok(());
    }
    for row in busy {
        let (project, org, name): (Uuid, Uuid, String) = (row.get("id"), row.get("org_id"), row.get("name"));
        // One project's step is one transaction under that project's lock, so
        // a slow or failing project does not hold up the others.
        if let Err(e) = step_project(state, project, org, &name).await {
            eprintln!("fyrtal-control: rollout step for {name} failed: {e:#}");
        }
    }
    // Cheap, and simpler than tracking which step changed something.
    state.changed.notify_waiters();
    Ok(())
}

async fn step_project(state: &AppState, project: Uuid, org: Uuid, name: &str) -> anyhow::Result<()> {
    let mut tx = state.pool.begin().await?;
    deploy::lock_project(&mut tx, org, name).await?;
    reap_jobs(&mut tx, project).await?;
    let running = sqlx::query(
        "SELECT d.id, d.project_id, d.revision, d.phase, d.reason,
                extract(epoch FROM now() - d.phase_at)::double precision AS in_phase
         FROM deploys d WHERE d.state = 'running' AND d.project_id = $1",
    )
    .bind(project)
    .fetch_optional(&mut *tx)
    .await?
    .map(|r| Deploy {
        id: r.get("id"),
        project: r.get("project_id"),
        revision: r.get("revision"),
        phase: r.get("phase"),
        in_phase_secs: r.get("in_phase"),
    });
    if let Some(d) = running {
        advance(&mut tx, state, d).await?;
    }
    reap_draining(&mut tx, project).await?;
    redeploy_waiting(&mut tx, state, project).await?;
    tx.commit().await?;
    crate::notify::wake();
    Ok(())
}

struct Deploy {
    id: i64,
    project: Uuid,
    revision: i32,
    phase: String,
    in_phase_secs: f64,
}

enum Step {
    Waiting,
    Done,
    Failed(String),
}

/// Adds a line to the deploy's history.
async fn event(tx: &mut Tx<'_>, deploy: i64, text: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE deploys SET events = events || jsonb_build_array(jsonb_build_object(
             'at', extract(epoch FROM now())::double precision, 'text', $2::text)) WHERE id = $1",
    )
    .bind(deploy)
    .bind(text)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn enter(tx: &mut Tx<'_>, deploy: &mut Deploy, phase: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE deploys SET phase = $2, step = NULL, phase_at = now() WHERE id = $1")
        .bind(deploy.id)
        .bind(phase)
        .execute(&mut **tx)
        .await?;
    deploy.phase = phase.to_string();
    deploy.in_phase_secs = 0.0;
    Ok(())
}

/// Restarts the clock that decides when a step has taken too long.
async fn step(tx: &mut Tx<'_>, deploy: i64, name: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE deploys SET step = $2, phase_at = now() WHERE id = $1")
        .bind(deploy)
        .bind(name)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn advance(tx: &mut Tx<'_>, state: &AppState, mut d: Deploy) -> anyhow::Result<()> {
    let spec: Option<String> = sqlx::query("SELECT spec FROM revisions WHERE project_id = $1 AND number = $2")
        .bind(d.project)
        .bind(d.revision)
        .fetch_optional(&mut **tx)
        .await?
        .map(|r| r.get(0));
    let Some(app) = spec.as_deref().and_then(|s| Application::parse(s).ok()) else {
        return finish(tx, state, &d, "failed", "the revision's spec can no longer be read").await;
    };
    let timeout = state.rollout_timeout.as_secs_f64();

    // A phase that has nothing to do falls through to the next one at once.
    loop {
        match d.phase.as_str() {
            "databases" => {
                // Roll primary databases first so they are healthy and accepting
                // replication connections before read replicas run pg_basebackup.
                for name in app.spec.databases.keys() {
                    match roll(tx, &d, "database", Some(name), timeout).await? {
                        Step::Waiting => return Ok(()),
                        Step::Failed(why) => return finish(tx, state, &d, "failed", &why).await,
                        Step::Done => {}
                    }
                }
                for (name, db) in &app.spec.databases {
                    if db.read_replicas > 0 {
                        let replica_svc = fyrtal_spec::app::read_replica_service_name(name);
                        match roll(tx, &d, "database", Some(&replica_svc), timeout).await? {
                            Step::Waiting => return Ok(()),
                            Step::Failed(why) => return finish(tx, state, &d, "failed", &why).await,
                            Step::Done => {}
                        }
                    }
                    if db.pooler.is_some() {
                        let pooler_svc = fyrtal_spec::app::pooler_service_name(name);
                        match roll(tx, &d, "database", Some(&pooler_svc), timeout).await? {
                            Step::Waiting => return Ok(()),
                            Step::Failed(why) => return finish(tx, state, &d, "failed", &why).await,
                            Step::Done => {}
                        }
                    }
                }
                enter(tx, &mut d, "jobs").await?;
            }
            "jobs" => {
                let runs = sqlx::query("SELECT id, job, pod_id, state, message FROM job_runs WHERE deploy_id = $1 ORDER BY id")
                    .bind(d.id)
                    .fetch_all(&mut **tx)
                    .await?;
                let state_of = |r: &sqlx::postgres::PgRow| r.get::<String, _>("state");
                if let Some(failed) = runs.iter().find(|r| state_of(r) == "failed") {
                    let why = format!(
                        "job {} failed: {}; nothing was replaced",
                        failed.get::<String, _>("job"),
                        failed.get::<Option<String>, _>("message").unwrap_or_default()
                    );
                    return finish(tx, state, &d, "failed", &why).await;
                }
                if runs.iter().any(|r| state_of(r) == "running") {
                    return Ok(());
                }
                match runs.iter().find(|r| state_of(r) == "waiting") {
                    Some(next) => {
                        let job: String = next.get("job");
                        start_job(tx, next.get("id"), &next.get::<String, _>("pod_id")).await?;
                        step(tx, d.id, &job).await?;
                        event(tx, d.id, &format!("job {job} started")).await?;
                        db::bump_for_project(tx, d.project).await?;
                        return Ok(());
                    }
                    None => enter(tx, &mut d, "services").await?,
                }
            }
            "services" => {
                for service in app.rollout_order() {
                    match roll(tx, &d, "service", Some(service), timeout).await? {
                        Step::Waiting => return Ok(()),
                        Step::Failed(why) => return finish(tx, state, &d, "failed", &why).await,
                        Step::Done => {}
                    }
                }
                enter(tx, &mut d, "functions").await?;
            }
            "functions" => {
                // New functions are loaded by their hosts before anything is switched to them: a
                // host that cannot pull, compile or serve one fails the deploy, and what is
                // serving stays where it is.
                let planned = sqlx::query("SELECT 1 FROM functions WHERE deploy_id = $1 AND state = 'planned' LIMIT 1")
                    .bind(d.id)
                    .fetch_optional(&mut **tx)
                    .await?
                    .is_some();
                if planned {
                    db::bump_for_project(tx, d.project).await?;
                    sqlx::query(
                        "UPDATE functions f SET state = 'starting', status = NULL, status_at = NULL, ready_gen = h.generation
                         FROM hosts h WHERE h.id = f.host_id AND f.deploy_id = $1 AND f.state = 'planned'",
                    )
                    .bind(d.id)
                    .execute(&mut **tx)
                    .await?;
                    step(tx, d.id, "loading functions").await?;
                    event(tx, d.id, "hosts are loading the new serverless functions").await?;
                    return Ok(());
                }
                let starting = sqlx::query(
                    "SELECT f.name, h.name AS host, f.status->>'phase' AS phase, f.status->>'error' AS error,
                            COALESCE((f.status->>'generation')::bigint >= f.ready_gen, false) AS fresh
                     FROM functions f JOIN hosts h ON h.id = f.host_id
                     WHERE f.deploy_id = $1 AND f.state = 'starting' ORDER BY f.name, h.name",
                )
                .bind(d.id)
                .fetch_all(&mut **tx)
                .await?;
                let reported = |r: &sqlx::postgres::PgRow, phase: &str| {
                    r.get::<bool, _>("fresh") && r.get::<Option<String>, _>("phase").as_deref() == Some(phase)
                };
                if let Some(failed) = starting.iter().find(|r| reported(r, "failed")) {
                    let why = format!(
                        "function {} could not be loaded on host {}: {}; what was serving is unchanged",
                        failed.get::<String, _>("name"),
                        failed.get::<String, _>("host"),
                        failed.get::<Option<String>, _>("error").unwrap_or_default()
                    );
                    return finish(tx, state, &d, "failed", &why).await;
                }
                if let Some(slow) = starting.iter().find(|r| !reported(r, "running")) {
                    if d.in_phase_secs > timeout {
                        let why = format!(
                            "function {} was not loaded on host {} within {timeout:.0} seconds; what was serving is unchanged",
                            slow.get::<String, _>("name"),
                            slow.get::<String, _>("host")
                        );
                        return finish(tx, state, &d, "failed", &why).await;
                    }
                    return Ok(());
                }
                let activated = sqlx::query(
                    "UPDATE functions SET state = 'active' WHERE deploy_id = $1 AND state = 'starting'",
                )
                .bind(d.id)
                .execute(&mut **tx)
                .await?
                .rows_affected();
                if activated > 0 {
                    // Remove superseded revisions of the same function names so fyrtal-wasm swaps
                    // atomically in one desired-state snapshot.
                    sqlx::query(
                        "DELETE FROM functions WHERE project_id = $1 AND leaving
                           AND name IN (SELECT name FROM functions WHERE deploy_id = $2 AND state = 'active')",
                    )
                    .bind(d.project)
                    .bind(d.id)
                    .execute(&mut **tx)
                    .await?;
                    event(
                        tx,
                        d.id,
                        &format!("activated {activated} serverless {}", if activated == 1 { "function" } else { "functions" }),
                    )
                    .await?;
                    db::bump_for_project(tx, d.project).await?;
                }
                enter(tx, &mut d, "cleanup").await?;
            }
            "cleanup" => {
                // What is left are pods of services that left the spec and replicas no longer wanted.
                let drained = sqlx::query(
                    "UPDATE pods SET state = 'draining', state_at = now() WHERE project_id = $1 AND leaving AND state = 'active'",
                )
                .bind(d.project)
                .execute(&mut **tx)
                .await?
                .rows_affected();
                if drained > 0 {
                    event(tx, d.id, &format!("{drained} pods that are no longer in the spec stop taking connections")).await?;
                    db::bump_for_project(tx, d.project).await?;
                }
                let removed_fns: i64 = sqlx::query("SELECT count(*) FROM functions WHERE project_id = $1 AND leaving")
                    .bind(d.project)
                    .fetch_one(&mut **tx)
                    .await?
                    .get(0);
                if removed_fns > 0 {
                    db::bump_for_project(tx, d.project).await?;
                    sqlx::query("DELETE FROM functions WHERE project_id = $1 AND leaving")
                        .bind(d.project)
                        .execute(&mut **tx)
                        .await?;
                    event(
                        tx,
                        d.id,
                        &format!("removed {removed_fns} serverless {}", if removed_fns == 1 { "function" } else { "functions" }),
                    )
                    .await?;
                }
                let draining: i64 = sqlx::query("SELECT count(*) FROM pods WHERE project_id = $1 AND state = 'draining'")
                    .bind(d.project)
                    .fetch_one(&mut **tx)
                    .await?
                    .get(0);
                if draining > 0 {
                    return Ok(());
                }
                sqlx::query("DELETE FROM pods WHERE project_id = $1 AND state = 'replaced'")
                    .bind(d.project)
                    .execute(&mut **tx)
                    .await?;
                return finish(tx, state, &d, "done", "").await;
            }
            other => return finish(tx, state, &d, "failed", &format!("unknown phase {other:?}")).await,
        }
    }
}

/// Replaces the pods of one kind, optionally of one service.
///
/// Databases stop the old pod first, because two servers must never share a
/// volume. Services start the new pods first and switch when they are healthy.
async fn roll(tx: &mut Tx<'_>, d: &Deploy, kind: &str, service: Option<&str>, timeout: f64) -> anyhow::Result<Step> {
    let stop_old_first = kind == "database";
    let what = |names: &[String]| match service {
        Some(s) => format!("service {s}"),
        None => format!("database {}", names.join(", ")),
    };

    let planned: Vec<String> = sqlx::query(
        "SELECT DISTINCT service FROM pods
         WHERE deploy_id = $1 AND state = 'planned' AND kind = $2 AND ($3::text IS NULL OR service = $3) ORDER BY service",
    )
    .bind(d.id)
    .bind(kind)
    .bind(service)
    .fetch_all(&mut **tx)
    .await?
    .iter()
    .map(|r| r.get(0))
    .collect();
    if !planned.is_empty() {
        let has_volume: bool = if stop_old_first {
            true
        } else {
            sqlx::query(
                "SELECT EXISTS (
                    SELECT 1 FROM pods
                    WHERE deploy_id = $1 AND state = 'planned' AND kind = $2 AND service = ANY($3)
                      AND jsonb_array_length(COALESCE(spec->'volumes', '[]')) > 0
                 )",
            )
            .bind(d.id)
            .bind(kind)
            .bind(&planned)
            .fetch_one(&mut **tx)
            .await?
            .get(0)
        };
        if has_volume {
            // Keep the old pod row as 'replaced' (not sent to the host) so two pods never mount
            // the same volume simultaneously, including cross-service volume handoffs (e.g. replica
            // promotion moving a volume from `<db>-read` to `<db>`), while still restoring cleanly
            // if the new pod fails.
            sqlx::query(
                "UPDATE pods SET state = 'replaced', state_at = now()
                 WHERE project_id = $1 AND leaving
                   AND (
                       (kind = $2 AND service = ANY($3))
                       OR EXISTS (
                           SELECT 1 FROM jsonb_array_elements(COALESCE(pods.spec->'volumes', '[]')) v
                           WHERE v->>'id' IN (
                               SELECT pv->>'id'
                               FROM pods p2, jsonb_array_elements(COALESCE(p2.spec->'volumes', '[]')) pv
                               WHERE p2.deploy_id = $4 AND p2.state = 'planned' AND p2.kind = $2 AND p2.service = ANY($3)
                           )
                       )
                   )",
            )
            .bind(d.project)
            .bind(kind)
            .bind(&planned)
            .bind(d.id)
            .execute(&mut **tx)
            .await?;
        }
        let started = sqlx::query(
            "UPDATE pods SET state = 'starting', state_at = now()
             WHERE deploy_id = $1 AND state = 'planned' AND kind = $2 AND service = ANY($3)",
        )
        .bind(d.id)
        .bind(kind)
        .bind(&planned)
        .execute(&mut **tx)
        .await?
        .rows_affected();
        step(tx, d.id, &planned.join(", ")).await?;
        event(tx, d.id, &format!("{}: starting {started} new {}", what(&planned), if started == 1 { "pod" } else { "pods" })).await?;
        db::bump_for_project(tx, d.project).await?;
        return Ok(Step::Waiting);
    }

    let starting = sqlx::query(
        "SELECT id, service, status->>'phase' AS phase, status->>'health' AS health, status->>'error' AS error,
                CASE WHEN status->>'restarts' ~ '^[0-9]+$' THEN (status->>'restarts')::bigint ELSE 0 END AS restarts,
                status->>'last_exit_code' AS exit_code,
                COALESCE(status_at > state_at, false) AS fresh
         FROM pods WHERE deploy_id = $1 AND state = 'starting' AND kind = $2 AND ($3::text IS NULL OR service = $3) ORDER BY service",
    )
    .bind(d.id)
    .bind(kind)
    .bind(service)
    .fetch_all(&mut **tx)
    .await?;
    if starting.is_empty() {
        return Ok(Step::Done);
    }
    let names: Vec<String> = {
        let mut n: Vec<String> = starting.iter().map(|r| r.get("service")).collect();
        n.dedup();
        n
    };
    let text = |r: &sqlx::postgres::PgRow, key: &str| r.get::<Option<String>, _>(key).unwrap_or_default();
    for r in &starting {
        if !r.get::<bool, _>("fresh") {
            continue;
        }
        let id: String = r.get("id");
        if text(r, "phase") == "failed" {
            return Ok(Step::Failed(format!("{}: pod {id} could not start: {}", what(&names), text(r, "error"))));
        }
        if r.get::<i64, _>("restarts") >= GIVE_UP_AFTER_RESTARTS {
            return Ok(Step::Failed(format!(
                "{}: the container of pod {id} keeps exiting (last exit code {})",
                what(&names),
                text(r, "exit_code")
            )));
        }
    }
    let ready = starting
        .iter()
        .all(|r| r.get::<bool, _>("fresh") && text(r, "phase") == "running" && text(r, "health") == "healthy");
    if !ready {
        if d.in_phase_secs > timeout {
            return Ok(Step::Failed(format!(
                "{}: the new pods did not become healthy within {timeout:.0} seconds",
                what(&names)
            )));
        }
        return Ok(Step::Waiting);
    }

    sqlx::query("UPDATE pods SET state = 'active', state_at = now() WHERE deploy_id = $1 AND state = 'starting' AND kind = $2 AND service = ANY($3)")
        .bind(d.id)
        .bind(kind)
        .bind(&names)
        .execute(&mut **tx)
        .await?;
    let draining = sqlx::query(
        "UPDATE pods SET state = 'draining', state_at = now()
         WHERE project_id = $1 AND kind = $2 AND leaving AND state = 'active' AND service = ANY($3)",
    )
    .bind(d.project)
    .bind(kind)
    .bind(&names)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    let tail = match draining {
        0 => String::new(),
        n => format!("; {n} old {} no new connections", if n == 1 { "pod takes" } else { "pods take" }),
    };
    event(tx, d.id, &format!("{}: the new pods are healthy and in use{tail}", what(&names))).await?;
    db::bump_for_project(tx, d.project).await?;
    Ok(Step::Done)
}

/// Sends a job's pod to its host.
pub async fn start_job(tx: &mut Tx<'_>, run: i64, pod: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE pods SET state = 'starting', state_at = now() WHERE id = $1")
        .bind(pod)
        .execute(&mut **tx)
        .await?;
    sqlx::query("UPDATE job_runs SET state = 'running', started_at = now() WHERE id = $1")
        .bind(run)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Records the outcome of every job that has ended or run out of time, and
/// removes its pod. Covers jobs started by a deploy and jobs started by hand.
async fn reap_jobs(tx: &mut Tx<'_>, project: Uuid) -> anyhow::Result<()> {
    let runs = sqlx::query(
        "SELECT j.id, j.project_id, j.job, j.trigger, j.pod_id, j.deploy_id, j.timeout_secs,
                extract(epoch FROM now() - j.started_at)::double precision AS ran,
                p.id IS NULL AS gone, p.status, COALESCE(p.status_at > p.state_at, false) AS fresh
         FROM job_runs j LEFT JOIN pods p ON p.id = j.pod_id WHERE j.state = 'running' AND j.project_id = $1",
    )
    .bind(project)
    .fetch_all(&mut **tx)
    .await?;
    for r in runs {
        let status: Option<Value> = r.get("status");
        let field = |k: &str| status.as_ref().and_then(|s| s.get(k)).cloned().unwrap_or(Value::Null);
        let ran: f64 = r.get::<Option<f64>, _>("ran").unwrap_or(0.0);
        let timeout: i64 = r.get("timeout_secs");
        let outcome: Option<(bool, Option<i64>, String)> = if r.get::<bool, _>("gone") {
            Some((false, None, "its pod was removed before it finished".to_string()))
        } else if r.get::<bool, _>("fresh") && field("phase") == json!("exited") {
            let code = field("last_exit_code").as_i64();
            match code {
                Some(0) => Some((true, code, String::new())),
                Some(c) => Some((false, code, format!("it exited with code {c}"))),
                None => Some((false, None, "it was stopped before it ran".to_string())),
            }
        } else if r.get::<bool, _>("fresh") && field("phase") == json!("failed") {
            Some((false, None, field("error").as_str().unwrap_or("it could not start").to_string()))
        } else if ran > timeout as f64 {
            Some((false, None, format!("it did not finish within {timeout} seconds")))
        } else {
            None
        };
        let Some((ok, code, message)) = outcome else {
            continue;
        };
        let (id, project): (i64, Uuid) = (r.get("id"), r.get("project_id"));
        sqlx::query("UPDATE job_runs SET state = $2, exit_code = $3, message = $4, finished_at = now() WHERE id = $1")
            .bind(id)
            .bind(if ok { "succeeded" } else { "failed" })
            .bind(code.map(|c| c as i32))
            .bind(&message)
            .execute(&mut **tx)
            .await?;
        let job: String = r.get("job");
        // A job of a deploy fails the deploy, which says so itself. One that ran by the clock or by hand says it here.
        if !ok && r.get::<Option<i64>, _>("deploy_id").is_none() {
            if let Some((org, name)) = crate::notify::project(tx, project).await? {
                crate::notify::tell(
                    tx,
                    org,
                    &format!("job:{name}/{job}"),
                    60,
                    crate::notify::Audience::Builders,
                    format!("Job {job} of {name} failed"),
                    format!("A run of job {job} in project {name} failed: {message}.\n\nIts log is in the job's panel:\n\n{}", crate::notify::project_link(&name)),
                )
                .await?;
                // A backup that fails is the installation's concern too: its operators answer for the data.
                // Skip if the project already belongs to the operator organization (notified above).
                if let Some(database) = job.strip_prefix("backup-") {
                    if crate::notify::operators(tx).await? != Some(org) {
                        crate::notify::tell_operators(
                            tx,
                            &format!("backup:{name}/{database}"),
                            60,
                            format!("the backup of database {database} of {name} failed"),
                            format!("A backup of database {database} in project {name} failed: {message}.\n\n{}", crate::notify::project_link(&name)),
                        )
                        .await?;
                    }
                }
            }
        }
        // An import is over either way: the address it copied from, with its password, is not kept.
        if r.get::<String, _>("trigger") == "import" {
            if let Some(database) = job.strip_prefix("import-") {
                sqlx::query("DELETE FROM internal_secrets WHERE project_id = $1 AND name = $2")
                    .bind(project)
                    .bind(fyrtal_spec::app::import_source_name(database))
                    .execute(&mut **tx)
                    .await?;
            }
        }
        // What the run reserved while it ran is recorded for the invoice, before its pod's row goes.
        sqlx::query(
            "INSERT INTO usage_periods (org_id, project_id, project, job, cpu, memory_mb, volume_mb, from_at, to_at)
             SELECT pr.org_id, pr.id, pr.name, j.job,
                    COALESCE((p.spec->'resources'->>'cpu')::double precision, 0),
                    COALESCE((p.spec->'resources'->>'memory_mb')::bigint, 0), 0, j.started_at, now()
             FROM job_runs j JOIN projects pr ON pr.id = j.project_id JOIN pods p ON p.id = j.pod_id
             WHERE j.id = $1 AND j.started_at IS NOT NULL",
        )
        .bind(id)
        .execute(&mut **tx)
        .await?;
        // Tell the host before the pod row is deleted so it learns to stop the job pod.
        db::bump_for_project(tx, project).await?;
        // The pod's directory, with its log, stays on the host for an hour.
        sqlx::query("DELETE FROM pods WHERE id = $1")
            .bind(r.get::<String, _>("pod_id"))
            .execute(&mut **tx)
            .await?;
        if let Some(deploy) = r.get::<Option<i64>, _>("deploy_id") {
            let job: String = r.get("job");
            let line = if ok {
                format!("job {job} finished in {ran:.0} seconds")
            } else {
                format!("job {job} failed: {message}")
            };
            event(tx, deploy, &line).await?;
        }
    }
    Ok(())
}

/// Starts the deploy that a change of secrets asked for while another deploy was going on.
async fn redeploy_waiting(tx: &mut Tx<'_>, state: &AppState, project: Uuid) -> anyhow::Result<()> {
    let waiting = sqlx::query(
        "SELECT p.id, p.host_id, p.revision, p.placement, p.name FROM projects p
         WHERE p.id = $1 AND p.redeploy
           AND NOT EXISTS (SELECT 1 FROM deploys d WHERE d.project_id = p.id AND d.state = 'running')",
    )
    .bind(project)
    .fetch_all(&mut **tx)
    .await?;
    for row in waiting {
        let project = deploy::Project::from_row(&row);
        let name: String = row.get("name");
        sqlx::query("UPDATE projects SET redeploy = false WHERE id = $1").bind(project.id).execute(&mut **tx).await?;
        let Some(app) = deploy::current_spec(tx, &project).await?.and_then(|s| Application::parse(&s).ok()) else {
            continue;
        };
        let request = deploy::Request {
            reason: "secret",
            run_jobs: false,
            move_to: None,
            actor: "system",
        };
        sqlx::query("SAVEPOINT redeploy_waiting").execute(&mut **tx).await?;
        match deploy::start_deploy(tx, state, &project, &name, &app, project.revision, request).await {
            Ok(_) => {
                sqlx::query("RELEASE SAVEPOINT redeploy_waiting").execute(&mut **tx).await?;
            }
            Err(e) => {
                sqlx::query("ROLLBACK TO SAVEPOINT redeploy_waiting").execute(&mut **tx).await?;
                sqlx::query("RELEASE SAVEPOINT redeploy_waiting").execute(&mut **tx).await?;
                eprintln!("fyrtal-control: cannot replace the pods of {name} after a secret changed: {}", e.message());
            }
        }
    }
    Ok(())
}

/// Stops draining pods whose callers have all been told to go elsewhere.
async fn reap_draining(tx: &mut Tx<'_>, of: Uuid) -> anyhow::Result<()> {
    // A host counts as told once it has applied its latest generation. A host
    // that has not been heard from is not waited for.
    let due = String::from(
        "SELECT p.id FROM pods p
         WHERE p.project_id = $4 AND p.state = 'draining' AND (
            p.state_at < now() - make_interval(secs => $2)
            OR (p.state_at < now() - make_interval(secs => $1) AND NOT EXISTS (
                SELECT 1 FROM hosts h
                WHERE h.last_seen_at > now() - make_interval(secs => $3)
                  AND ((h.applied_generation < h.generation
                        AND h.id IN (SELECT host_id FROM pods WHERE project_id = p.project_id))
                       OR ({edge_behind} AND EXISTS (SELECT 1 FROM hostnames WHERE project_id = p.project_id)))
            ))
         )",
    ).replace("{edge_behind}", db::EDGE_BEHIND);
    let ids: Vec<String> = sqlx::query(sqlx::AssertSqlSafe(due))
        .bind(DRAIN_SECS)
        .bind(DRAIN_AT_MOST_SECS)
        .bind(db::HOST_SEEN_WITHIN_SECS as f64)
        .bind(of)
        .fetch_all(&mut **tx)
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    if !ids.is_empty() {
        // The hosts are told before the rows go, while the pods still name them.
        db::bump_for_project(tx, of).await?;
        sqlx::query("DELETE FROM pods WHERE id = ANY($1)")
            .bind(&ids)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

/// Ends a deploy. One that did not succeed gives back what it had reserved and
/// leaves every pod that is serving where it is.
async fn finish(tx: &mut Tx<'_>, state: &AppState, d: &Deploy, outcome: &str, message: &str) -> anyhow::Result<()> {
    end(tx, state, d.id, d.project, outcome, message).await
}

pub async fn end(tx: &mut Tx<'_>, state: &AppState, deploy: i64, project: Uuid, outcome: &str, message: &str) -> anyhow::Result<()> {
    if outcome != "done" {
        db::bump_for_project(tx, project).await?;
        sqlx::query("DELETE FROM pods WHERE deploy_id = $1 AND state IN ('planned', 'starting')")
            .bind(deploy)
            .execute(&mut **tx)
            .await?;
        sqlx::query("DELETE FROM functions WHERE deploy_id = $1 AND state IN ('planned', 'starting')")
            .bind(deploy)
            .execute(&mut **tx)
            .await?;
        // Bring back any database pod that was stopped for this deploy, and clear leaving flags.
        sqlx::query("UPDATE pods SET state = 'active', leaving = false, state_at = now() WHERE project_id = $1 AND state = 'replaced'")
            .bind(project)
            .execute(&mut **tx)
            .await?;
        sqlx::query("UPDATE pods SET leaving = false WHERE project_id = $1 AND state = 'active'")
            .bind(project)
            .execute(&mut **tx)
            .await?;
        sqlx::query("UPDATE functions SET leaving = false WHERE project_id = $1 AND state = 'active'")
            .bind(project)
            .execute(&mut **tx)
            .await?;
        sqlx::query(
            "UPDATE job_runs SET state = 'failed', message = 'the deploy ended before it ran', finished_at = now()
             WHERE deploy_id = $1 AND state IN ('waiting', 'running')",
        )
        .bind(deploy)
        .execute(&mut **tx)
        .await?;

        // Restore the project's previous revision, reservation, hostnames, volumes, and schedules
        // so failed deploys never corrupt billing, placement, or routing.
        let snap = sqlx::query(
            "SELECT d.prev_host_id, d.prev_revision, d.prev_cpu, d.prev_memory_mb, d.prev_volume_mb,
                    d.prev_placement, d.prev_volume_overrides, p.name, p.volume_overrides
             FROM deploys d JOIN projects p ON p.id = d.project_id WHERE d.id = $1",
        )
        .bind(deploy)
        .fetch_optional(&mut **tx)
        .await?;
        if let Some(s) = snap {
            if let Some(prev_rev) = s.get::<Option<i32>, _>("prev_revision") {
                let prev_host: Option<Uuid> = s.get("prev_host_id");
                let prev_cpu: f64 = s.get::<Option<f64>, _>("prev_cpu").unwrap_or(0.0);
                let prev_mem: i64 = s.get::<Option<i64>, _>("prev_memory_mb").unwrap_or(0);
                let prev_vol: i64 = s.get::<Option<i64>, _>("prev_volume_mb").unwrap_or(0);
                let prev_placement: i32 = s.get::<Option<i32>, _>("prev_placement").unwrap_or(0);
                let prev_overrides_val: Value = s
                    .get::<Option<Value>, _>("prev_volume_overrides")
                    .unwrap_or_else(|| s.get("volume_overrides"));
                let proj_name: String = s.get("name");
                sqlx::query(
                    "UPDATE projects SET host_id = $2, revision = $3, cpu = $4, memory_mb = $5,
                                         volume_mb = $6, placement = $7, volume_overrides = $8
                     WHERE id = $1",
                )
                .bind(project)
                .bind(prev_host)
                .bind(prev_rev)
                .bind(prev_cpu)
                .bind(prev_mem)
                .bind(prev_vol)
                .bind(prev_placement)
                .bind(&prev_overrides_val)
                .execute(&mut **tx)
                .await?;
                if prev_rev > 0 {
                    let prev_spec: Option<String> = sqlx::query("SELECT spec FROM revisions WHERE project_id = $1 AND number = $2")
                        .bind(project)
                        .bind(prev_rev)
                        .fetch_optional(&mut **tx)
                        .await?
                        .map(|r| r.get(0));
                    if let Some(app) = prev_spec.as_deref().and_then(|spec| Application::parse(spec).ok()) {
                        let _ = deploy::sync_hostnames(tx, state, project, &proj_name, &app).await;
                        let _ = deploy::sync_buckets(tx, state, project, &app).await;
                        let _ = crate::scheduler::sync(tx, project, &app).await;
                        let salt = project.to_string();
                        let volume_overrides: BTreeMap<String, String> =
                            serde_json::from_value(prev_overrides_val).unwrap_or_default();
                        let attached = app.declared_volume_ids_with_overrides(&salt, &volume_overrides);
                        sqlx::query("UPDATE volumes SET state = CASE WHEN id = ANY($2) THEN 'attached' ELSE 'detached' END WHERE project_id = $1")
                            .bind(project)
                            .bind(&attached)
                            .execute(&mut **tx)
                            .await?;
                    }
                } else {
                    let deleted = sqlx::query("DELETE FROM hostnames WHERE project_id = $1")
                        .bind(project)
                        .execute(&mut **tx)
                        .await?
                        .rows_affected();
                    if deleted > 0 {
                        db::bump_edge(tx).await?;
                    }
                    sqlx::query("UPDATE volumes SET state = 'detached' WHERE project_id = $1")
                        .bind(project)
                        .execute(&mut **tx)
                        .await?;
                    sqlx::query("UPDATE buckets SET state = 'detached' WHERE project_id = $1")
                        .bind(project)
                        .execute(&mut **tx)
                        .await?;
                    sqlx::query("DELETE FROM job_schedules WHERE project_id = $1")
                        .bind(project)
                        .execute(&mut **tx)
                        .await?;
                }
                db::bump_for_project(tx, project).await?;
            }
        }
        eprintln!("fyrtal-control: deploy {deploy} {outcome}: {message}");
    }
    if outcome == "failed" {
        let told = sqlx::query("SELECT p.org_id, p.name, d.number, d.created_by FROM deploys d JOIN projects p ON p.id = d.project_id WHERE d.id = $1")
            .bind(deploy)
            .fetch_optional(&mut **tx)
            .await?;
        if let Some(row) = told {
            let (org, name, number, by): (Uuid, String, i32, String) = (row.get(0), row.get(1), row.get(2), row.get(3));
            crate::notify::tell(
                tx,
                org,
                &format!("deploy:{name}"),
                5,
                crate::notify::Audience::Starter(&by),
                format!("Deploy {number} of {name} failed"),
                format!("Deploy {number} of project {name} failed: {message}\n\nWhat was serving before is still serving. The steps of the deploy and the logs of the pods that did not come up are here:\n\n{}", crate::notify::project_link(&name)),
            )
            .await?;
        }
    }
    let line = match outcome {
        "done" => "the deploy is complete".to_string(),
        "cancelled" => format!("cancelled: {message}"),
        _ => format!("failed: {message}"),
    };
    event(tx, deploy, &line).await?;
    sqlx::query("UPDATE deploys SET state = $2, message = NULLIF($3, ''), step = NULL, finished_at = now() WHERE id = $1")
        .bind(deploy)
        .bind(outcome)
        .bind(message)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
