//! Jobs that run by the clock.
//!
//! A job with `run: schedule` has a row saying when it is due next. The row is
//! written when a spec is applied, so finding what is due is one small query
//! and no spec is read until something is.
//!
//! Three rules decide the awkward cases:
//!
//! - **A run is never started on top of another** of the same job. If the
//!   earlier one is still going when the next is due, that occurrence is left out.
//! - **A deploy is not interrupted.** While one is going on, a due job waits
//!   and runs right after it.
//! - **Time lost is not made up for.** After the control plane was away for an
//!   hour, a job due every five minutes runs once, not twelve times.

use std::time::Duration;

use axum::http::StatusCode;
use fyrtal_spec::app::{Application, JobRun};
use fyrtal_spec::cron::Schedule;
use serde_json::{json, Value};
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::api::{ApiResult, AppState};
use crate::deploy;

const LOOK_EVERY: Duration = Duration::from_secs(10);

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Makes the project's rows match the spec just applied. A job whose schedule
/// did not change keeps the time it was due; a new or changed one is due at
/// its schedule's next time from now.
pub async fn sync(tx: &mut Transaction<'_, Postgres>, project: Uuid, app: &Application) -> ApiResult<()> {
    let mut wanted: Vec<(String, String)> = app
        .spec
        .jobs
        .iter()
        .filter(|(_, job)| job.run == JobRun::Schedule)
        .filter_map(|(name, job)| Some((name.clone(), job.schedule.clone()?)))
        .collect();
    for (db_name, db) in &app.spec.databases {
        if let Some(backup) = &db.backup {
            wanted.push((fyrtal_spec::app::backup_job_name(db_name), backup.schedule().to_string()));
        }
    }
    for (fn_name, func) in &app.spec.functions {
        if let Some(sched) = &func.schedule {
            wanted.push((fn_name.clone(), sched.clone()));
        }
    }
    let names: Vec<&str> = wanted.iter().map(|(name, _)| name.as_str()).collect();
    sqlx::query("DELETE FROM job_schedules WHERE project_id = $1 AND NOT (job = ANY($2))")
        .bind(project)
        .bind(&names)
        .execute(&mut **tx)
        .await?;
    for (job, schedule) in &wanted {
        // Checked when the spec was parsed; a schedule that names no time is simply not kept.
        let Some(next) = Schedule::parse(schedule).ok().and_then(|s| s.next_after(now())) else {
            continue;
        };
        sqlx::query(
            "INSERT INTO job_schedules (project_id, job, schedule, next_at) VALUES ($1, $2, $3, to_timestamp($4))
             ON CONFLICT (project_id, job) DO UPDATE SET schedule = EXCLUDED.schedule, next_at = EXCLUDED.next_at
             WHERE job_schedules.schedule <> EXCLUDED.schedule",
        )
        .bind(project)
        .bind(job)
        .bind(schedule)
        .bind(next as f64)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

/// A project's scheduled jobs and when each is due, for showing.
pub async fn of_project(state: &AppState, project: Uuid) -> ApiResult<Vec<Value>> {
    Ok(sqlx::query("SELECT job, schedule, extract(epoch FROM next_at)::double precision AS next_at FROM job_schedules WHERE project_id = $1 ORDER BY job")
        .bind(project)
        .fetch_all(&state.pool)
        .await?
        .iter()
        .map(|r| json!({ "job": r.get::<String, _>("job"), "schedule": r.get::<String, _>("schedule"), "next_at": r.get::<f64, _>("next_at") }))
        .collect())
}

pub async fn run(state: AppState) {
    loop {
        tokio::time::sleep(LOOK_EVERY).await;
        if let Err(e) = tick(&state).await {
            eprintln!("fyrtal-control: scheduled jobs: {}", e.message());
        }
    }
}

async fn tick(state: &AppState) -> ApiResult<()> {
    let due = sqlx::query(
        "SELECT s.project_id, s.job, p.org_id, p.name FROM job_schedules s JOIN projects p ON p.id = s.project_id
         WHERE s.next_at <= now() ORDER BY s.next_at LIMIT 200",
    )
    .fetch_all(&state.pool)
    .await?;
    for row in due {
        let (project, job, org, name): (Uuid, String, Uuid, String) = (row.get(0), row.get(1), row.get(2), row.get(3));
        if let Err(e) = start_due(state, project, &job, org, &name).await {
            eprintln!("fyrtal-control: scheduled job {name}/{job}: {}", e.message());
        }
    }
    Ok(())
}

/// Starts one due job, or decides why not, and says when it is due next.
async fn start_due(state: &AppState, project_id: Uuid, job: &str, org: Uuid, name: &str) -> ApiResult<()> {
    let mut tx = state.pool.begin().await?;
    deploy::lock_project(&mut tx, org, name).await?;
    // Read again under the lock: another pass, or a new spec, may have dealt with it.
    let Some(row) = sqlx::query("SELECT schedule FROM job_schedules WHERE project_id = $1 AND job = $2 AND next_at <= now()")
        .bind(project_id)
        .bind(job)
        .fetch_optional(&mut *tx)
        .await?
    else {
        return Ok(());
    };
    // A deploy is going on: the job runs right after it, so the row is left as it is.
    if deploy::running_deploy(&mut tx, project_id).await?.is_some() {
        return Ok(());
    }
    let schedule: String = row.get(0);
    let next = Schedule::parse(&schedule).ok().and_then(|s| s.next_after(now()));
    match next {
        Some(next) => {
            sqlx::query("UPDATE job_schedules SET next_at = to_timestamp($3) WHERE project_id = $1 AND job = $2")
                .bind(project_id)
                .bind(job)
                .bind(next as f64)
                .execute(&mut *tx)
                .await?;
        }
        None => {
            sqlx::query("DELETE FROM job_schedules WHERE project_id = $1 AND job = $2").bind(project_id).bind(job).execute(&mut *tx).await?;
        }
    }

    let project_row = sqlx::query("SELECT id, host_id, revision, placement FROM projects WHERE id = $1").bind(project_id).fetch_one(&mut *tx).await?;
    let project = deploy::Project::from_row(&project_row);
    let app = deploy::current_spec(&mut tx, &project).await?.and_then(|spec| Application::parse(&spec).ok());
    let (Some(app), Some(host)) = (app, project.host) else {
        tx.commit().await?;
        return Ok(());
    };
    // Scheduled serverless Wasm function: pick one active host, commit next_at, then invoke via control.sock.
    if app.spec.functions.contains_key(job) {
        let target = sqlx::query(
            "SELECT id, host_id FROM functions
             WHERE project_id = $1 AND name = $2 AND state = 'active'
             ORDER BY id LIMIT 1",
        )
        .bind(project_id)
        .bind(job)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        if let Some(row) = target {
            let fn_id: String = row.get("id");
            let fn_host: Uuid = row.get("host_id");
            let state = state.clone();
            let target_label = format!("{name}/{job}");
            tokio::spawn(async move {
                let question = json!({
                    "kind": "invoke_function",
                    "function": fn_id,
                    "method": "POST",
                    "path": "/.fyrtal/cron",
                    "headers": {
                        "x-fyrtal-trigger": "cron",
                        "x-fyrtal-schedule": schedule,
                    },
                    "body": "",
                });
                let detail = state
                    .requests
                    .ask(fn_host, question)
                    .await
                    .unwrap_or_else(|| json!({ "ok": false, "error": "host did not answer in time" }));
                let _ = sqlx::query(
                    "INSERT INTO audit_log (actor_name, action, target, detail, org_id)
                     VALUES ('schedule', 'function.cron', $1, $2, $3)",
                )
                .bind(target_label)
                .bind(detail)
                .bind(org)
                .execute(&state.pool)
                .await;
            });
        }
        return Ok(());
    }
    deploy::lock_placement(&mut tx).await?;
    let started = if let Some(db) = job.strip_prefix("backup-").filter(|db| app.spec.databases.get(*db).is_some_and(|d| d.backup.is_some())) {
        crate::jobs::start_backup_run(&mut tx, &project, host, &app, db, "schedule").await
    } else {
        crate::jobs::start_run(&mut tx, &project, host, &app, job, "schedule").await
    };
    match started {
        Ok((run, pod)) => {
            // Written directly: there is no acting token to take the organization from.
            sqlx::query("INSERT INTO audit_log (actor_name, action, target, detail, org_id) VALUES ('schedule', 'job.run', $1, $2, $3)")
                .bind(format!("{name}/{job}"))
                .bind(json!({ "run": run, "pod": pod }))
                .bind(org)
                .execute(&mut *tx)
                .await?;
        }
        // Still running from last time: this occurrence is left out, the next one stands.
        Err(e) if e.status() == StatusCode::CONFLICT => {}
        Err(e) => return Err(e),
    }
    tx.commit().await?;
    state.changed.notify_waiters();
    Ok(())
}
