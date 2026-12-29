//! Database HA inspection and failover: live replication lag reporting and
//! one-click promotion of a Postgres or Redis read replica to primary.
//!
//! Promotion uses `projects.volume_overrides` so the promoted replica's
//! existing btrfs volume on its surviving host becomes the new primary volume
//! with zero on-disk directory renames, while the old primary's volume is
//! safely detached and a replacement read replica is provisioned on a fresh
//! volume.

use std::collections::BTreeMap;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use fyrtal_spec::app::{read_replica_service_name, read_replica_volume_name, Application, Engine};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::api::{user, ApiError, ApiResult, AppState, OWNER, READ};
use crate::{db, deploy};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/projects/{name}/databases/{database}/replication", get(replication_status))
        .route("/v1/projects/{name}/databases/{database}/promote", post(promote_replica))
}

#[derive(Debug, Default, PartialEq)]
struct PgSenderRow {
    application_name: String,
    client_addr: String,
    state: String,
    sync_state: String,
    lag_bytes: Option<i64>,
    lag_secs: Option<f64>,
}

fn parse_pg_stat_replication(stdout: &str) -> Vec<PgSenderRow> {
    stdout
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() {
                return None;
            }
            let cols: Vec<&str> = line.split('|').collect();
            if cols.len() < 6 {
                return None;
            }
            let lag_bytes = cols[4].trim().parse::<i64>().ok().filter(|&v| v >= 0);
            let lag_secs = cols[5].trim().parse::<f64>().ok().filter(|&v| v >= 0.0);
            Some(PgSenderRow {
                application_name: cols[0].trim().to_string(),
                client_addr: cols[1].trim().to_string(),
                state: cols[2].trim().to_string(),
                sync_state: cols[3].trim().to_string(),
                lag_bytes,
                lag_secs,
            })
        })
        .collect()
}

#[derive(Debug, Default, PartialEq)]
struct PgReplicaRow {
    in_recovery: bool,
    receive_replay_lag_bytes: Option<i64>,
    replay_age_secs: Option<f64>,
    replay_lsn: Option<String>,
}

fn parse_pg_replica_status(stdout: &str) -> Option<PgReplicaRow> {
    let line = stdout.lines().map(str::trim).find(|l| !l.is_empty())?;
    let cols: Vec<&str> = line.split('|').collect();
    if cols.len() < 4 {
        return None;
    }
    Some(PgReplicaRow {
        in_recovery: cols[0].trim() == "t",
        receive_replay_lag_bytes: cols[1].trim().parse::<i64>().ok().filter(|&v| v >= 0),
        replay_age_secs: cols[2].trim().parse::<f64>().ok().filter(|&v| v >= 0.0),
        replay_lsn: (!cols[3].trim().is_empty()).then(|| cols[3].trim().to_string()),
    })
}

#[derive(Debug, Default, PartialEq)]
struct RedisReplInfo {
    role: String,
    connected_slaves: u32,
    master_repl_offset: Option<i64>,
    slave_repl_offset: Option<i64>,
    master_link_status: Option<String>,
    master_last_io_seconds_ago: Option<i64>,
}

fn parse_redis_info_replication(stdout: &str) -> RedisReplInfo {
    let mut info = RedisReplInfo::default();
    for line in stdout.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else { continue };
        match k {
            "role" => info.role = v.to_string(),
            "connected_slaves" => info.connected_slaves = v.parse().unwrap_or(0),
            "master_repl_offset" => info.master_repl_offset = v.parse().ok(),
            "slave_repl_offset" => info.slave_repl_offset = v.parse().ok(),
            "master_link_status" => info.master_link_status = Some(v.to_string()),
            "master_last_io_seconds_ago" => info.master_last_io_seconds_ago = v.parse().ok().filter(|&s| s >= 0),
            _ => {}
        }
    }
    info
}

/// Computes the next `volume_overrides` map when promoting replica `replica_index`
/// (which currently owns physical volume `promoted_volume_id`) to become the new
/// primary of `database`.
pub fn compute_promoted_overrides(
    existing: &BTreeMap<String, String>,
    database: &str,
    replica_index: u32,
    promoted_volume_id: String,
    replacement_volume_id: String,
) -> BTreeMap<String, String> {
    let mut next = existing.clone();
    next.insert(database.to_string(), promoted_volume_id);
    next.insert(read_replica_volume_name(database, replica_index), replacement_volume_id);
    next
}

fn pod_status_fields(state: &AppState, pod_id: &str, db_status: Option<&Value>) -> (String, Option<String>) {
    let live = state.live.pod(pod_id).map(|(s, _)| s);
    let status = live.as_ref().or(db_status);
    let phase = status
        .and_then(|s| s.get("phase"))
        .and_then(Value::as_str)
        .unwrap_or("pending")
        .to_string();
    let health = status.and_then(|s| s.get("health")).and_then(Value::as_str).map(str::to_string);
    (phase, health)
}

async fn replication_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, database)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let (_, org) = user(&state, &headers, READ).await?;
    let project = sqlx::query(
        "SELECT p.id, p.revision,
                (SELECT r.spec FROM revisions r WHERE r.project_id = p.id AND r.number = p.revision) AS spec
         FROM projects p WHERE p.org_id = $1 AND p.name = $2",
    )
    .bind(org)
    .bind(&name)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no project named {name:?}")))?;
    let project_id: Uuid = project.get("id");
    let spec_text: String = project
        .get::<Option<String>, _>("spec")
        .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "this project has no running spec"))?;
    let app = Application::parse(&spec_text)
        .map_err(|e| ApiError::with_problems(StatusCode::UNPROCESSABLE_ENTITY, "running spec cannot be parsed", e.0))?;
    let Some(db_spec) = app.spec.databases.get(&database) else {
        return Err(ApiError::new(StatusCode::NOT_FOUND, format!("project {name:?} has no database {database:?}")));
    };

    let replica_service = read_replica_service_name(&database);
    let pods = sqlx::query(
        "SELECT p.id, p.service, p.idx, p.host_id, p.state, p.status, h.name AS host
         FROM pods p JOIN hosts h ON h.id = p.host_id
         WHERE p.project_id = $1 AND p.service IN ($2, $3) AND p.state = 'active'
         ORDER BY p.service, p.idx",
    )
    .bind(project_id)
    .bind(&database)
    .bind(&replica_service)
    .fetch_all(&state.pool)
    .await?;

    let primary_row = pods.iter().find(|r| r.get::<String, _>("service") == database);
    let replica_rows: Vec<_> = pods.iter().filter(|r| r.get::<String, _>("service") == replica_service).collect();

    let mut primary_json = Value::Null;
    let mut pg_senders: Vec<PgSenderRow> = Vec::new();
    let mut redis_master_offset: Option<i64> = None;

    if let Some(pr) = primary_row {
        let pod_id: String = pr.get("id");
        let host_id: Uuid = pr.get("host_id");
        let host: String = pr.get("host");
        let db_status: Option<Value> = pr.get("status");
        let (phase, health) = pod_status_fields(&state, &pod_id, db_status.as_ref());

        let mut role = "unknown".to_string();
        let mut in_recovery: Option<bool> = None;
        let mut connected_replicas: Option<u32> = None;
        let mut probe_error: Option<String> = None;

        if phase == "running" {
            match db_spec.engine {
                // One server and nothing replicating from it.
                Engine::Sqlite => role = "primary".into(),
                Engine::Postgres => {
                    let cmd = "psql -U app -d app -AtF '|' -c \"SELECT pg_is_in_recovery()\" && echo '---' && \
                               psql -U app -d app -AtF '|' -c \"SELECT COALESCE(application_name,''), COALESCE(client_addr::text,''), \
                               COALESCE(state,''), COALESCE(sync_state,''), \
                               COALESCE(pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn)::bigint, -1), \
                               COALESCE(EXTRACT(EPOCH FROM replay_lag)::double precision, -1) FROM pg_stat_replication\"";
                    match state.requests.exec_on_pod(host_id, &pod_id, cmd, 10).await {
                        Some(ans) if ans["exit_code"].as_i64() == Some(0) => {
                            let stdout = ans["stdout"].as_str().unwrap_or_default();
                            let (rec_part, repl_part) = stdout.split_once("---").unwrap_or((stdout, ""));
                            let rec = rec_part.trim() == "t";
                            in_recovery = Some(rec);
                            role = if rec { "replica".into() } else { "primary".into() };
                            pg_senders = parse_pg_stat_replication(repl_part);
                            connected_replicas = Some(pg_senders.len() as u32);
                        }
                        Some(ans) => {
                            probe_error = ans["error"]
                                .as_str()
                                .or_else(|| ans["stderr"].as_str())
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty());
                        }
                        None => probe_error = Some("host did not respond in time".into()),
                    }
                }
                Engine::Redis => {
                    let cmd = "redis-cli --no-auth-warning -a \"$REDIS_PASSWORD\" INFO replication";
                    match state.requests.exec_on_pod(host_id, &pod_id, cmd, 10).await {
                        Some(ans) if ans["exit_code"].as_i64() == Some(0) => {
                            let info = parse_redis_info_replication(ans["stdout"].as_str().unwrap_or_default());
                            role = if info.role.is_empty() { "unknown".into() } else { info.role };
                            connected_replicas = Some(info.connected_slaves);
                            redis_master_offset = info.master_repl_offset;
                        }
                        Some(ans) => {
                            probe_error = ans["error"]
                                .as_str()
                                .or_else(|| ans["stderr"].as_str())
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty());
                        }
                        None => probe_error = Some("host did not respond in time".into()),
                    }
                }
            }
        }

        primary_json = json!({
            "pod_id": pod_id,
            "host": host,
            "phase": phase,
            "health": health,
            "role": role,
            "in_recovery": in_recovery,
            "connected_replicas": connected_replicas,
            "error": probe_error,
        });
    }

    let mut replicas_json: Vec<Value> = Vec::new();
    for (pos, rr) in replica_rows.iter().enumerate() {
        let pod_id: String = rr.get("id");
        let idx: i32 = rr.get("idx");
        let host_id: Uuid = rr.get("host_id");
        let host: String = rr.get("host");
        let db_status: Option<Value> = rr.get("status");
        let (phase, health) = pod_status_fields(&state, &pod_id, db_status.as_ref());

        let mut repl_state = "unknown".to_string();
        let mut in_recovery: Option<bool> = None;
        let mut lag_bytes: Option<i64> = None;
        let mut lag_secs: Option<f64> = None;
        let mut replay_lsn: Option<String> = None;
        let mut probe_error: Option<String> = None;

        if phase == "running" {
            match db_spec.engine {
                Engine::Sqlite => {}
                Engine::Postgres => {
                    let cmd = "psql -U app -d app -AtF '|' -c \"SELECT pg_is_in_recovery(), \
                               COALESCE(pg_wal_lsn_diff(pg_last_wal_receive_lsn(), pg_last_wal_replay_lsn())::bigint, 0), \
                               COALESCE(EXTRACT(EPOCH FROM now() - pg_last_xact_replay_timestamp())::double precision, -1), \
                               COALESCE(pg_last_wal_replay_lsn()::text, '')\"";
                    match state.requests.exec_on_pod(host_id, &pod_id, cmd, 10).await {
                        Some(ans) if ans["exit_code"].as_i64() == Some(0) => {
                            if let Some(parsed) = parse_pg_replica_status(ans["stdout"].as_str().unwrap_or_default()) {
                                in_recovery = Some(parsed.in_recovery);
                                replay_lsn = parsed.replay_lsn;
                                // Prefer primary's pg_stat_replication lag when available; otherwise fall back to replica-local lag.
                                if let Some(sender) = pg_senders.get(pos) {
                                    repl_state = if sender.state.is_empty() { "streaming".into() } else { sender.state.clone() };
                                    lag_bytes = sender.lag_bytes.or(parsed.receive_replay_lag_bytes);
                                    lag_secs = sender.lag_secs.or(parsed.replay_age_secs);
                                } else {
                                    repl_state = if parsed.in_recovery { "recovery".into() } else { "promoted".into() };
                                    lag_bytes = parsed.receive_replay_lag_bytes;
                                    lag_secs = parsed.replay_age_secs;
                                }
                            }
                        }
                        Some(ans) => {
                            probe_error = ans["error"]
                                .as_str()
                                .or_else(|| ans["stderr"].as_str())
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty());
                        }
                        None => probe_error = Some("host did not respond in time".into()),
                    }
                }
                Engine::Redis => {
                    let cmd = "redis-cli --no-auth-warning -a \"$REDIS_PASSWORD\" INFO replication";
                    match state.requests.exec_on_pod(host_id, &pod_id, cmd, 10).await {
                        Some(ans) if ans["exit_code"].as_i64() == Some(0) => {
                            let info = parse_redis_info_replication(ans["stdout"].as_str().unwrap_or_default());
                            in_recovery = Some(info.role == "slave");
                            repl_state = match info.master_link_status.as_deref() {
                                Some("up") => "streaming".into(),
                                Some(other) => format!("link_{other}"),
                                None => info.role,
                            };
                            lag_bytes = match (redis_master_offset, info.slave_repl_offset) {
                                (Some(m), Some(s)) => Some((m - s).max(0)),
                                _ => None,
                            };
                            lag_secs = info.master_last_io_seconds_ago.map(|s| s as f64);
                        }
                        Some(ans) => {
                            probe_error = ans["error"]
                                .as_str()
                                .or_else(|| ans["stderr"].as_str())
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty());
                        }
                        None => probe_error = Some("host did not respond in time".into()),
                    }
                }
            }
        }

        replicas_json.push(json!({
            "index": idx,
            "pod_id": pod_id,
            "host": host,
            "phase": phase,
            "health": health,
            "state": repl_state,
            "in_recovery": in_recovery,
            "lag_bytes": lag_bytes,
            "lag_secs": lag_secs,
            "replay_lsn": replay_lsn,
            "error": probe_error,
        }));
    }

    Ok(Json(json!({
        "project": name,
        "database": database,
        "engine": db_spec.engine.as_str(),
        "read_replicas": db_spec.read_replicas,
        "primary": primary_json,
        "replicas": replicas_json,
    })))
}

#[derive(Deserialize, Default)]
struct PromoteBody {
    /// Zero-based replica index to promote; defaults to the first healthy active replica.
    #[serde(default)]
    replica_index: Option<u32>,
}

async fn promote_replica(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, database)): Path<(String, String)>,
    body: Option<Json<PromoteBody>>,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, OWNER).await?;
    let requested_index = body.and_then(|Json(b)| b.replica_index);

    // Step 1: inspect current state and locate the target replica pod without holding a long DB lock during exec.
    let project_row = sqlx::query(
        "SELECT p.id, p.revision,
                (SELECT r.spec FROM revisions r WHERE r.project_id = p.id AND r.number = p.revision) AS spec
         FROM projects p WHERE p.org_id = $1 AND p.name = $2",
    )
    .bind(org)
    .bind(&name)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no project named {name:?}")))?;
    let project_id: Uuid = project_row.get("id");
    let spec_text: String = project_row
        .get::<Option<String>, _>("spec")
        .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "this project has no running spec"))?;
    let app = Application::parse(&spec_text)
        .map_err(|e| ApiError::with_problems(StatusCode::UNPROCESSABLE_ENTITY, "running spec cannot be parsed", e.0))?;
    crate::rbac::allow(&actor, &crate::rbac::caps(&state, &actor).await?, &app.spec.environment, "owner")?;

    let Some(db_spec) = app.spec.databases.get(&database) else {
        return Err(ApiError::new(StatusCode::NOT_FOUND, format!("project {name:?} has no database {database:?}")));
    };
    if db_spec.read_replicas == 0 {
        return Err(ApiError::new(StatusCode::CONFLICT, format!("database {database:?} has no read replicas configured")));
    }

    let replica_service = read_replica_service_name(&database);
    let replica_pods = sqlx::query(
        "SELECT p.id, p.idx, p.host_id, p.status, p.spec->'volumes'->0->>'id' AS volume_id, h.name AS host
         FROM pods p JOIN hosts h ON h.id = p.host_id
         WHERE p.project_id = $1 AND p.service = $2 AND p.state = 'active'
         ORDER BY p.idx",
    )
    .bind(project_id)
    .bind(&replica_service)
    .fetch_all(&state.pool)
    .await?;

    let target = match requested_index {
        Some(idx) => replica_pods.iter().find(|r| r.get::<i32, _>("idx") == idx as i32),
        None => replica_pods
            .iter()
            .find(|r| {
                let id: String = r.get("id");
                let st: Option<Value> = r.get("status");
                let (phase, health) = pod_status_fields(&state, &id, st.as_ref());
                phase == "running" && health.as_deref() == Some("healthy")
            })
            .or_else(|| replica_pods.first()),
    }
    .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, format!("no active read replica found for database {database:?}")))?;

    let replica_pod_id: String = target.get("id");
    let replica_idx = target.get::<i32, _>("idx") as u32;
    let replica_host_id: Uuid = target.get("host_id");
    let replica_host_name: String = target.get("host");
    let promoted_vol_id: String = target
        .get::<Option<String>, _>("volume_id")
        .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "target read replica pod has no attached volume"))?;

    // Step 2: promote the database engine in place on the surviving replica pod so its volume
    // becomes a clean read-write primary timeline before we swap `volume_overrides`.
    let promote_cmd = match db_spec.engine {
        Engine::Sqlite => return Err(ApiError::new(StatusCode::CONFLICT, "a SQLite database has no read replicas to promote")),
        Engine::Postgres => {
            "RUN_AS='gosu postgres'; command -v gosu >/dev/null 2>&1 || RUN_AS='su-exec postgres'; \
             if [ \"$(psql -U app -d app -tAc 'SELECT pg_is_in_recovery()')\" = 't' ]; then \
               $RUN_AS pg_ctl -D /var/lib/postgresql/data/pgdata promote || exit 1; \
               i=0; \
               while [ \"$(psql -U app -d app -tAc 'SELECT pg_is_in_recovery()')\" != 'f' ]; do \
                 i=$((i + 1)); [ \"$i\" -ge 30 ] && echo 'timed out waiting for postgres promotion' >&2 && exit 1; \
                 sleep 0.5; \
               done; \
             fi; \
             psql -U app -d app -tAc 'CHECKPOINT'"
        }
        Engine::Redis => {
            "redis-cli --no-auth-warning -a \"$REDIS_PASSWORD\" REPLICAOF NO ONE && \
             redis-cli --no-auth-warning -a \"$REDIS_PASSWORD\" CONFIG SET replica-read-only no && \
             redis-cli --no-auth-warning -a \"$REDIS_PASSWORD\" SAVE"
        }
    };

    let exec_res = state
        .requests
        .exec_on_pod(replica_host_id, &replica_pod_id, promote_cmd, 30)
        .await
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::GATEWAY_TIMEOUT,
                format!("host {replica_host_name:?} did not respond in time while promoting replica pod {replica_pod_id}"),
            )
        })?;
    if exec_res["exit_code"].as_i64() != Some(0) {
        let detail = exec_res["error"]
            .as_str()
            .or_else(|| exec_res["stderr"].as_str())
            .or_else(|| exec_res["stdout"].as_str())
            .unwrap_or("promotion command failed")
            .trim();
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            format!("failed to promote replica pod {replica_pod_id}: {detail}"),
        ));
    }

    // Step 3: atomically update `projects.volume_overrides` and trigger a rollout so:
    //   - the promoted volume is mounted by the new `<database>` primary pod on `replica_host_id`
    //   - the old replica pod releases that volume first (via cross-service volume handoff in rollout.rs)
    //   - a fresh replacement read replica provisions on a new volume and streams from the new primary
    //   - the old primary's volume is marked `detached` (never deleted).
    let mut tx = state.pool.begin().await?;
    deploy::lock_project(&mut tx, org, &name).await?;
    let locked_row = sqlx::query("SELECT id, host_id, revision, placement, volume_overrides FROM projects WHERE id = $1")
        .bind(project_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("project {name:?} no longer exists")))?;
    let project = deploy::Project::from_row(&locked_row);
    if deploy::running_deploy(&mut tx, project.id).await?.is_some() {
        return Err(ApiError::new(StatusCode::CONFLICT, "a deploy started while promoting; wait for it to finish and retry"));
    }
    state.hooks.may_deploy(&mut tx, org).await?;

    let existing_overrides: BTreeMap<String, String> =
        serde_json::from_value(locked_row.get::<Value, _>("volume_overrides")).unwrap_or_default();
    let replica_vol_name = read_replica_volume_name(&database, replica_idx);
    let replacement_vol_id = Application::volume_id(
        &format!("{}:promoted-{}", project.id.simple(), Uuid::new_v4().simple()),
        &replica_vol_name,
    );
    let next_overrides = compute_promoted_overrides(
        &existing_overrides,
        &database,
        replica_idx,
        promoted_vol_id.clone(),
        replacement_vol_id.clone(),
    );

    sqlx::query("UPDATE projects SET volume_overrides = $2 WHERE id = $1")
        .bind(project.id)
        .bind(serde_json::to_value(&next_overrides).unwrap_or_else(|_| json!({})))
        .execute(&mut *tx)
        .await?;

    let request = deploy::Request {
        reason: "promote",
        run_jobs: false,
        move_to: None,
        actor: &actor.name,
    };
    let placed = deploy::start_deploy(&mut tx, &state, &project, &name, &app, project.revision, request).await?;
    sqlx::query("UPDATE deploys SET prev_volume_overrides = $2 WHERE id = $1")
        .bind(placed.deploy)
        .bind(serde_json::to_value(&existing_overrides).unwrap_or_else(|_| json!({})))
        .execute(&mut *tx)
        .await?;
    db::bump_for_project(&mut tx, project.id).await?;
    db::audit(
        &mut tx,
        Some(actor.token_id),
        &actor.name,
        "database.promote",
        &format!("{name}/{database}"),
        json!({
            "database": database,
            "promoted_replica_index": replica_idx,
            "promoted_pod": replica_pod_id,
            "promoted_host": replica_host_name,
            "promoted_volume": promoted_vol_id,
            "replacement_volume": replacement_vol_id,
            "deploy": placed.deploy,
        }),
    )
    .await?;
    tx.commit().await?;

    state.changed.notify_waiters();
    state.rollout.notify_one();

    Ok(Json(json!({
        "project": name,
        "database": database,
        "promoted_replica_index": replica_idx,
        "promoted_pod": replica_pod_id,
        "promoted_host": replica_host_name,
        "promoted_volume": promoted_vol_id,
        "replacement_volume": replacement_vol_id,
        "revision": project.revision,
        "deploy": placed.deploy,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_postgres_replication_output() {
        let primary_out = "walreceiver|10.200.0.5|streaming|async|16384|0.042\n";
        let rows = parse_pg_stat_replication(primary_out);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, "streaming");
        assert_eq!(rows[0].lag_bytes, Some(16384));
        assert_eq!(rows[0].lag_secs, Some(0.042));

        let replica_out = "t|0|1.25|0/3000148\n";
        let rep = parse_pg_replica_status(replica_out).unwrap();
        assert!(rep.in_recovery);
        assert_eq!(rep.receive_replay_lag_bytes, Some(0));
        assert_eq!(rep.replay_age_secs, Some(1.25));
        assert_eq!(rep.replay_lsn.as_deref(), Some("0/3000148"));
    }

    #[test]
    fn parses_redis_info_replication() {
        let master = "# Replication\r\nrole:master\r\nconnected_slaves:1\r\nmaster_repl_offset:54321\r\n";
        let m = parse_redis_info_replication(master);
        assert_eq!(m.role, "master");
        assert_eq!(m.connected_slaves, 1);
        assert_eq!(m.master_repl_offset, Some(54321));

        let slave = "# Replication\r\nrole:slave\r\nmaster_link_status:up\r\nmaster_last_io_seconds_ago:2\r\nslave_repl_offset:54000\r\n";
        let s = parse_redis_info_replication(slave);
        assert_eq!(s.role, "slave");
        assert_eq!(s.master_link_status.as_deref(), Some("up"));
        assert_eq!(s.master_last_io_seconds_ago, Some(2));
        assert_eq!(s.slave_repl_offset, Some(54000));
    }

    #[test]
    fn computes_zero_rename_volume_overrides_on_promote() {
        let initial = BTreeMap::new();
        let after_first = compute_promoted_overrides(&initial, "main", 0, "vol-r0".into(), "vol-r0-new".into());
        assert_eq!(after_first.get("main").map(String::as_str), Some("vol-r0"));
        assert_eq!(after_first.get("main-read-0").map(String::as_str), Some("vol-r0-new"));

        // A second promotion later swaps cleanly again without colliding with prior IDs.
        let after_second = compute_promoted_overrides(&after_first, "main", 0, "vol-r0-new".into(), "vol-r0-third".into());
        assert_eq!(after_second.get("main").map(String::as_str), Some("vol-r0-new"));
        assert_eq!(after_second.get("main-read-0").map(String::as_str), Some("vol-r0-third"));
    }
}
