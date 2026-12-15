//! Hosts, for the people who run the installation.
//!
//! A host is `active`, `cordoned` (keeps what it runs, takes nothing new) or
//! `draining` (cordoned, and its projects are being moved to other hosts).
//! Beside that, a host that has stopped reporting is marked down, which is
//! an observation and not one of these states; see `watch`.
//! Moving a project is a deploy like any other: its pods start on the new
//! host, callers switch to them, and the old ones stop. A project with a
//! volume cannot move this way, because its data is on the host; that needs
//! snapshots copied between hosts, which does not exist yet.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use fyrtal_spec::app::Application;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::api::{ApiError, ApiResult, AppState};
use crate::{db, deploy};

pub async fn list(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    crate::api::operator(&state, &headers).await?;
    let mut tx = state.pool.begin().await?;
    let caps = db::hosts_with_reservations(&mut tx, None).await?;
    let rows = sqlx::query(
        "SELECT h.id, h.pod_prefix, h.agent_version, h.generation, h.applied_generation,
                h.applied_edge >= (SELECT value::bigint FROM platform WHERE key = 'edge_generation') AS edge_current,
                extract(epoch FROM now() - h.last_seen_at)::double precision AS seen_ago,
                extract(epoch FROM now() - h.down_since)::double precision AS down_for,
                extract(epoch FROM h.created_at)::double precision AS created_at,
                (SELECT count(*) FROM pods p WHERE p.host_id = h.id AND p.state <> 'planned') AS pods,
                (SELECT count(*) FROM volumes v WHERE v.host_id = h.id) AS volumes
         FROM hosts h",
    )
    .fetch_all(&mut *tx)
    .await?;
    let projects = sqlx::query(
        "SELECT DISTINCT ON (pod.host_id, p.id) pod.host_id, p.name, p.cpu, p.memory_mb, p.volume_mb,
                EXISTS (SELECT 1 FROM volumes v WHERE v.project_id = p.id AND v.host_id = pod.host_id) AS has_volumes,
                (SELECT state FROM deploys d WHERE d.project_id = p.id ORDER BY d.id DESC LIMIT 1) AS deploy
         FROM pods pod JOIN projects p ON p.id = pod.project_id
         WHERE pod.state NOT IN ('planned', 'replaced')
         ORDER BY pod.host_id, p.id, p.name",
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let policy = state.policy;
    let hosts: Vec<Value> = caps
        .iter()
        .map(|h| {
            let extra = rows.iter().find(|r| r.get::<Uuid, _>("id") == h.id);
            let get_i = |k: &str| extra.map(|r| r.get::<i64, _>(k));
            json!({
                "name": h.name,
                "zone": h.zone,
                "arch": h.arch,
                "role": h.role,
                "labels": h.labels,
                "state": h.state,
                "seen": h.seen,
                "seen_secs_ago": extra.and_then(|r| r.get::<Option<f64>, _>("seen_ago")).map(f64::round),
                // Set while the host is marked down: its pods are in no address list.
                "down_secs": extra.and_then(|r| r.get::<Option<f64>, _>("down_for")).map(f64::round),
                "disks": state.live.disks(h.id),
                "agent_version": extra.map(|r| r.get::<String, _>("agent_version")),
                "pod_prefix": extra.map(|r| r.get::<String, _>("pod_prefix")),
                "registered_at": extra.map(|r| r.get::<f64, _>("created_at")),
                // Whether the host has taken in the latest wanted state.
                "in_sync": get_i("applied_generation") == get_i("generation")
                    && extra.is_some_and(|r| r.get::<bool, _>("edge_current")),
                "hardware": { "cpu_threads": h.cpu_threads, "memory_mb": h.memory_mb, "volume_mb": h.volume_mb },
                "cpu": { "sellable": h.sellable_cpu(policy), "reserved": h.reserved_cpu, "free": h.free_cpu(policy) },
                "memory_mb": { "sellable": h.sellable_memory_mb(), "reserved": h.reserved_memory_mb, "free": h.free_memory_mb() },
                "volume_mb": { "sellable": h.sellable_volume_mb(), "reserved": h.reserved_volume_mb, "free": h.free_volume_mb() },
                "pods": get_i("pods"),
                "volumes": get_i("volumes"),
                // What the host's edge last counted, if it runs one that is heard from.
                "edge": state.live.edge(h.id),
                "projects": projects.iter().filter(|p| p.get::<Uuid, _>("host_id") == h.id).map(|p| json!({
                    "name": p.get::<String, _>("name"),
                    "cpu": p.get::<f64, _>("cpu"),
                    "memory_mb": p.get::<i64, _>("memory_mb"),
                    "volume_mb": p.get::<i64, _>("volume_mb"),
                    "has_volumes": p.get::<bool, _>("has_volumes"),
                    "deploy": p.get::<Option<String>, _>("deploy"),
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(Json(json!({ "hosts": hosts, "edge": state.live.edges_total() })))
}

/// `cordon`, `uncordon` or `drain`.
pub async fn act(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, action)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let actor = crate::api::operator(&state, &headers).await?;
    let new_state = match action.as_str() {
        "cordon" => "cordoned",
        "uncordon" => "active",
        "drain" => "draining",
        _ => return Err(ApiError::new(StatusCode::NOT_FOUND, "the action is cordon, uncordon or drain")),
    };
    let host: Uuid = sqlx::query("UPDATE hosts SET state = $2 WHERE name = $1 RETURNING id")
        .bind(&name)
        .bind(new_state)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no host named {name:?}")))?
        .get(0);

    let mut moved = Vec::new();
    let mut stayed = Vec::new();
    if action == "drain" {
        let projects = sqlx::query(
            "SELECT DISTINCT p.name, p.org_id
             FROM projects p
             WHERE p.host_id = $1
                OR EXISTS (SELECT 1 FROM pods pod WHERE pod.project_id = p.id AND pod.host_id = $1 AND pod.state NOT IN ('planned', 'replaced'))
             ORDER BY p.name",
        )
        .bind(host)
        .fetch_all(&state.pool)
        .await?;
        // Each project in a transaction of its own, under its own lock: a
        // project that cannot be moved does not hold up the others.
        for listed in projects {
            let (project_name, org): (String, Uuid) = (listed.get("name"), listed.get("org_id"));
            let mut tx = state.pool.begin().await?;
            deploy::lock_project(&mut tx, org, &project_name).await?;
            let row = sqlx::query(
                "SELECT p.id, p.host_id, p.revision, p.placement, p.name,
                        EXISTS (SELECT 1 FROM volumes v WHERE v.project_id = p.id AND v.host_id = $3) AS has_volumes_here
                 FROM projects p WHERE p.org_id = $1 AND p.name = $2",
            )
            .bind(org)
            .bind(&project_name)
            .bind(host)
            .fetch_optional(&mut *tx)
            .await?;
            // Gone in the meantime.
            let Some(row) = row else {
                continue;
            };
            match move_away(&mut tx, &state, &row, &actor.name).await {
                Ok(to) => {
                    tx.commit().await?;
                    moved.push(json!({ "project": project_name, "to": to }));
                }
                Err(why) => stayed.push(json!({ "project": project_name, "why": why })),
            }
        }
    }
    let mut tx = state.pool.begin().await?;
    db::audit(
        &mut tx,
        Some(actor.token_id),
        &actor.name,
        &format!("host.{action}"),
        &name,
        json!({ "moved": moved, "stayed": stayed }),
    )
    .await?;
    tx.commit().await?;
    state.rollout.notify_one();
    Ok(Json(json!({ "host": name, "state": new_state, "moved": moved, "stayed": stayed })))
}

/// Re-schedules a project's pods off the draining host onto other active hosts in the zone.
/// Returns the host name(s) it moved to, or why it stays.
async fn move_away(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    state: &AppState,
    row: &sqlx::postgres::PgRow,
    actor: &str,
) -> Result<String, String> {
    let project = deploy::Project::from_row(row);
    let name: String = row.get("name");
    if row.get::<bool, _>("has_volumes_here") {
        return Err("it has a volume on this host; moving data between hosts is not built yet".to_string());
    }
    let spec = deploy::current_spec(tx, &project).await.map_err(|_| "internal error".to_string())?;
    let Some(app) = spec.and_then(|s| Application::parse(&s).ok()) else {
        return Err("it has no spec that can be read".to_string());
    };
    let request = deploy::Request {
        reason: "move",
        run_jobs: false,
        move_to: None,
        actor,
    };
    let placed = deploy::start_deploy(tx, state, &project, &name, &app, project.revision, request)
        .await
        .map_err(|e| e.message().to_string())?;
    Ok(placed.hosts.join(", "))
}
