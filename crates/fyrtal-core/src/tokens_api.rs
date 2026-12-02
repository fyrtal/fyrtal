//! API token management (`/v1/tokens`), available in both standalone
//! `fyrtal-control` and hosted `fyrtal-cloud`.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::api::{user, ApiError, ApiResult, AppState, READ};
use crate::db;

fn bad(message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, message)
}

pub fn rank(role: &str) -> Option<u8> {
    match role {
        "viewer" => Some(1),
        "developer" => Some(2),
        "owner" => Some(3),
        _ => None,
    }
}

/// Generates a random bearer secret with prefix (e.g. `fyt_...` or `fyp_...`).
pub fn new_secret(prefix: &str) -> ApiResult<String> {
    let key = fyrtal_seal::Key::generate()
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, format!("cannot generate token: {e}")))?;
    Ok(format!("{prefix}_{}", key.to_hex()))
}

#[derive(Deserialize)]
struct TokenBody {
    name: String,
    role: String,
    /// Limits the token to this project. Such a token cannot be an owner's.
    #[serde(default)]
    project: Option<String>,
    /// Limits the token to these named projects (used for AI agent tokens).
    #[serde(default)]
    projects: Option<Vec<String>>,
    /// Marks the token as belonging to an AI agent (never owner, destructive changes require human approval).
    #[serde(default)]
    agent: bool,
    /// Optional lifetime in days (1..=365).
    #[serde(default)]
    expires_in_days: Option<i64>,
}

/// A token for a program. Nobody can make one with more rights than their own.
async fn new_token(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<TokenBody>) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, READ).await?;
    if actor.project.is_some() || actor.projects.is_some() || actor.agent {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "a scoped or agent token cannot create new tokens"));
    }
    if !actor.session && actor.role != "owner" {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "only a signed-in person or an owner may create API tokens"));
    }
    let name = body.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 60 {
        return Err(bad("a token's name is 1 to 60 characters"));
    }
    if name.contains('@') {
        return Err(bad("a token's name cannot contain @"));
    }
    let wanted = rank(&body.role).ok_or_else(|| bad("a role is viewer, developer or owner"))?;
    if wanted > rank(&actor.role).unwrap_or(0) {
        return Err(ApiError::new(StatusCode::FORBIDDEN, format!("a {} cannot make a token with the role {}", actor.role, body.role)));
    }
    if body.agent && body.role == "owner" {
        return Err(bad("an agent token is a viewer or a developer, never an owner"));
    }
    if let Some(days) = body.expires_in_days {
        if !(1..=365).contains(&days) {
            return Err(bad("expires_in_days must be between 1 and 365"));
        }
    }
    let mut requested_projects: Vec<String> = Vec::new();
    if let Some(p) = body.project.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
        requested_projects.push(p.to_string());
    }
    if let Some(list) = &body.projects {
        for p in list.iter().map(|s| s.trim()).filter(|p| !p.is_empty()) {
            if !requested_projects.iter().any(|existing| existing == p) {
                requested_projects.push(p.to_string());
            }
        }
    }
    if !requested_projects.is_empty() && body.role == "owner" {
        return Err(bad("a token limited to specific projects is a viewer's or a developer's"));
    }

    let mut tx = state.pool.begin().await?;
    let mut resolved_ids: Vec<Uuid> = Vec::new();
    for p in &requested_projects {
        let found = sqlx::query("SELECT id FROM projects WHERE org_id = $1 AND name = $2")
            .bind(org)
            .bind(p)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no project named {p:?}")))?;
        resolved_ids.push(found.get(0));
    }
    let single_project: Option<Uuid> = if !body.agent && resolved_ids.len() == 1 {
        Some(resolved_ids[0])
    } else {
        None
    };
    let multi_projects: Option<Vec<Uuid>> = if !resolved_ids.is_empty() && (body.agent || resolved_ids.len() > 1) {
        Some(resolved_ids.clone())
    } else {
        None
    };
    let prefix = if body.agent {
        "fya"
    } else if single_project.is_some() || multi_projects.is_some() {
        "fyp"
    } else {
        "fyt"
    };
    let token = new_secret(prefix)?;
    let id = Uuid::new_v4();
    let expires_at: Option<f64> = sqlx::query(
        "INSERT INTO tokens (id, hash, kind, role, name, org_id, user_id, created_by, project_id, project_ids, agent, expires_at)
         VALUES ($1, $2, 'user', $3, $4, $5, $6, $7, $8, $9, $10,
                 CASE WHEN $11::bigint IS NOT NULL THEN now() + make_interval(days => $11::int) ELSE NULL END)
         RETURNING extract(epoch FROM expires_at)::double precision",
    )
    .bind(id)
    .bind(db::hash_token(&token))
    .bind(&body.role)
    .bind(&name)
    .bind(org)
    .bind(actor.user_id)
    .bind(&actor.name)
    .bind(single_project)
    .bind(multi_projects.as_deref())
    .bind(body.agent)
    .bind(body.expires_in_days)
    .fetch_one(&mut *tx)
    .await?
    .get(0);
    let project_single_name = (requested_projects.len() == 1).then(|| requested_projects[0].as_str());
    db::audit(
        &mut tx,
        Some(actor.token_id),
        &actor.name,
        "token.create",
        &name,
        json!({
            "role": body.role,
            "agent": body.agent,
            "project": project_single_name,
            "projects": (!requested_projects.is_empty()).then_some(&requested_projects),
            "expires_in_days": body.expires_in_days,
        }),
    )
    .await?;
    tx.commit().await?;
    // Shown once; only its hash is kept.
    Ok(Json(json!({
        "id": id,
        "name": name,
        "role": body.role,
        "agent": body.agent,
        "project": project_single_name,
        "projects": (!requested_projects.is_empty()).then_some(&requested_projects),
        "expires_at": expires_at,
        "token": token,
    })))
}

/// Owners see every token of the organization; others see the ones they made.
async fn tokens(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, READ).await?;
    let tokens: Vec<Value> = sqlx::query(
        "SELECT id, name, role, agent, created_by,
                extract(epoch FROM created_at)::double precision AS created,
                extract(epoch FROM expires_at)::double precision AS expires_at,
                (SELECT p.name FROM projects p WHERE p.id = tokens.project_id) AS project,
                (SELECT array_agg(p.name ORDER BY p.name) FROM projects p WHERE p.id = ANY(tokens.project_ids)) AS projects
         FROM tokens
         WHERE org_id = $1 AND kind = 'user' AND NOT session
           AND ($2
                OR ($3::uuid IS NOT NULL AND (user_id = $3 OR (user_id IS NULL AND created_by = $4)))
                OR ($3::uuid IS NULL AND id = $5))
         ORDER BY created_at",
    )
    .bind(org)
    .bind(actor.role == "owner")
    .bind(actor.user_id.filter(|_| actor.session))
    .bind(&actor.name)
    .bind(actor.token_id)
    .fetch_all(&state.pool)
    .await?
    .iter()
    .map(|r| {
        let project: Option<String> = r.get("project");
        let projects: Option<Vec<String>> = r.get("projects");
        let effective_projects = projects.or_else(|| project.as_ref().map(|p| vec![p.clone()]));
        json!({
            "id": r.get::<Uuid, _>("id"),
            "name": r.get::<String, _>("name"),
            "role": r.get::<String, _>("role"),
            "agent": r.get::<bool, _>("agent"),
            "created_by": r.get::<Option<String>, _>("created_by"),
            "created": r.get::<f64, _>("created"),
            "expires_at": r.get::<Option<f64>, _>("expires_at"),
            "project": project,
            "projects": effective_projects,
            "this": r.get::<Uuid, _>("id") == actor.token_id,
        })
    })
    .collect();
    Ok(Json(json!({ "tokens": tokens })))
}

async fn revoke_token(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, READ).await?;
    let mut tx = state.pool.begin().await?;
    let gone = sqlx::query(
        "DELETE FROM tokens
         WHERE id = $1 AND org_id = $2 AND kind = 'user' AND NOT session
           AND ($3
                OR ($4::uuid IS NOT NULL AND (user_id = $4 OR (user_id IS NULL AND created_by = $5)))
                OR ($4::uuid IS NULL AND id = $6))
         RETURNING name",
    )
    .bind(id)
    .bind(org)
    .bind(actor.role == "owner")
    .bind(actor.user_id.filter(|_| actor.session))
    .bind(&actor.name)
    .bind(actor.token_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such token"))?;
    // Recorded under the organization even when the token revoked is the one acting.
    sqlx::query("INSERT INTO audit_log (actor, actor_name, action, target, detail, org_id) VALUES ($1, $2, 'token.revoke', $3, '{}', $4)")
        .bind(actor.token_id)
        .bind(&actor.name)
        .bind(gone.get::<String, _>("name"))
        .bind(org)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(json!({ "revoked": true })))
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/tokens", get(tokens).post(new_token))
        .route("/v1/tokens/{id}", delete(revoke_token))
}
