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
}

/// A token for a program. Nobody can make one with more rights than their own.
async fn new_token(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<TokenBody>) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, READ).await?;
    if actor.project.is_some() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "a project-scoped token cannot create new tokens"));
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
    let project_name = body.project.as_deref().map(str::trim).filter(|p| !p.is_empty());
    let mut tx = state.pool.begin().await?;
    let project: Option<Uuid> = match project_name {
        Some(project) => {
            // A token for one project is for a program that deploys it; it never needs what only owners do.
            if body.role == "owner" {
                return Err(bad("a token limited to a project is a viewer's or a developer's"));
            }
            let found = sqlx::query("SELECT id FROM projects WHERE org_id = $1 AND name = $2")
                .bind(org)
                .bind(project)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no project named {project:?}")))?;
            Some(found.get(0))
        }
        None => None,
    };
    let token = new_secret(if project.is_some() { "fyp" } else { "fyt" })?;
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO tokens (id, hash, kind, role, name, org_id, user_id, created_by, project_id) VALUES ($1, $2, 'user', $3, $4, $5, $6, $7, $8)")
        .bind(id)
        .bind(db::hash_token(&token))
        .bind(&body.role)
        .bind(&name)
        .bind(org)
        .bind(actor.user_id)
        .bind(&actor.name)
        .bind(project)
        .execute(&mut *tx)
        .await?;
    db::audit(&mut tx, Some(actor.token_id), &actor.name, "token.create", &name, json!({ "role": body.role, "project": project_name })).await?;
    tx.commit().await?;
    // Shown once; only its hash is kept.
    Ok(Json(json!({ "id": id, "name": name, "role": body.role, "project": project_name, "token": token })))
}

/// Owners see every token of the organization; others see the ones they made.
async fn tokens(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, READ).await?;
    let tokens: Vec<Value> = sqlx::query(
        "SELECT id, name, role, created_by, extract(epoch FROM created_at)::double precision AS created,
                (SELECT p.name FROM projects p WHERE p.id = tokens.project_id) AS project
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
        json!({
            "id": r.get::<Uuid, _>("id"), "name": r.get::<String, _>("name"), "role": r.get::<String, _>("role"),
            "created_by": r.get::<Option<String>, _>("created_by"), "created": r.get::<f64, _>("created"),
            "project": r.get::<Option<String>, _>("project"),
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
