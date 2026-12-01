//! Credentials for image registries.
//!
//! Fyrtal pulls images and never builds them. A private image needs a user
//! name and a token for its registry; they belong to a project and are kept
//! like secrets: the password can be written and replaced, never read back,
//! and is opened only in the answer to the host that pulls the image.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

use crate::api::{project_id, user, ApiError, ApiResult, AppState, OWNER, READ, WRITE};
use crate::{db, deploy};

/// A registry is named the way image references name it: a host, optionally with a port.
fn is_server(server: &str) -> bool {
    if server.is_empty() || server.len() > 253 {
        return false;
    }
    let (host, port) = match server.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (server, None),
    };
    if let Some(p) = port {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u16>().map_or(true, |n| n == 0) {
            return false;
        }
    }
    !host.is_empty()
        && !host.starts_with(['.', '-'])
        && !host.ends_with(['.', '-'])
        && !host.contains("..")
        && host.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
    username: String,
    password: String,
}

pub async fn put(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, server)): Path<(String, String)>,
    body: String,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, WRITE).await?;
    let bad = |m: &str| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, m);
    // Read as text, so the answer to a malformed body cannot echo any of it.
    let body: Credentials =
        serde_json::from_str(&body).map_err(|_| bad("the body must be JSON with a username and a password"))?;
    if !is_server(&server) {
        return Err(bad("a registry is named like ghcr.io or registry.example.com:5000"));
    }
    let unusable = |v: &str| v.is_empty() || v.len() > 4096 || v.chars().any(char::is_control);
    // The two are joined with a colon when they are presented to the registry.
    if unusable(&body.username) || unusable(&body.password) || body.username.contains(':') {
        return Err(bad("username and password must not be empty, and the username must not contain a colon"));
    }
    let mut tx = state.pool.begin().await?;
    deploy::lock_project(&mut tx, org, &name).await?;
    // Credentials may be set before the first deploy, so the project is created if needed.
    let project = deploy::ensure_project(&mut tx, &state, org, &name).await?;
    let key = deploy::project_key(&mut tx, &state, project.id).await?;
    let sealed = key
        .seal(body.password.as_bytes(), &deploy::registry_context(project.id, &server))
        .map_err(|e| {
            eprintln!("fyrtal-control: cannot seal a registry password: {e:#}");
            ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        })?;
    sqlx::query(
        "INSERT INTO registries (project_id, server, username, password) VALUES ($1, $2, $3, $4)
         ON CONFLICT (project_id, server) DO UPDATE
            SET username = EXCLUDED.username, password = EXCLUDED.password, updated_at = now()",
    )
    .bind(project.id)
    .bind(&server)
    .bind(&body.username)
    .bind(sealed)
    .execute(&mut *tx)
    .await?;
    // Running pods are left alone; a pod that could not pull tries again with the new credentials.
    db::bump_for_project(&mut tx, project.id).await?;
    db::audit(
        &mut tx,
        Some(actor.token_id),
        &actor.name,
        "registry.set",
        &format!("{name}/{server}"),
        json!({ "username": body.username }),
    )
    .await?;
    tx.commit().await?;
    state.changed.notify_waiters();
    Ok(Json(json!({ "project": name, "registry": server, "username": body.username })))
}

/// Registries and user names. Passwords are not returned by this or any other route.
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult<Json<Value>> {
    let (_, org) = user(&state, &headers, READ).await?;
    let rows = sqlx::query(
        "SELECT r.server, r.username, extract(epoch FROM r.updated_at)::double precision AS updated_at
         FROM registries r JOIN projects p ON p.id = r.project_id
         WHERE p.org_id = $1 AND p.name = $2 ORDER BY r.server",
    )
    .bind(org)
    .bind(&name)
    .fetch_all(&state.pool)
    .await?;
    let registries: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "server": r.get::<String, _>("server"),
                "username": r.get::<String, _>("username"),
                "updated_at": r.get::<f64, _>("updated_at"),
            })
        })
        .collect();
    Ok(Json(json!({ "project": name, "registries": registries })))
}

pub async fn delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, server)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, OWNER).await?;
    let project = project_id(&state, org, &name).await?;
    let mut tx = state.pool.begin().await?;
    let deleted = sqlx::query("DELETE FROM registries WHERE project_id = $1 AND server = $2")
        .bind(project)
        .bind(&server)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if deleted == 0 {
        return Err(ApiError::new(StatusCode::NOT_FOUND, format!("project {name:?} has no credentials for {server}")));
    }
    db::bump_for_project(&mut tx, project).await?;
    db::audit(&mut tx, Some(actor.token_id), &actor.name, "registry.delete", &format!("{name}/{server}"), json!({})).await?;
    tx.commit().await?;
    state.changed.notify_waiters();
    Ok(Json(json!({ "project": name, "registry": server, "deleted": true })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registries_are_named_like_in_image_references() {
        for good in ["ghcr.io", "registry.example.com:5000", "localhost:5000", "docker.io"] {
            assert!(is_server(good), "{good}");
        }
        for bad in ["", "GHCR.io", "ghcr.io/acme", "https://ghcr.io", ".io", "a b"] {
            assert!(!is_server(bad), "{bad:?}");
        }
    }
}
