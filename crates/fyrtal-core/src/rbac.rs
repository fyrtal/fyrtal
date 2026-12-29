//! Roles per environment.
//!
//! A person's role in an organization (viewer, developer, owner) holds in every
//! project. An owner can narrow it for named environments: a developer who
//! deploys to `staging` all day may be only a viewer in `production`, or not
//! see it at all. Each membership carries a map from environment to the most
//! the person may do there; an environment it does not name is open to their
//! role. The narrower of the two always wins: a cap never raises a role.
//!
//! The check sits in front of every route under `/v1/projects/{name}`, like the
//! one that holds project tokens to their project, so a route added later is
//! covered without anyone remembering to. What a request needs follows from
//! what it does: reading needs a viewer, changing needs a developer, and what
//! opens a shell, runs a command, restores a volume or deletes needs an owner.
//! An API token is held to the caps of the person who made it.

use std::collections::BTreeMap;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::put;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::api::{authenticate, user, Actor, ApiError, ApiResult, AppState, OWNER};

/// From least to most. `none` is not a role anyone has, only a cap.
const LADDER: [&str; 4] = ["none", "viewer", "developer", "owner"];

fn rank(role: &str) -> Option<usize> {
    LADDER.iter().position(|r| *r == role)
}

/// What a request to a project's path needs, by what it does.
pub fn needed(method: &Method, path: &str) -> &'static str {
    let owner_only = ["/terminal", "/exec", "/restore", "/promote", "/query", "/clone", "/cancel-query"];
    if *method == Method::DELETE
        || path.ends_with("/credentials")
        || path.ends_with("/backup-key")
        || (*method == Method::POST && owner_only.iter().any(|end| path.ends_with(end)))
    {
        "owner"
    } else if path.contains("/proxy/") {
        // A port of a pod reaches its data; a GET only because it switches protocols.
        "developer"
    } else if matches!(*method, Method::GET | Method::HEAD) {
        "viewer"
    } else {
        "developer"
    }
}

/// The narrower of a role and a cap.
pub fn effective<'a>(role: &'a str, cap: Option<&'a str>) -> &'a str {
    match cap.and_then(|c| rank(c).map(|r| (c, r))) {
        Some((c, r)) if r < rank(role).unwrap_or(0) => c,
        _ => role,
    }
}

/// The environment a project runs in now, as its current spec says.
pub async fn environment_of(state: &AppState, project: Uuid) -> ApiResult<Option<String>> {
    let spec: Option<String> = sqlx::query("SELECT r.spec FROM projects p JOIN revisions r ON r.project_id = p.id AND r.number = p.revision WHERE p.id = $1")
        .bind(project)
        .fetch_optional(&state.pool)
        .await?
        .map(|r| r.get(0));
    Ok(spec.and_then(|s| fyrtal_spec::app::Application::parse(&s).ok()).map(|app| app.spec.environment))
}

/// The caps of the person behind `actor` in its organization: environment to cap.
pub async fn caps(state: &AppState, actor: &Actor) -> ApiResult<BTreeMap<String, String>> {
    let (Some(user_id), Some(org)) = (actor.user_id, actor.org_id) else {
        return Ok(BTreeMap::new());
    };
    let caps: Option<Value> = sqlx::query("SELECT environments FROM memberships WHERE user_id = $1 AND org_id = $2")
        .bind(user_id)
        .bind(org)
        .fetch_optional(&state.pool)
        .await?
        .map(|r| r.get(0));
    Ok(caps.and_then(|c| serde_json::from_value(c).ok()).unwrap_or_default())
}

/// Refuses unless `actor`'s role in `environment`, after its cap, is at least `wanted`.
pub fn allow(actor: &Actor, caps: &BTreeMap<String, String>, environment: &str, wanted: &str) -> ApiResult<()> {
    let role = effective(&actor.role, caps.get(environment).map(String::as_str));
    if rank(role).unwrap_or(0) >= rank(wanted).unwrap_or(usize::MAX) {
        return Ok(());
    }
    let what = if role == "none" { "no access".to_string() } else { format!("the role {role}") };
    Err(ApiError::new(StatusCode::FORBIDDEN, format!("you have {what} in the environment {environment:?}; this needs {wanted}")))
}

/// For handlers that check on their own: the least of `roles` in `project`'s environment.
pub async fn check_environment(state: &AppState, actor: &Actor, project: Uuid, roles: &[&str]) -> ApiResult<()> {
    let caps = caps(state, actor).await?;
    if caps.is_empty() {
        return Ok(());
    }
    let Some(environment) = environment_of(state, project).await? else {
        return Ok(());
    };
    let wanted = roles.iter().filter_map(|r| rank(r).map(|n| (n, *r))).min().map_or("owner", |(_, r)| r);
    allow(actor, &caps, &environment, wanted)
}

/// Whether `actor` may see projects of `environment` at all.
pub fn sees(actor: &Actor, caps: &BTreeMap<String, String>, environment: &str) -> bool {
    allow(actor, caps, environment, "viewer").is_ok()
}

/// The check in front of every project's routes.
pub async fn hold_to_environment(State(state): State<AppState>, request: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let path = request.uri().path().to_string();
    // Owned, so the check below holds no borrow of the request (its body is not `Sync`).
    let wanted = needed(request.method(), &path);
    let headers = request.headers().clone();
    let Some(name) = path.strip_prefix("/v1/projects/").map(|rest| rest.split('/').next().unwrap_or_default().to_string()).filter(|n| !n.is_empty()) else {
        return next.run(request).await;
    };
    // Without a token the handler refuses on its own, in its own words.
    let Ok(actor) = authenticate(&state, &headers).await else {
        return next.run(request).await;
    };
    let checked: ApiResult<()> = async {
        let caps = caps(&state, &actor).await?;
        if caps.is_empty() {
            return Ok(());
        }
        let Some(org) = actor.org_id else { return Ok(()) };
        let project: Option<Uuid> = sqlx::query("SELECT id FROM projects WHERE org_id = $1 AND name = $2")
            .bind(org)
            .bind(&name)
            .fetch_optional(&state.pool)
            .await?
            .map(|r| r.get(0));
        // A project that does not exist yet has no environment; its first spec is checked where it is applied.
        let Some(project) = project else { return Ok(()) };
        let Some(environment) = environment_of(&state, project).await? else { return Ok(()) };
        allow(&actor, &caps, &environment, wanted)
    }
    .await;
    match checked {
        Ok(()) => next.run(request).await,
        Err(e) => e.into_response(),
    }
}

#[derive(Deserialize)]
struct CapsBody {
    /// Environment to `none`, `viewer`, `developer` or `owner`. Replaces what there was.
    environments: BTreeMap<String, String>,
}

fn valid_environment(name: &str) -> bool {
    !name.is_empty() && name.len() <= 40 && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

async fn set_caps(State(state): State<AppState>, headers: HeaderMap, Path(member): Path<Uuid>, Json(body): Json<CapsBody>) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, OWNER).await?;
    for (environment, cap) in &body.environments {
        if !valid_environment(environment) {
            return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, format!("{environment:?} is not an environment's name")));
        }
        if rank(cap).is_none() {
            return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "a cap is none, viewer, developer or owner"));
        }
    }
    if actor.user_id == Some(member) && body.environments.values().any(|c| c != "owner") {
        // An owner who narrows themselves could lock the organization out of an environment.
        return Err(ApiError::new(StatusCode::CONFLICT, "narrow other members' roles; another owner can narrow yours"));
    }
    let mut tx = state.pool.begin().await?;
    let email: String = sqlx::query(
        "UPDATE memberships m SET environments = $3 FROM users u WHERE u.id = m.user_id AND m.org_id = $1 AND m.user_id = $2 RETURNING u.email",
    )
    .bind(org)
    .bind(member)
    .bind(json!(body.environments))
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such member"))?
    .get(0);
    crate::db::audit(&mut tx, Some(actor.token_id), &actor.name, "member.environments", &email, json!(body.environments)).await?;
    tx.commit().await?;
    Ok(Json(json!({ "email": email, "environments": body.environments })))
}

pub fn routes() -> Router<AppState> {
    Router::new().route("/v1/members/{member}/environments", put(set_caps))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_request_needs_follows_from_what_it_does() {
        assert_eq!(needed(&Method::GET, "/v1/projects/shop"), "viewer");
        assert_eq!(needed(&Method::GET, "/v1/projects/shop/pods/web-1/logs"), "viewer");
        assert_eq!(needed(&Method::PUT, "/v1/projects/shop/spec"), "developer");
        assert_eq!(needed(&Method::POST, "/v1/projects/shop/jobs/migrate/run"), "developer");
        assert_eq!(needed(&Method::GET, "/v1/projects/shop/proxy/main"), "developer");
        assert_eq!(needed(&Method::POST, "/v1/projects/shop/pods/web-1/terminal"), "owner");
        assert_eq!(needed(&Method::POST, "/v1/projects/shop/pods/web-1/exec"), "owner");
        assert_eq!(needed(&Method::POST, "/v1/projects/shop/volumes/main/restore"), "owner");
        assert_eq!(needed(&Method::DELETE, "/v1/projects/shop/secrets/KEY"), "owner");
        assert_eq!(needed(&Method::GET, "/v1/projects/shop/databases/main/credentials"), "owner");
        assert_eq!(needed(&Method::GET, "/v1/projects/shop/databases/main/backup-key"), "owner");
    }

    #[test]
    fn a_cap_narrows_a_role_and_never_raises_it() {
        assert_eq!(effective("developer", Some("viewer")), "viewer");
        assert_eq!(effective("owner", Some("none")), "none");
        assert_eq!(effective("viewer", Some("owner")), "viewer");
        assert_eq!(effective("developer", None), "developer");
        assert_eq!(effective("developer", Some("nonsense")), "developer");
    }

    #[test]
    fn names_of_environments_are_plain() {
        assert!(valid_environment("production") && valid_environment("preview-7"));
        assert!(!valid_environment("") && !valid_environment("Prod") && !valid_environment("a b"));
    }
}
