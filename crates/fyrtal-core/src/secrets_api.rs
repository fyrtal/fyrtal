//! Project secrets.
//!
//! A value can be written and replaced, never read back: no route returns it.
//! It is stored sealed with the project's own key, and that key is sealed with
//! the master key. The only place a value is opened is the answer to the agent
//! of the host that runs the project's pods.
//!
//! Writing a secret that the running spec uses replaces the project's pods at
//! once, so the new value takes effect without a separate deploy.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use fyrtal_spec::app::Application;
use serde_json::{json, Value};
use sqlx::Row;

use crate::api::{user, Actor, ApiError, ApiResult, AppState, OWNER, READ, WRITE};
use crate::{db, deploy};

const MAX_VALUE_BYTES: usize = 64 * 1024;

fn is_secret_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 128
        && bytes.next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn bad(message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, message)
}

/// Whether the spec the project is running hands this secret to its pods.
fn spec_uses(spec: Option<&str>, secret: &str) -> Option<Application> {
    let app = Application::parse(spec?).ok()?;
    app.spec.secrets.iter().any(|s| s == secret).then_some(app)
}

/// Why a value cannot be stored, if it cannot.
fn refuse(secret: &str, value: &str) -> Option<String> {
    if !is_secret_name(secret) {
        return Some(format!("secret name {secret:?} must match [A-Za-z_][A-Za-z0-9_]*"));
    }
    if value.len() > MAX_VALUE_BYTES {
        return Some(format!("{secret}: a secret value may be at most {MAX_VALUE_BYTES} bytes"));
    }
    // Line breaks are fine: a private key has them. A zero byte no environment can hold.
    if value.contains('\0') {
        return Some(format!("{secret}: a secret value cannot contain a zero byte"));
    }
    None
}

/// Stores values, all or none, and replaces the project's pods once if the
/// running spec uses any of them. Returns the JSON both routes answer with.
pub(crate) async fn store(state: &AppState, actor: &Actor, org: uuid::Uuid, name: &str, values: &[(String, String)]) -> ApiResult<Value> {
    let problems: Vec<String> = values.iter().filter_map(|(secret, value)| refuse(secret, value)).collect();
    if !problems.is_empty() {
        return Err(ApiError::with_problems(StatusCode::UNPROCESSABLE_ENTITY, "nothing was stored", problems));
    }

    let mut tx = state.pool.begin().await?;
    deploy::lock_project(&mut tx, org, name).await?;
    // A secret may be set before the first deploy, so the project is created if needed.
    let project = deploy::ensure_project(&mut tx, state, org, name).await?;
    let key = deploy::project_key(&mut tx, state, project.id).await?;
    let mut versions = Vec::new();
    for (secret, value) in values {
        let sealed = key.seal(value.as_bytes(), &deploy::secret_context(project.id, secret)).map_err(|e| {
            eprintln!("fyrtal-control: cannot seal a secret: {e:#}");
            ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        })?;
        let version: i32 = sqlx::query(
            "INSERT INTO secrets (project_id, name, value, version, updated_by) VALUES ($1, $2, $3, 1, $4)
             ON CONFLICT (project_id, name) DO UPDATE
                SET value = EXCLUDED.value, version = secrets.version + 1, updated_at = now(), updated_by = EXCLUDED.updated_by
             RETURNING version",
        )
        .bind(project.id)
        .bind(secret)
        .bind(sealed)
        .bind(actor.token_id)
        .fetch_one(&mut *tx)
        .await?
        .get(0);
        versions.push((secret.clone(), version));
    }

    // If the running spec uses any of them, its pods are replaced so they get the new values.
    // They are replaced like in any deploy, without interruption; only the jobs do not run again.
    // While a deploy is going on, the replacement waits for it and starts by itself afterwards.
    let running = deploy::current_spec(&mut tx, &project).await?;
    let using = values.iter().find_map(|(secret, _)| spec_uses(running.as_deref(), secret));
    let deferred = using.is_some() && deploy::running_deploy(&mut tx, project.id).await?.is_some();
    if deferred {
        sqlx::query("UPDATE projects SET redeploy = true WHERE id = $1").bind(project.id).execute(&mut *tx).await?;
    }
    let replaced = match using.filter(|_| !deferred) {
        Some(app) => {
            state.hooks.may_deploy(&mut tx, org).await?;
            let request = deploy::Request {
                reason: "secret",
                run_jobs: false,
                move_to: None,
                actor: &actor.name,
            };
            deploy::start_deploy(&mut tx, state, &project, name, &app, project.revision, request).await?.created.len()
        }
        None => 0,
    };
    for (secret, version) in &versions {
        db::audit(
            &mut tx,
            Some(actor.token_id),
            &actor.name,
            "secret.set",
            &format!("{name}/{secret}"),
            // The value is never recorded, only that it changed.
            json!({ "version": version, "pods_replaced": replaced, "deferred": deferred }),
        )
        .await?;
    }
    tx.commit().await?;
    state.rollout.notify_one();
    Ok(json!({
        "project": name,
        "secrets": versions.iter().map(|(secret, version)| json!({ "name": secret, "version": version })).collect::<Vec<_>>(),
        "pods_replaced": replaced,
        // True when the pods are replaced only after the deploy that is going on.
        "deferred": deferred,
    }))
}

pub async fn put_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, secret)): Path<(String, String)>,
    value: String,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, WRITE).await?;
    if let Some(problem) = refuse(&secret, &value) {
        return Err(bad(problem));
    }
    let mut stored = store(&state, &actor, org, &name, &[(secret.clone(), value)]).await?;
    // One secret answers in the shape it always had.
    stored["secret"] = json!(secret);
    stored["version"] = stored["secrets"][0]["version"].clone();
    Ok(Json(stored))
}

/// Sets many secrets at once from pasted text: a `.env` file, the output of
/// `heroku config`, or a JSON object. All are stored or none, and the pods are
/// replaced once.
pub async fn import_secrets(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    text: String,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, WRITE).await?;
    let values = fyrtal_import::parse_env(&text).map_err(bad)?;
    if values.is_empty() {
        return Err(bad("there is no NAME=value line in this text"));
    }
    if values.len() > 500 {
        return Err(bad("at most 500 secrets at a time"));
    }
    Ok(Json(store(&state, &actor, org, &name, &values).await?))
}

/// Names and versions. Values are not returned by this or any other route.
pub async fn list_secrets(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult<Json<Value>> {
    let (_, org) = user(&state, &headers, READ).await?;
    let rows = sqlx::query(
        "SELECT s.name, s.version, extract(epoch FROM s.updated_at)::double precision AS updated_at
         FROM secrets s JOIN projects p ON p.id = s.project_id
         WHERE p.org_id = $1 AND p.name = $2 ORDER BY s.name",
    )
    .bind(org)
    .bind(&name)
    .fetch_all(&state.pool)
    .await?;
    let secrets: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "name": r.get::<String, _>("name"),
                "version": r.get::<i32, _>("version"),
                "updated_at": r.get::<f64, _>("updated_at"),
            })
        })
        .collect();
    Ok(Json(json!({ "project": name, "secrets": secrets })))
}

pub async fn delete_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, secret)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, OWNER).await?;
    let mut tx = state.pool.begin().await?;
    deploy::lock_project(&mut tx, org, &name).await?;
    let row = sqlx::query("SELECT id, host_id, revision, placement FROM projects WHERE org_id = $1 AND name = $2")
        .bind(org)
        .bind(&name)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no project named {name:?}")))?;
    let project = deploy::Project::from_row(&row);
    // Pods that expect the secret would fail to start without it.
    let running = deploy::current_spec(&mut tx, &project).await?;
    if spec_uses(running.as_deref(), &secret).is_some() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!("the running spec uses {secret}; remove it from the spec first"),
        ));
    }
    let deleted = sqlx::query("DELETE FROM secrets WHERE project_id = $1 AND name = $2")
        .bind(project.id)
        .bind(&secret)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if deleted == 0 {
        return Err(ApiError::new(StatusCode::NOT_FOUND, format!("project {name:?} has no secret {secret}")));
    }
    db::audit(&mut tx, Some(actor.token_id), &actor.name, "secret.delete", &format!("{name}/{secret}"), json!({})).await?;
    tx.commit().await?;
    Ok(Json(json!({ "project": name, "secret": secret, "deleted": true })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_names_are_environment_variable_names() {
        assert!(is_secret_name("API_KEY"));
        assert!(is_secret_name("_x1"));
        for bad in ["", "1KEY", "API-KEY", "with space", "a/b"] {
            assert!(!is_secret_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn knows_whether_a_spec_uses_a_secret() {
        let spec = "apiVersion: fyrtal/v1alpha1\nkind: Application\nmetadata: {name: p}\nspec:\n  zone: z\n  secrets: [API_KEY]\n  services:\n    web: {image: busybox}\n";
        assert!(spec_uses(Some(spec), "API_KEY").is_some());
        assert!(spec_uses(Some(spec), "OTHER").is_none());
        assert!(spec_uses(None, "API_KEY").is_none());
    }
}
