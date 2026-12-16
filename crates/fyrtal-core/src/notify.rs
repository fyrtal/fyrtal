//! Telling people when something goes wrong: by email, in Slack, or to any URL.
//!
//! A deploy that failed, a job that failed, a service whose container keeps
//! being restarted, a service that answers with errors, a month that passed
//! its budget. Each is one short message to the people of the organization who
//! can do something about it, with a link to where it shows.
//!
//! - **Nothing is sent twice for the same thing in a short time.** A pipeline
//!   that fails every minute, or a container that restarts every ten seconds,
//!   says so once and then stays quiet for a while. What "the same thing" is
//!   and how long, is the caller's `key` and `minutes`.
//! - **A message is written in the same transaction as what it reports,** like
//!   every other message, so one is never sent for a change that did not happen.
//! - **Each person can switch email off** on their account page.
//! - **An organization's owners add hooks:** a Slack incoming webhook gets the
//!   message as Slack formats it; any other URL gets JSON, signed with a secret
//!   shown once, as `X-Fyrtal-Signature: sha256=<hex>` over the body. Hooks are
//!   posted to from an outbox of their own, tried again for about a day.
//! - **A hook reaches the internet only.** Its address must be HTTPS and must not
//!   lead into a private network: the control plane is not a way into its own.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Postgres, Row, Transaction};
use tokio::sync::Notify;
use uuid::Uuid;

use crate::api::{user, ApiError, ApiResult, AppState, OWNER};
use crate::hooks::MailSender;

/// Set once at start. The places that notice a failure are deep in the
/// machinery and hold a transaction, not the whole state.
static MAIL: OnceLock<Arc<dyn MailSender>> = OnceLock::new();
/// Woken when a hook has something to post.
static HOOKS: OnceLock<Notify> = OnceLock::new();

const MAX_ATTEMPTS: i32 = 12;
const POST_TIMEOUT: Duration = Duration::from_secs(10);

pub fn init(mail: Arc<dyn MailSender>) {
    let _ = MAIL.set(mail);
}

fn hooks_due() -> &'static Notify {
    HOOKS.get_or_init(Notify::new)
}

/// Who a notice goes to.
pub enum Audience<'a> {
    /// The organization's owners.
    Owners,
    /// Owners and developers: those who deploy.
    Builders,
    /// Whoever started the thing, if that is a person of the organization; otherwise its owners.
    Starter(&'a str),
}

/// A link to a project's page.
pub fn project_link(project: &str) -> String {
    MAIL.get().map(|mail| mail.link(&format!("/#/projects/{project}"))).unwrap_or_default()
}

/// A link into the console, such as `/#/hosts`.
pub fn console_link(path: &str) -> String {
    MAIL.get().map(|mail| mail.link(path)).unwrap_or_default()
}

/// The organization that runs the installation: what goes wrong with the
/// installation itself is told to its owners, by email and through its hooks.
pub async fn operators(tx: &mut Transaction<'_, Postgres>) -> Result<Option<Uuid>, sqlx::Error> {
    Ok(sqlx::query("SELECT id FROM organizations WHERE operator ORDER BY created_at LIMIT 1")
        .fetch_optional(&mut **tx)
        .await?
        .map(|r| r.get(0)))
}

/// Tells the installation's operators. Always leaves a line in the control
/// plane's own log, so an installation without email or hooks still says it somewhere.
pub async fn tell_operators(
    tx: &mut Transaction<'_, Postgres>,
    key: &str,
    minutes: i32,
    subject: String,
    body: String,
) -> Result<bool, sqlx::Error> {
    let Some(org) = operators(tx).await? else {
        eprintln!("fyrtal-control: {subject} (no operator organization to tell)");
        return Ok(false);
    };
    let told = tell(tx, org, key, minutes, Audience::Owners, subject.clone(), body).await?;
    if told {
        eprintln!("fyrtal-control: told the operators: {subject}");
    }
    Ok(told)
}

/// Sends a notice unless one with the same `key` went out for this organization
/// within the last `minutes`. Returns whether it went anywhere.
pub async fn tell(
    tx: &mut Transaction<'_, Postgres>,
    org: Uuid,
    key: &str,
    minutes: i32,
    audience: Audience<'_>,
    subject: String,
    body: String,
) -> Result<bool, sqlx::Error> {
    let mail = MAIL.get().filter(|mail| mail.enabled());
    let hooks: i64 = sqlx::query("SELECT count(*) FROM alert_hooks WHERE org_id = $1").bind(org).fetch_one(&mut **tx).await?.get(0);
    if mail.is_none() && hooks == 0 {
        return Ok(false);
    }
    let fresh = sqlx::query(
        "INSERT INTO notices (org_id, key) VALUES ($1, $2)
         ON CONFLICT (org_id, key) DO UPDATE SET sent_at = now() WHERE notices.sent_at < now() - make_interval(mins => $3)
         RETURNING 1",
    )
    .bind(org)
    .bind(key)
    .bind(minutes)
    .fetch_optional(&mut **tx)
    .await?
    .is_some();
    if !fresh {
        return Ok(false);
    }
    if hooks > 0 {
        // The kind of thing, without what makes it this one: `restarts:shop/web` is `restarts`.
        let event = key.split(':').next().unwrap_or(key);
        let link = body.lines().map(str::trim).find(|l| l.starts_with("http")).map(str::to_string);
        let payload = json!({ "event": event, "key": key, "subject": subject, "text": body, "link": link });
        sqlx::query("INSERT INTO hook_deliveries (hook_id, payload) SELECT id, $2 FROM alert_hooks WHERE org_id = $1")
            .bind(org)
            .bind(payload)
            .execute(&mut **tx)
            .await?;
    }
    let Some(mail) = mail else {
        return Ok(hooks > 0);
    };
    let roles: &[&str] = match audience {
        Audience::Builders => &["owner", "developer"],
        _ => &["owner"],
    };
    let wanted = "SELECT u.email FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.org_id = $1 AND u.notices";
    let mut to: Vec<String> = Vec::new();
    if let Audience::Starter(who) = audience {
        to = sqlx::query(sqlx::AssertSqlSafe(format!("{wanted} AND u.email = $2"))).bind(org).bind(who).fetch_all(&mut **tx).await?.iter().map(|r| r.get(0)).collect();
    }
    if to.is_empty() {
        to = sqlx::query(sqlx::AssertSqlSafe(format!("{wanted} AND m.role = ANY($2) ORDER BY u.email")))
            .bind(org)
            .bind(roles)
            .fetch_all(&mut **tx)
            .await?
            .iter()
            .map(|r| r.get(0))
            .collect();
    }
    let account = mail.link("/#/account");
    for address in &to {
        let text = format!("{body}\n\nYou get this because you belong to the organization. To stop these messages: {account}\n");
        mail.queue_notice(tx, address, &subject, text).await?;
    }
    Ok(!to.is_empty() || hooks > 0)
}

/// Wakes the senders after committing a transaction that called [`tell`].
pub fn wake() {
    if let Some(mail) = MAIL.get() {
        mail.wake();
    }
    hooks_due().notify_one();
}

/// The organization and name of a project.
pub async fn project(tx: &mut Transaction<'_, Postgres>, id: Uuid) -> Result<Option<(Uuid, String)>, sqlx::Error> {
    Ok(sqlx::query("SELECT org_id, name FROM projects WHERE id = $1").bind(id).fetch_optional(&mut **tx).await?.map(|r| (r.get(0), r.get(1))))
}

// ---------- hooks ----------

fn url_context(hook: Uuid) -> String {
    format!("alert-hook-url:{hook}")
}

fn secret_context(hook: Uuid) -> String {
    format!("alert-hook-secret:{hook}")
}

/// What a hook is sent: Slack's own format for Slack, the notice as JSON otherwise.
fn body_for(kind: &str, payload: &Value) -> Value {
    if kind == "slack" {
        let mut text = format!("*{}*\n{}", payload["subject"].as_str().unwrap_or_default(), payload["text"].as_str().unwrap_or_default());
        text.truncate(3500);
        json!({ "text": text })
    } else {
        payload.clone()
    }
}

fn signature(secret: &[u8], body: &[u8]) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    let tag = ring::hmac::sign(&key, body);
    format!("sha256={}", tag.as_ref().iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// Posts one body to a hook, to an address resolved and checked just now.
async fn deliver(url: &str, secret: &[u8], body: &Value) -> Result<(), String> {
    let client = crate::outbound::client_for(url, POST_TIMEOUT).await?;
    let host = reqwest::Url::parse(url).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_default();
    let bytes = serde_json::to_vec(body).map_err(|e| e.to_string())?;
    let response = client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header("X-Fyrtal-Signature", signature(secret, &bytes))
        .body(bytes)
        .send()
        .await
        .map_err(|e| format!("cannot reach {host}: {e}"))?;
    if !response.status().is_success() {
        return Err(format!("{host} answered {}", response.status()));
    }
    Ok(())
}

fn pause_minutes(attempts: i32) -> i32 {
    (1 << attempts.clamp(0, 6)).min(60)
}

/// Posts what is due. Returns how many deliveries were claimed.
async fn post_due(state: &AppState) -> anyhow::Result<usize> {
    let due = sqlx::query(
        "UPDATE hook_deliveries d SET state = 'sending', next_try_at = now() + interval '2 minutes'
         FROM alert_hooks h
         WHERE h.id = d.hook_id AND d.id IN (
             SELECT id FROM hook_deliveries WHERE state IN ('waiting', 'sending') AND next_try_at <= now()
             ORDER BY id LIMIT 20 FOR UPDATE SKIP LOCKED)
         RETURNING d.id, d.hook_id, d.payload, d.attempts, h.kind, h.url_sealed, h.secret_sealed",
    )
    .fetch_all(&state.pool)
    .await?;
    let claimed = due.len();
    for row in due {
        let id: i64 = row.get("id");
        let hook: Uuid = row.get("hook_id");
        let attempts: i32 = row.get("attempts");
        let opened = state
            .master
            .open(&row.get::<String, _>("url_sealed"), &url_context(hook))
            .ok()
            .and_then(|u| String::from_utf8(u).ok())
            .zip(state.master.open(&row.get::<String, _>("secret_sealed"), &secret_context(hook)).ok());
        let outcome = match opened {
            Some((url, secret)) => deliver(&url, &secret, &body_for(&row.get::<String, _>("kind"), &row.get("payload"))).await,
            None => Err("the hook's address cannot be opened".to_string()),
        };
        match outcome {
            Ok(()) => {
                sqlx::query("DELETE FROM hook_deliveries WHERE id = $1").bind(id).execute(&state.pool).await?;
                sqlx::query("UPDATE alert_hooks SET last_sent_at = now(), last_error = NULL WHERE id = $1").bind(hook).execute(&state.pool).await?;
            }
            Err(e) => {
                let gave_up = attempts + 1 >= MAX_ATTEMPTS;
                if gave_up {
                    sqlx::query("DELETE FROM hook_deliveries WHERE id = $1").bind(id).execute(&state.pool).await?;
                } else {
                    sqlx::query("UPDATE hook_deliveries SET state = 'waiting', attempts = attempts + 1, last_error = $2, next_try_at = now() + make_interval(mins => $3) WHERE id = $1")
                        .bind(id)
                        .bind(&e)
                        .bind(pause_minutes(attempts))
                        .execute(&state.pool)
                        .await?;
                }
                sqlx::query("UPDATE alert_hooks SET last_error = $2 WHERE id = $1").bind(hook).bind(&e).execute(&state.pool).await?;
            }
        }
    }
    Ok(claimed)
}

/// Runs until the process ends.
pub async fn run(state: AppState) {
    loop {
        match post_due(&state).await {
            Ok(claimed) if claimed >= 20 => continue,
            Ok(_) => {}
            Err(e) => eprintln!("fyrtal-control: cannot work through the hooks' outbox: {e:#}"),
        }
        tokio::select! {
            _ = hooks_due().notified() => {}
            _ = tokio::time::sleep(Duration::from_secs(15)) => {}
        }
    }
}

#[derive(Deserialize)]
struct NewHook {
    /// `slack` or `webhook`.
    kind: String,
    name: String,
    url: String,
}

fn hook_json(r: &sqlx::postgres::PgRow) -> Value {
    json!({
        "id": r.get::<Uuid, _>("id"),
        "kind": r.get::<String, _>("kind"),
        "name": r.get::<String, _>("name"),
        "host": r.get::<String, _>("url_host"),
        "created_by": r.get::<String, _>("created_by"),
        "last_sent_at": r.get::<Option<f64>, _>("last_sent_at"),
        "last_error": r.get::<Option<String>, _>("last_error"),
    })
}

const HOOKS_SELECT: &str = "SELECT id, kind, name, url_host, created_by, extract(epoch FROM last_sent_at)::double precision AS last_sent_at, last_error FROM alert_hooks";

async fn list_hooks(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let (_, org) = user(&state, &headers, OWNER).await?;
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!("{HOOKS_SELECT} WHERE org_id = $1 ORDER BY created_at"))).bind(org).fetch_all(&state.pool).await?;
    Ok(Json(json!({ "hooks": rows.iter().map(hook_json).collect::<Vec<_>>() })))
}

async fn add_hook(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<NewHook>) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, OWNER).await?;
    let bad = |m: String| ApiError::new(StatusCode::BAD_REQUEST, m);
    if !matches!(body.kind.as_str(), "slack" | "webhook") {
        return Err(bad("a hook is of kind \"slack\" or \"webhook\"".into()));
    }
    let name = body.name.trim();
    if name.is_empty() || name.len() > 80 {
        return Err(bad("give the hook a name of up to 80 characters".into()));
    }
    let url = body.url.trim();
    if url.len() > 2000 {
        return Err(bad("the address is too long".into()));
    }
    let (host, _) = crate::outbound::check_url(url).map_err(bad)?;
    let id = Uuid::new_v4();
    let mut secret = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut secret)
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "no randomness available"))?;
    let secret_hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    let seal = |bytes: &[u8], context: String| state.master.seal(bytes, &context).map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "cannot seal the hook"));
    let url_sealed = seal(url.as_bytes(), url_context(id))?;
    let secret_sealed = seal(secret_hex.as_bytes(), secret_context(id))?;
    let mut tx = state.pool.begin().await?;
    let count: i64 = sqlx::query("SELECT count(*) FROM alert_hooks WHERE org_id = $1").bind(org).fetch_one(&mut *tx).await?.get(0);
    if count >= 20 {
        return Err(bad("an organization has at most 20 hooks".into()));
    }
    sqlx::query("INSERT INTO alert_hooks (id, org_id, kind, name, url_sealed, url_host, secret_sealed, created_by) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)")
        .bind(id)
        .bind(org)
        .bind(&body.kind)
        .bind(name)
        .bind(url_sealed)
        .bind(&host)
        .bind(secret_sealed)
        .bind(&actor.name)
        .execute(&mut *tx)
        .await?;
    crate::db::audit(&mut tx, Some(actor.token_id), &actor.name, "alert_hook.add", name, json!({ "kind": body.kind, "host": host })).await?;
    tx.commit().await?;
    // The secret is shown this once; a receiver checks the signature with it.
    Ok(Json(json!({ "id": id, "secret": if body.kind == "webhook" { Some(secret_hex) } else { None } })))
}

async fn delete_hook(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, OWNER).await?;
    let mut tx = state.pool.begin().await?;
    let name: String = sqlx::query("DELETE FROM alert_hooks WHERE id = $1 AND org_id = $2 RETURNING name")
        .bind(id)
        .bind(org)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such hook"))?
        .get(0);
    crate::db::audit(&mut tx, Some(actor.token_id), &actor.name, "alert_hook.delete", &name, json!({})).await?;
    tx.commit().await?;
    Ok(Json(json!({ "deleted": id })))
}

/// Posts a test message at once and says how it went.
async fn test_hook(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, OWNER).await?;
    let row = sqlx::query("SELECT kind, url_sealed, secret_sealed FROM alert_hooks WHERE id = $1 AND org_id = $2")
        .bind(id)
        .bind(org)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such hook"))?;
    let broken = || ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "the hook's address cannot be opened");
    let url = String::from_utf8(state.master.open(&row.get::<String, _>("url_sealed"), &url_context(id)).map_err(|_| broken())?).map_err(|_| broken())?;
    let secret = state.master.open(&row.get::<String, _>("secret_sealed"), &secret_context(id)).map_err(|_| broken())?;
    let payload = json!({
        "event": "test", "key": "test", "subject": "A test from Fyrtal",
        "text": format!("{} sent this to check that notices arrive here.", actor.name), "link": null,
    });
    let outcome = deliver(&url, &secret, &body_for(&row.get::<String, _>("kind"), &payload)).await;
    sqlx::query("UPDATE alert_hooks SET last_error = $2, last_sent_at = CASE WHEN $2 IS NULL THEN now() ELSE last_sent_at END WHERE id = $1")
        .bind(id)
        .bind(outcome.as_ref().err())
        .execute(&state.pool)
        .await?;
    match outcome {
        Ok(()) => Ok(Json(json!({ "sent": true }))),
        Err(e) => Err(ApiError::new(StatusCode::BAD_GATEWAY, e)),
    }
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/organization/hooks", get(list_hooks).post(add_hook))
        .route("/v1/organization/hooks/{id}", axum::routing::delete(delete_hook))
        .route("/v1/organization/hooks/{id}/test", axum::routing::post(test_hook))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slack_gets_its_own_format_and_others_the_notice() {
        let payload = json!({ "event": "deploy", "subject": "Deploy 4 failed", "text": "It did.", "link": "https://c/#/projects/shop" });
        assert_eq!(body_for("slack", &payload), json!({ "text": "*Deploy 4 failed*\nIt did." }));
        assert_eq!(body_for("webhook", &payload), payload);
    }

    #[test]
    fn the_signature_is_an_hmac_of_the_body() {
        // RFC 4231, test case 2.
        let sig = signature(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(sig, "sha256=5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }
}
