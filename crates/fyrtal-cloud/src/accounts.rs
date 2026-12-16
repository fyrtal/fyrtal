//! People, their organizations, and the tokens that act for them.
//!
//! A person signs up with an email address and a password and gets an
//! organization of their own, or joins someone else's through an invitation
//! link. A session is a token like any other, kept by the browser in a cookie
//! that scripts cannot read. API tokens are made by people for programs: a CI
//! pipeline, an agent.
//!
//! The installation sends no email. Invitations and password resets are links
//! that one person hands to another, which is also why nobody can reset a
//! password without someone who is already inside.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::api::{authenticate, bearer, operator, user, Actor, ApiError, ApiResult, AppState, CONSOLE_HEADER, OWNER, READ, SESSION_COOKIE};
use crate::db;
use crate::mail::Message;

const SESSION_DAYS: i64 = 30;
const INVITE_DAYS: i64 = 7;
const RESET_HOURS: i64 = 24;
/// A link sent to someone who forgot their password is good for less long
/// than one an owner hands over: it arrives at once.
const FORGOT_HOURS: i64 = 2;
const VERIFY_HOURS: i64 = 48;
/// Messages one address is sent within an hour because someone asked for them.
const MAILS_PER_HOUR: i64 = 4;
const MIN_PASSWORD: usize = 10;
/// Maximum organizations a non-operator user may own at once.
const MAX_OWNED_ORGS: i64 = 5;
/// After this many wrong passwords for one address, sign-in for it pauses.
const MAX_FAILURES: u32 = 5;
const LOCKED_FOR: Duration = Duration::from_secs(5 * 60);
const ROLES: [&str; 3] = ["viewer", "developer", "owner"];
/// Names that would read as part of the installation in a hostname.
const RESERVED: [&str; 8] = ["default", "www", "api", "apps", "console", "admin", "fyrtal", "system"];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Signup {
    /// Anyone may sign up and gets an organization of their own.
    Open,
    /// New people come in through an invitation only.
    Invite,
}

impl std::str::FromStr for Signup {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "open" => Ok(Signup::Open),
            "invite" => Ok(Signup::Invite),
            other => Err(format!("{other:?} is neither \"open\" nor \"invite\"")),
        }
    }
}

/// What a new organization's projects may reserve together.
#[derive(Clone, Copy)]
pub struct Quota {
    pub cpu: f64,
    pub memory_mb: i64,
    pub volume_mb: i64,
}

pub struct Accounts {
    pub signup: Signup,
    pub new_quota: Quota,
    /// Wrong passwords per address: how many, and when the count started.
    failures: Mutex<HashMap<String, (u32, Instant)>>,
}

impl Accounts {
    pub fn new(signup: Signup, new_quota: Quota) -> Self {
        Accounts { signup, new_quota, failures: Mutex::default() }
    }

    fn locked(&self, email: &str) -> bool {
        let mut failures = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        failures.retain(|_, (_, since)| since.elapsed() < LOCKED_FOR);
        failures.get(email).is_some_and(|(count, _)| *count >= MAX_FAILURES)
    }

    fn failed(&self, email: &str) {
        let mut failures = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        // Drop expired entries first; if still flooded, evict unlocked entries
        // so locked addresses cannot be cleared by spamming random addresses.
        if failures.len() >= 100_000 {
            failures.retain(|_, (_, since)| since.elapsed() < LOCKED_FOR);
        }
        if failures.len() >= 100_000 {
            failures.retain(|_, (count, _)| *count >= MAX_FAILURES);
        }
        if failures.len() >= 100_000 && !failures.contains_key(email) {
            return;
        }
        failures.entry(email.to_string()).or_insert((0, Instant::now())).0 += 1;
    }

    fn succeeded(&self, email: &str) {
        self.failures.lock().unwrap_or_else(|e| e.into_inner()).remove(email);
    }
}

fn bad(message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, message)
}

fn rank(role: &str) -> Option<usize> {
    ROLES.iter().position(|r| *r == role)
}

pub(crate) fn valid_email(text: &str) -> Option<String> {
    let email = text.trim().to_lowercase();
    let (local, domain) = email.split_once('@')?;
    let forbidden = |c: char| {
        c.is_whitespace()
            || c.is_control()
            || matches!(c, '<' | '>' | ',' | ';' | ':' | '"' | '\'' | '\\' | '(' | ')' | '[' | ']')
    };
    let fine = !local.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains("..")
        && email.len() <= 254
        && !email.chars().any(forbidden);
    fine.then_some(email)
}

/// An organization's name is part of its projects' hostnames, so it is held to what a hostname allows.
pub fn valid_org_name(name: &str) -> Result<(), String> {
    let shaped = (3..=30).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-');
    if !shaped {
        return Err("an organization's name is 3 to 30 lower-case letters, digits and dashes".to_string());
    }
    if RESERVED.contains(&name) {
        return Err(format!("the name {name:?} is reserved"));
    }
    Ok(())
}

fn check_password(password: &str) -> ApiResult<()> {
    if password.chars().count() < MIN_PASSWORD || password.len() > 200 {
        return Err(bad(format!("a password is at least {MIN_PASSWORD} characters")));
    }
    Ok(())
}

/// Hashing is slow on purpose, so it runs off the threads that serve requests.
async fn hash_password(password: String) -> ApiResult<String> {
    tokio::task::spawn_blocking(move || {
        Argon2::default().hash_password(password.as_bytes(), &SaltString::generate(&mut OsRng)).map(|h| h.to_string())
    })
    .await
    .ok()
    .and_then(Result::ok)
    .ok_or_else(|| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "cannot store the password"))
}

async fn password_matches(password: String, hash: String) -> bool {
    tokio::task::spawn_blocking(move || {
        PasswordHash::new(&hash).is_ok_and(|parsed| Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok())
    })
    .await
    .unwrap_or(false)
}

fn new_secret(prefix: &str) -> ApiResult<String> {
    let key = fyrtal_seal::Key::generate().map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "no randomness available"))?;
    Ok(format!("{prefix}_{}", key.to_hex()))
}

/// The cookie that carries a session. Scripts cannot read it and other sites
/// cannot make the browser send it; over the console's public name it is
/// marked for HTTPS only.
fn cookie(state: &AppState, headers: &HeaderMap, value: &str, seconds: i64) -> String {
    let host = headers.get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or_default();
    let secure = state.console_hostname.as_deref().is_some_and(|name| host.split(':').next() == Some(name));
    format!(
        "{SESSION_COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={seconds}{}",
        if secure { "; Secure" } else { "" }
    )
}

/// Opens a session for a person in an organization; returns the token row's id and the token.
async fn open_session(tx: &mut Transaction<'_, Postgres>, user_id: Uuid, email: &str, org: Uuid) -> ApiResult<(Uuid, String)> {
    let token = new_secret("fys")?;
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO tokens (id, hash, kind, role, name, org_id, user_id, session, expires_at)
         VALUES ($1, $2, 'user', 'viewer', $3, $4, $5, true, now() + make_interval(days => $6))",
    )
    .bind(id)
    .bind(db::hash_token(&token))
    .bind(email)
    .bind(org)
    .bind(user_id)
    .bind(SESSION_DAYS as i32)
    .execute(&mut **tx)
    .await?;
    Ok((id, token))
}

/// The `Set-Cookie` value for a new session.
pub(crate) fn session_cookie_header(state: &AppState, headers: &HeaderMap, token: &str) -> String {
    cookie(state, headers, token, SESSION_DAYS * 24 * 3600)
}

/// A session for someone a provider vouched for. Finds their account by the provider's
/// id for them, then by their verified address; joins them to the organization that
/// claims their address's domain, making an account if they have none.
/// Returns the session's token and the organization it is in.
pub(crate) async fn sso_session(state: &AppState, provider: &str, who: &crate::sso::Identity) -> ApiResult<(String, String)> {
    let domain = who.email.rsplit_once('@').map(|(_, d)| d.to_string()).unwrap_or_default();
    let mut tx = state.pool.begin().await?;
    let claimed = sqlx::query("SELECT id, sso_role FROM organizations WHERE $1 = ANY(sso_domains) AND closed_at IS NULL LIMIT 1")
        .bind(&domain)
        .fetch_optional(&mut *tx)
        .await?;
    let known: Option<Uuid> = sqlx::query("SELECT user_id FROM user_identities WHERE provider = $1 AND subject = $2")
        .bind(provider)
        .bind(&who.subject)
        .fetch_optional(&mut *tx)
        .await?
        .map(|r| r.get(0));
    let by_address: Option<Uuid> = match known {
        Some(_) => None,
        None => sqlx::query("SELECT id FROM users WHERE email = $1").bind(&who.email).fetch_optional(&mut *tx).await?.map(|r| r.get(0)),
    };
    let user_id = match known.or(by_address) {
        Some(id) => id,
        None => {
            let Some(org) = &claimed else {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    format!("no account uses {}; ask an owner of your organization for an invitation", who.email),
                ));
            };
            // Nobody knows this password; the provider is how this person gets in.
            let id = Uuid::new_v4();
            let password = hash_password(new_secret("unused")?).await?;
            sqlx::query("INSERT INTO users (id, email, name, password, email_verified_at) VALUES ($1, $2, $3, $4, now())")
                .bind(id)
                .bind(&who.email)
                .bind(who.name.chars().take(100).collect::<String>())
                .bind(password)
                .execute(&mut *tx)
                .await?;
            audit_account(&mut tx, None, &who.email, "account.sso_created", &who.email, json!({ "provider": provider, "org": org.get::<Uuid, _>("id") })).await?;
            id
        }
    };
    if known.is_none() {
        sqlx::query("INSERT INTO user_identities (provider, subject, user_id, email) VALUES ($1, $2, $3, $4) ON CONFLICT (provider, subject) DO NOTHING")
            .bind(provider)
            .bind(&who.subject)
            .bind(user_id)
            .bind(&who.email)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("UPDATE user_identities SET last_used_at = now(), email = $3 WHERE provider = $1 AND subject = $2")
        .bind(provider)
        .bind(&who.subject)
        .bind(&who.email)
        .execute(&mut *tx)
        .await?;
    // The provider has just vouched for the address, which confirms it.
    sqlx::query("UPDATE users SET email_verified_at = COALESCE(email_verified_at, now()) WHERE id = $1 AND email = $2").bind(user_id).bind(&who.email).execute(&mut *tx).await?;
    if let Some(org) = &claimed {
        let joined = sqlx::query("INSERT INTO memberships (user_id, org_id, role) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
            .bind(user_id)
            .bind(org.get::<Uuid, _>("id"))
            .bind(org.get::<String, _>("sso_role"))
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if joined > 0 {
            db::audit(&mut tx, None, &who.email, "member.sso_joined", &who.email, json!({ "provider": provider, "role": org.get::<String, _>("sso_role") })).await?;
        }
    }
    // The organization of the claimed domain, else that of the person's latest session.
    let org = sqlx::query(
        "SELECT o.id, o.name FROM memberships m JOIN organizations o ON o.id = m.org_id WHERE m.user_id = $1
         ORDER BY (o.id = $2) DESC, (SELECT max(t.expires_at) FROM tokens t WHERE t.user_id = m.user_id AND t.org_id = m.org_id) DESC NULLS LAST, o.name
         LIMIT 1",
    )
    .bind(user_id)
    .bind(claimed.as_ref().map(|o| o.get::<Uuid, _>("id")))
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::new(StatusCode::FORBIDDEN, "this account belongs to no organization any more; ask for an invitation"))?;
    let (token_id, token) = open_session(&mut tx, user_id, &who.email, org.get("id")).await?;
    sqlx::query("UPDATE tokens SET via = $2 WHERE id = $1").bind(token_id).bind(provider).execute(&mut *tx).await?;
    audit_account(&mut tx, Some(token_id), &who.email, "signin.sso", &who.email, json!({ "provider": provider })).await?;
    tx.commit().await?;
    Ok((token, org.get("name")))
}

fn signed_in(state: &AppState, headers: &HeaderMap, token: &str, organization: &str) -> Response {
    (
        [(header::SET_COOKIE, cookie(state, headers, token, SESSION_DAYS * 24 * 3600))],
        Json(json!({ "organization": organization })),
    )
        .into_response()
}

/// A link that is still good: its row.
async fn link(tx: &mut Transaction<'_, Postgres>, token: &str, purpose: &str) -> ApiResult<sqlx::postgres::PgRow> {
    sqlx::query(
        "SELECT l.id, l.org_id, l.role, l.user_id, l.created_by, o.name AS org_name, COALESCE(o.operator, false) AS org_operator, u.email
         FROM links l LEFT JOIN organizations o ON o.id = l.org_id LEFT JOIN users u ON u.id = l.user_id
         WHERE l.hash = $1 AND l.purpose = $2 AND l.expires_at > now() FOR UPDATE OF l",
    )
    .bind(db::hash_token(token))
    .bind(purpose)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "this link is not valid any more; ask for a new one"))
}

/// Account-level audit event: stored without an organization so it does not leak into an unrelated org's audit log.
async fn audit_account(
    tx: &mut Transaction<'_, Postgres>,
    actor: Option<Uuid>,
    actor_name: &str,
    action: &str,
    target: &str,
    detail: Value,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO audit_log (actor, actor_name, action, target, detail, org_id) VALUES ($1, $2, $3, $4, $5, NULL)")
        .bind(actor)
        .bind(actor_name)
        .bind(action)
        .bind(target)
        .bind(detail)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn config(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "signup": if state.accounts.signup == Signup::Open { "open" } else { "invite" },
        // Buttons for signing in through a provider.
        "sso": state.sso.offered(),
        // Whether some organization signs its people in through a provider of its own.
        "oidc": sqlx::query("SELECT EXISTS (SELECT 1 FROM org_oidc)").fetch_one(&state.pool).await.map(|r| r.get::<bool, _>(0)).unwrap_or(false),
        "min_password": MIN_PASSWORD,
        // Whether this installation sends email: confirms addresses, mails links.
        "mail": state.mail.enabled(),
    }))
}

/// Whether an address has been written to often enough for now. Messages that
/// anyone can cause by typing an address must not become a way to flood it.
async fn mailed_enough(tx: &mut Transaction<'_, Postgres>, email: &str) -> ApiResult<bool> {
    let recent: i64 = sqlx::query("SELECT count(*) FROM emails WHERE to_address = $1 AND created_at > now() - interval '1 hour'")
        .bind(email)
        .fetch_one(&mut **tx)
        .await?
        .get(0);
    Ok(recent >= MAILS_PER_HOUR)
}

/// Sends the link that confirms an address, replacing any earlier one.
async fn send_verification(tx: &mut Transaction<'_, Postgres>, state: &AppState, user_id: Uuid, email: &str, name: &str) -> ApiResult<()> {
    sqlx::query("DELETE FROM links WHERE user_id = $1 AND purpose = 'verify'").bind(user_id).execute(&mut **tx).await?;
    let (_, token) = new_link(tx, NewLink { purpose: "verify", org: None, role: None, user_id: Some(user_id), note: email, by: email, hours: VERIFY_HOURS }).await?;
    state.mail.queue(tx, email, Message::verify(name, &state.mail.link(&format!("/#/verify/{token}")))).await?;
    Ok(())
}

/// With email on, an organization deploys once someone in it has confirmed
/// their address. It is what stands between free credit and made-up accounts.
pub async fn may_deploy(tx: &mut Transaction<'_, Postgres>, state: &AppState, org: Uuid) -> ApiResult<()> {
    if !state.mail.enabled() {
        return Ok(());
    }
    let allowed: bool = sqlx::query(
        "SELECT o.operator OR EXISTS (
             SELECT 1 FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.org_id = o.id AND u.email_verified_at IS NOT NULL)
         FROM organizations o WHERE o.id = $1",
    )
    .bind(org)
    .fetch_one(&mut **tx)
    .await?
    .get(0);
    if allowed {
        return Ok(());
    }
    Err(ApiError::new(
        StatusCode::FORBIDDEN,
        "confirm your email address before the first deploy: open the link that was sent to you, or have it sent again from the console",
    ))
}

/// The addresses of an organization's owners.
pub async fn owner_emails(tx: &mut Transaction<'_, Postgres>, org: Uuid) -> Result<Vec<String>, sqlx::Error> {
    Ok(sqlx::query("SELECT u.email FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.org_id = $1 AND m.role = 'owner' ORDER BY u.email")
        .bind(org)
        .fetch_all(&mut **tx)
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect())
}

#[derive(Deserialize)]
struct LinkOnly {
    link: String,
}

/// Confirms an address through the link that was sent to it.
async fn verify(State(state): State<AppState>, Json(body): Json<LinkOnly>) -> ApiResult<Json<Value>> {
    let mut tx = state.pool.begin().await?;
    let row = link(&mut tx, &body.link, "verify").await?;
    let user_id: Uuid = row.get("user_id");
    sqlx::query("UPDATE users SET email_verified_at = now() WHERE id = $1").bind(user_id).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM links WHERE id = $1").bind(row.get::<Uuid, _>("id")).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(json!({ "email": row.get::<Option<String>, _>("email") })))
}

/// Sends the confirmation link once more to the person signed in.
async fn verify_again(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let (_, _, user_id) = person(&state, &headers).await?;
    if !state.mail.enabled() {
        return Err(ApiError::new(StatusCode::CONFLICT, "this installation sends no email, so there is nothing to confirm"));
    }
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query("SELECT email, name, email_verified_at IS NOT NULL AS confirmed FROM users WHERE id = $1").bind(user_id).fetch_one(&mut *tx).await?;
    let email: String = row.get("email");
    if row.get::<bool, _>("confirmed") {
        return Ok(Json(json!({ "email": email, "confirmed": true, "sent": false })));
    }
    if mailed_enough(&mut tx, &email).await? {
        return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS, format!("{email} was written to several times this hour; look for those messages, or try later")));
    }
    send_verification(&mut tx, &state, user_id, &email, &row.get::<String, _>("name")).await?;
    tx.commit().await?;
    state.mail.wake();
    Ok(Json(json!({ "email": email, "confirmed": false, "sent": true })))
}

#[derive(Deserialize)]
struct ForgotBody {
    email: String,
}

/// Someone says they forgot their password. The answer is the same whether
/// the address has an account or not, so it cannot be used to find out.
async fn forgot(State(state): State<AppState>, Json(body): Json<ForgotBody>) -> ApiResult<Json<Value>> {
    if !state.mail.enabled() {
        return Err(ApiError::new(StatusCode::CONFLICT, "this installation sends no email; ask an owner of your organization for a link to set a new password"));
    }
    let email = body.email.trim().to_lowercase();
    let mut tx = state.pool.begin().await?;
    let found = sqlx::query("SELECT id FROM users WHERE email = $1").bind(&email).fetch_optional(&mut *tx).await?;
    if let Some(row) = found {
        if !mailed_enough(&mut tx, &email).await? {
            let user_id: Uuid = row.get(0);
            sqlx::query("DELETE FROM links WHERE user_id = $1 AND purpose = 'reset' AND created_by = 'forgot'").bind(user_id).execute(&mut *tx).await?;
            let (_, token) = new_link(&mut tx, NewLink { purpose: "reset", org: None, role: None, user_id: Some(user_id), note: &email, by: "forgot", hours: FORGOT_HOURS }).await?;
            state.mail.queue(&mut tx, &email, Message::reset(&state.mail.link(&format!("/#/reset/{token}")), FORGOT_HOURS)).await?;
            db::audit(&mut tx, None, &email, "member.forgot-password", &email, json!({})).await?;
            tx.commit().await?;
            state.mail.wake();
        }
    }
    Ok(Json(json!({ "sent": true })))
}

#[derive(Deserialize)]
struct SignupBody {
    email: String,
    name: String,
    password: String,
    /// The organization to create; not used with an invitation.
    #[serde(default)]
    organization: String,
    #[serde(default)]
    invite: Option<String>,
}

async fn signup(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<SignupBody>) -> ApiResult<Response> {
    let email = valid_email(&body.email).ok_or_else(|| bad("that is not an email address"))?;
    let name = body.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 80 {
        return Err(bad("a name is 1 to 80 characters"));
    }
    check_password(&body.password)?;
    if body.invite.is_none() {
        if state.accounts.signup != Signup::Open {
            return Err(ApiError::new(StatusCode::FORBIDDEN, "this installation takes new people by invitation only"));
        }
        valid_org_name(&body.organization).map_err(bad)?;
    }
    let password = hash_password(body.password).await?;

    let mut tx = state.pool.begin().await?;
    let user_id = Uuid::new_v4();
    // Where no mail is sent there is nothing to confirm an address with.
    let created = sqlx::query(
        "INSERT INTO users (id, email, name, password, email_verified_at) VALUES ($1, $2, $3, $4, CASE WHEN $5 THEN NULL ELSE now() END)
         ON CONFLICT (email) DO NOTHING",
    )
        .bind(user_id)
        .bind(&email)
        .bind(&name)
        .bind(&password)
        .bind(state.mail.enabled())
        .execute(&mut *tx)
        .await?;
    if created.rows_affected() == 0 {
        return Err(ApiError::new(StatusCode::CONFLICT, "there is an account with this address already; sign in instead"));
    }
    let (org, org_name, role, action) = match &body.invite {
        Some(token) => {
            let invite = link(&mut tx, token, "invite").await?;
            sqlx::query("DELETE FROM links WHERE id = $1").bind(invite.get::<Uuid, _>("id")).execute(&mut *tx).await?;
            (invite.get::<Uuid, _>("org_id"), invite.get::<String, _>("org_name"), invite.get::<String, _>("role"), "member.join")
        }
        None => (create_org(&mut tx, &state, &body.organization, true).await?, body.organization.clone(), "owner".to_string(), "organization.create"),
    };
    sqlx::query("INSERT INTO memberships (user_id, org_id, role) VALUES ($1, $2, $3)")
        .bind(user_id)
        .bind(org)
        .bind(&role)
        .execute(&mut *tx)
        .await?;
    let (session, token) = open_session(&mut tx, user_id, &email, org).await?;
    db::audit(&mut tx, Some(session), &email, action, &org_name, json!({ "role": role })).await?;
    if state.mail.enabled() {
        send_verification(&mut tx, &state, user_id, &email, &name).await?;
    }
    tx.commit().await?;
    state.mail.wake();
    Ok(signed_in(&state, &headers, &token, &org_name))
}

async fn create_org(tx: &mut Transaction<'_, Postgres>, state: &AppState, name: &str, grant_welcome: bool) -> ApiResult<Uuid> {
    let id = Uuid::new_v4();
    let quota = state.accounts.new_quota;
    let created = sqlx::query(
        "INSERT INTO organizations (id, name, cpu_quota, memory_quota_mb, volume_quota_mb) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (name) DO NOTHING",
    )
    .bind(id)
    .bind(name)
    .bind(quota.cpu)
    .bind(quota.memory_mb)
    .bind(quota.volume_mb)
    .execute(&mut **tx)
    .await?;
    if created.rows_affected() == 0 {
        return Err(ApiError::new(StatusCode::CONFLICT, format!("the organization name {name:?} is taken")));
    }
    if grant_welcome {
        crate::billing::welcome(tx, state, id).await?;
    }
    Ok(id)
}

#[derive(Deserialize)]
struct SigninBody {
    email: String,
    password: String,
    /// For an account with a second factor: the code its app shows now, or a recovery code.
    #[serde(default)]
    code: Option<String>,
}

async fn signin(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<SigninBody>) -> ApiResult<Response> {
    let email = body.email.trim().to_lowercase();
    // The same answer whether the address is unknown or the password wrong.
    let refused = || ApiError::new(StatusCode::UNAUTHORIZED, "the address or the password is not right");
    if state.accounts.locked(&email) {
        return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS, "too many wrong passwords for this address; try again in a few minutes"));
    }
    let found = sqlx::query("SELECT id, password, totp_enabled_at IS NOT NULL AS second_factor FROM users WHERE email = $1").bind(&email).fetch_optional(&state.pool).await?;
    // An unknown address costs the same time as a wrong password, so timing does not tell them apart.
    let hash = found
        .as_ref()
        .map(|r| r.get::<String, _>("password"))
        .unwrap_or_else(|| "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$Zm9yIHRpbWluZyBvbmx5LCBuZXZlciBtYXRjaGVzISE".to_string());
    let right = password_matches(body.password, hash).await;
    let Some(user) = found.filter(|_| right) else {
        state.accounts.failed(&email);
        return Err(refused());
    };
    let user_id: Uuid = user.get("id");
    if user.get::<bool, _>("second_factor") {
        // The password was right. The answer says so by asking for the code; nothing else is given away, and no session exists yet.
        let ask = |message: &str| (StatusCode::UNAUTHORIZED, Json(json!({ "error": message, "second_factor": true }))).into_response();
        let Some(code) = body.code.as_deref().map(str::trim).filter(|code| !code.is_empty()) else {
            return Ok(ask("enter the code from your authenticator app"));
        };
        if !second_factor_passes(&state, user_id, code).await? {
            // Counted like a wrong password, so codes cannot be tried without end.
            state.accounts.failed(&email);
            return Ok(ask("that code is not right"));
        }
    }
    state.accounts.succeeded(&email);

    let mut tx = state.pool.begin().await?;
    // The organization of the person's latest session, or the first one they belong to;
    // never one that takes its members through a provider only.
    let org = sqlx::query(
        "SELECT o.id, o.name, o.sso_required FROM memberships m JOIN organizations o ON o.id = m.org_id WHERE m.user_id = $1
         ORDER BY o.sso_required, (SELECT max(t.expires_at) FROM tokens t WHERE t.user_id = m.user_id AND t.org_id = m.org_id) DESC NULLS LAST, o.name
         LIMIT 1",
    )
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::new(StatusCode::FORBIDDEN, "this account belongs to no organization any more; ask for an invitation"))?;
    if org.get::<bool, _>("sso_required") {
        return Ok((StatusCode::FORBIDDEN, Json(json!({ "error": format!("{} signs its members in through a provider; use the button for it", org.get::<String, _>("name")), "sso_required": true }))).into_response());
    }
    sqlx::query("DELETE FROM tokens WHERE session AND expires_at < now()").execute(&mut *tx).await?;
    let (_, token) = open_session(&mut tx, user_id, &email, org.get("id")).await?;
    tx.commit().await?;
    Ok(signed_in(&state, &headers, &token, &org.get::<String, _>("name")))
}

async fn signout(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    if headers.get(CONSOLE_HEADER).is_none() && bearer(&headers).is_err() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "sign out must be sent from the console or with a bearer token"));
    }
    if let Ok(actor) = authenticate(&state, &headers).await {
        if actor.session {
            sqlx::query("DELETE FROM tokens WHERE id = $1").bind(actor.token_id).execute(&state.pool).await?;
        }
    }
    Ok(([(header::SET_COOKIE, cookie(&state, &headers, "", 0))], Json(json!({ "signed_out": true }))).into_response())
}

/// A person's session, for things only a person does.
async fn person(state: &AppState, headers: &HeaderMap) -> ApiResult<(Actor, Uuid, Uuid)> {
    let (actor, org) = user(state, headers, READ).await?;
    match actor.user_id.filter(|_| actor.session) {
        Some(user_id) => Ok((actor, org, user_id)),
        None => Err(ApiError::new(StatusCode::FORBIDDEN, "this needs a person signed in, not an API token")),
    }
}

#[derive(Deserialize)]
struct OrgBody {
    organization: String,
}

/// Points the session at another organization the person belongs to.
async fn switch(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<OrgBody>) -> ApiResult<Json<Value>> {
    let (actor, _, user_id) = person(&state, &headers).await?;
    // A session opened with a password does not count in an organization that requires a provider.
    let moved = sqlx::query(
        "UPDATE tokens SET org_id = o.id FROM organizations o JOIN memberships m ON m.org_id = o.id
         WHERE tokens.id = $1 AND o.name = $2 AND m.user_id = $3 AND NOT (o.sso_required AND tokens.via = 'password')
           AND NOT (tokens.via LIKE 'org:%' AND tokens.via <> 'org:' || o.id::text)",
    )
    .bind(actor.token_id)
    .bind(&body.organization)
    .bind(user_id)
    .execute(&state.pool)
    .await?;
    if moved.rows_affected() == 0 {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!(
                "you do not belong to an organization named {:?}, or it needs another way of signing in: its own provider, or one that is not your organization's",
                body.organization
            ),
        ));
    }
    Ok(Json(json!({ "organization": body.organization })))
}

/// A second organization for someone who already has an account.
async fn new_org(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<OrgBody>) -> ApiResult<Json<Value>> {
    let (actor, _, user_id) = person(&state, &headers).await?;
    if state.accounts.signup != Signup::Open && !actor.operator {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "new organizations are created by the installation's operators"));
    }
    valid_org_name(&body.organization).map_err(bad)?;
    let mut tx = state.pool.begin().await?;
    if !actor.operator {
        let owned: i64 = sqlx::query("SELECT count(*) FROM memberships WHERE user_id = $1 AND role = 'owner'")
            .bind(user_id)
            .fetch_one(&mut *tx)
            .await?
            .get(0);
        if owned >= MAX_OWNED_ORGS {
            return Err(ApiError::new(StatusCode::CONFLICT, format!("an account may own at most {MAX_OWNED_ORGS} organizations")));
        }
    }
    // Starting credit is granted only on signup, not on additional self-created organizations.
    let org = create_org(&mut tx, &state, &body.organization, false).await?;
    sqlx::query("INSERT INTO memberships (user_id, org_id, role) VALUES ($1, $2, 'owner')")
        .bind(user_id)
        .bind(org)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE tokens SET org_id = $2 WHERE id = $1").bind(actor.token_id).bind(org).execute(&mut *tx).await?;
    db::audit(&mut tx, Some(actor.token_id), &actor.name, "organization.create", &body.organization, json!({})).await?;
    tx.commit().await?;
    Ok(Json(json!({ "organization": body.organization })))
}

#[derive(Deserialize)]
struct PasswordBody {
    current: String,
    new: String,
}

async fn change_password(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<PasswordBody>) -> ApiResult<Json<Value>> {
    let (actor, _, user_id) = person(&state, &headers).await?;
    if state.accounts.locked(&actor.name) {
        return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS, "too many wrong passwords for this address; try again in a few minutes"));
    }
    check_password(&body.new)?;
    let hash: String = sqlx::query("SELECT password FROM users WHERE id = $1").bind(user_id).fetch_one(&state.pool).await?.get(0);
    if !password_matches(body.current, hash).await {
        state.accounts.failed(&actor.name);
        return Err(ApiError::new(StatusCode::FORBIDDEN, "the current password is not right"));
    }
    state.accounts.succeeded(&actor.name);
    let new = hash_password(body.new).await?;
    let mut tx = state.pool.begin().await?;
    sqlx::query("UPDATE users SET password = $2 WHERE id = $1").bind(user_id).bind(new).execute(&mut *tx).await?;
    // Whoever else was signed in as this person is not any more.
    sqlx::query("DELETE FROM tokens WHERE user_id = $1 AND session AND id <> $2")
        .bind(user_id)
        .bind(actor.token_id)
        .execute(&mut *tx)
        .await?;
    audit_account(&mut tx, Some(actor.token_id), &actor.name, "account.password-change", &actor.name, json!({})).await?;
    tx.commit().await?;
    Ok(Json(json!({ "changed": true })))
}

/// What deleting a person's account would do to one organization they belong to.
enum Parting {
    /// Others stay; the person just leaves.
    Leave,
    /// The person is its only member and nothing is left in it: it is closed.
    Close,
    /// Something has to be settled first.
    Blocked(String),
}

struct Belonging {
    org: Uuid,
    name: String,
    role: String,
    parting: Parting,
}

/// Every organization of a person, with what deleting the account would mean for each.
/// Locks their memberships, like every change to who owns an organization.
async fn belongings(tx: &mut Transaction<'_, Postgres>, user_id: Uuid) -> ApiResult<Vec<Belonging>> {
    sqlx::query("SELECT 1 FROM memberships WHERE org_id IN (SELECT org_id FROM memberships WHERE user_id = $1) FOR UPDATE")
        .bind(user_id)
        .fetch_all(&mut **tx)
        .await?;
    let rows = sqlx::query(
        "SELECT o.id, o.name, o.operator, m.role,
                (SELECT count(*) FROM memberships x WHERE x.org_id = o.id AND x.user_id <> $1) AS others,
                (SELECT count(*) FROM memberships x WHERE x.org_id = o.id AND x.user_id <> $1 AND x.role = 'owner') AS other_owners,
                (SELECT count(*) FROM projects p WHERE p.org_id = o.id) AS projects,
                (SELECT count(*) FROM invoices i WHERE i.org_id = o.id AND i.state = 'open') AS unpaid
         FROM memberships m JOIN organizations o ON o.id = m.org_id WHERE m.user_id = $1 ORDER BY o.name",
    )
    .bind(user_id)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows
        .iter()
        .map(|r| {
            let name: String = r.get("name");
            let role: String = r.get("role");
            let count = |column: &str| r.get::<i64, _>(column);
            let parting = if role != "owner" || count("other_owners") > 0 {
                Parting::Leave
            } else if count("others") > 0 {
                Parting::Blocked(format!("you are the only owner of {name}: make someone else an owner there, or remove its other members"))
            } else if r.get::<bool, _>("operator") {
                Parting::Blocked(format!("{name} runs this installation and needs an owner"))
            } else if count("projects") > 0 {
                Parting::Blocked(format!("{name} still has projects: delete them, or make someone else an owner"))
            } else if count("unpaid") > 0 {
                Parting::Blocked(format!("{name} has an unpaid invoice: write to support to settle it"))
            } else {
                Parting::Close
            };
            Belonging { org: r.get("id"), name, role, parting }
        })
        .collect())
}

/// The caller's own account, what deleting it would do, and whether that has been asked for.
async fn account(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let (_, _, user_id) = person(&state, &headers).await?;
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query("SELECT email, name, extract(epoch FROM created_at)::double precision AS created, email_verified_at IS NOT NULL AS confirmed, extract(epoch FROM delete_after)::double precision AS delete_after, totp_enabled_at IS NOT NULL AS second_factor, notices,
                (SELECT count(*) FROM recovery_codes c WHERE c.user_id = users.id) AS recovery_codes FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await?;
    let organizations: Vec<Value> = belongings(&mut tx, user_id)
        .await?
        .iter()
        .map(|b| {
            let (on_delete, why) = match &b.parting {
                Parting::Leave => ("leave", None),
                Parting::Close => ("close", None),
                Parting::Blocked(why) => ("blocked", Some(why.as_str())),
            };
            json!({ "name": b.name, "role": b.role, "on_delete": on_delete, "why": why })
        })
        .collect();
    Ok(Json(json!({
        "email": row.get::<String, _>("email"), "name": row.get::<String, _>("name"), "created": row.get::<f64, _>("created"),
        "email_confirmed": row.get::<bool, _>("confirmed"), "organizations": organizations,
        "delete_after": row.get::<Option<f64>, _>("delete_after"), "delete_after_days": DELETE_AFTER_DAYS,
        "second_factor": row.get::<bool, _>("second_factor"), "notices": row.get::<bool, _>("notices"), "mail": state.mail.enabled(), "recovery_codes_left": row.get::<i64, _>("recovery_codes"),
    })))
}

#[derive(Deserialize)]
struct DeleteBody {
    password: String,
}

/// How long a request to delete an account waits before it is carried out.
const DELETE_AFTER_DAYS: i64 = 7;

/// Asks for the caller's own account to be deleted.
///
/// Nothing is deleted yet: the request waits `DELETE_AFTER_DAYS`, during which
/// the person can still sign in and take it back. It is refused, with the
/// reason, while something would stand in the way of carrying it out.
async fn request_delete(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<DeleteBody>) -> ApiResult<Json<Value>> {
    let (actor, _, user_id) = person(&state, &headers).await?;
    if state.accounts.locked(&actor.name) {
        return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS, "too many wrong passwords for this address; try again in a few minutes"));
    }
    let row = sqlx::query("SELECT email, name, password FROM users WHERE id = $1").bind(user_id).fetch_one(&state.pool).await?;
    let (email, name): (String, String) = (row.get("email"), row.get("name"));
    if !password_matches(body.password, row.get("password")).await {
        state.accounts.failed(&actor.name);
        return Err(ApiError::new(StatusCode::FORBIDDEN, "the password is not right"));
    }
    state.accounts.succeeded(&actor.name);
    let mut tx = state.pool.begin().await?;
    let blocked = blockers(&belongings(&mut tx, user_id).await?);
    if !blocked.is_empty() {
        return Err(ApiError::new(StatusCode::CONFLICT, format!("the account cannot be deleted yet; {blocked}")));
    }
    let due: f64 = sqlx::query("UPDATE users SET delete_after = now() + make_interval(days => $2) WHERE id = $1 RETURNING extract(epoch FROM delete_after)::double precision")
        .bind(user_id)
        .bind(DELETE_AFTER_DAYS as i32)
        .fetch_one(&mut *tx)
        .await?
        .get(0);
    audit_account(&mut tx, Some(actor.token_id), &actor.name, "account.delete-request", &email, json!({ "days": DELETE_AFTER_DAYS })).await?;
    state.mail.queue(&mut tx, &email, Message::account_delete_requested(&name, DELETE_AFTER_DAYS, &state.mail.link("/#/account"))).await?;
    tx.commit().await?;
    state.mail.wake();
    Ok(Json(json!({ "delete_after": due })))
}

/// Takes a request to delete the caller's account back.
async fn keep_account(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let (actor, _, user_id) = person(&state, &headers).await?;
    let mut tx = state.pool.begin().await?;
    let was = sqlx::query("UPDATE users SET delete_after = NULL WHERE id = $1 AND delete_after IS NOT NULL RETURNING email")
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;
    if let Some(row) = was {
        audit_account(&mut tx, Some(actor.token_id), &actor.name, "account.keep", &row.get::<String, _>(0), json!({})).await?;
    }
    tx.commit().await?;
    Ok(Json(json!({ "delete_after": null })))
}

fn blockers(belongings: &[Belonging]) -> String {
    let all: Vec<&str> = belongings.iter().filter_map(|b| if let Parting::Blocked(why) = &b.parting { Some(why.as_str()) } else { None }).collect();
    all.join("; ")
}

/// Carries out one request that is due. If something stands in the way by now,
/// the request is dropped and the person is told why.
///
/// The person leaves every organization. One they were the only member of is
/// closed: its tokens and invitations go, while its name, invoices and audit log
/// stay, because accounts have to be kept.
async fn carry_out(state: &AppState, user_id: Uuid) -> ApiResult<String> {
    let mut tx = state.pool.begin().await?;
    let Some(row) = sqlx::query("SELECT email, name FROM users WHERE id = $1 AND delete_after <= now() FOR UPDATE").bind(user_id).fetch_optional(&mut *tx).await? else {
        return Ok("taken back".into());
    };
    let (email, name): (String, String) = (row.get("email"), row.get("name"));
    let belongings = belongings(&mut tx, user_id).await?;
    let blocked = blockers(&belongings);
    let record = "INSERT INTO audit_log (actor_name, action, target, detail, org_id) VALUES ($1, $2, $1, $3, $4)";
    if !blocked.is_empty() {
        sqlx::query("UPDATE users SET delete_after = NULL WHERE id = $1").bind(user_id).execute(&mut *tx).await?;
        for b in &belongings {
            sqlx::query(record).bind(&email).bind("account.delete-dropped").bind(json!({ "why": blocked })).bind(b.org).execute(&mut *tx).await?;
        }
        state.mail.queue(&mut tx, &email, Message::account_not_deleted(&name, &blocked, &state.mail.link("/#/account"))).await?;
        tx.commit().await?;
        return Ok(format!("not deleted: {blocked}"));
    }
    for b in &belongings {
        let closed = matches!(b.parting, Parting::Close);
        sqlx::query(record)
            .bind(&email)
            .bind("account.delete")
            .bind(json!({ "role": b.role, "organization_closed": closed }))
            .bind(b.org)
            .execute(&mut *tx)
            .await?;
        if closed {
            // Nobody is left to answer for what a token or an invitation would do.
            sqlx::query("DELETE FROM tokens WHERE org_id = $1").bind(b.org).execute(&mut *tx).await?;
            sqlx::query("DELETE FROM links WHERE org_id = $1").bind(b.org).execute(&mut *tx).await?;
            sqlx::query("UPDATE organizations SET closed_at = now() WHERE id = $1").bind(b.org).execute(&mut *tx).await?;
        }
    }
    // Non-session API tokens stay with surviving organizations; sessions and links go with the user.
    sqlx::query("UPDATE tokens SET user_id = NULL WHERE user_id = $1 AND NOT session").bind(user_id).execute(&mut *tx).await?;
    // Memberships, sessions and links of the person go with the row.
    sqlx::query("DELETE FROM users WHERE id = $1").bind(user_id).execute(&mut *tx).await?;
    state.mail.queue(&mut tx, &email, Message::account_deleted(&name)).await?;
    tx.commit().await?;
    Ok("deleted".into())
}

/// Carries out requests to delete an account once they have waited long enough.
pub async fn run(state: AppState) {
    loop {
        match sqlx::query("SELECT id, email FROM users WHERE delete_after <= now()").fetch_all(&state.pool).await {
            Ok(due) => {
                for row in due {
                    let email: String = row.get("email");
                    match carry_out(&state, row.get("id")).await {
                        Ok(what) => eprintln!("fyrtal-control: request to delete the account of {email}: {what}"),
                        Err(e) => eprintln!("fyrtal-control: cannot delete the account of {email}: {}", e.message()),
                    }
                    state.mail.wake();
                }
            }
            Err(e) => eprintln!("fyrtal-control: cannot read requests to delete accounts: {e}"),
        }
        tokio::time::sleep(Duration::from_secs(20)).await;
    }
}

// ---------- second factor ----------

/// Recovery codes handed out when a second factor is switched on.
const RECOVERY_CODES: usize = 8;

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Fresh random bytes, from the same source as keys.
fn random_bytes(n: usize) -> ApiResult<Vec<u8>> {
    let hex = fyrtal_seal::Key::generate().map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "no randomness available"))?.to_hex();
    Ok((0..n.min(hex.len() / 2)).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap_or(0)).collect())
}

/// A recovery code as it is compared: letters and digits only, in lower case, so it may be typed with or without the dash.
fn plain_code(code: &str) -> String {
    code.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_lowercase()).collect()
}

fn totp_context(user_id: Uuid) -> String {
    format!("totp:{user_id}")
}

fn open_totp_secret(master: &fyrtal_seal::Key, user_id: Uuid, sealed: &str) -> ApiResult<Vec<u8>> {
    master
        .open(sealed, &totp_context(user_id))
        .or_else(|_| master.open(sealed, "totp"))
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "the second factor cannot be read"))
}

/// Whether `code` is what the person's app shows now, or one of their recovery codes. Either works once.
async fn second_factor_passes_tx(tx: &mut Transaction<'_, Postgres>, state: &AppState, user_id: Uuid, code: &str) -> ApiResult<bool> {
    let row = sqlx::query("SELECT totp_secret, totp_last_step FROM users WHERE id = $1 AND totp_enabled_at IS NOT NULL FOR UPDATE")
        .bind(user_id)
        .fetch_optional(&mut **tx)
        .await?;
    let Some(row) = row else { return Ok(false) };
    let sealed: String = row.get("totp_secret");
    let secret = open_totp_secret(&state.master, user_id, &sealed)?;
    let digits: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    let passed = match crate::totp::step_of(&secret, &digits, now_secs(), row.get::<i64, _>("totp_last_step") as u64) {
        Some(step) => {
            sqlx::query("UPDATE users SET totp_last_step = $2 WHERE id = $1").bind(user_id).bind(step as i64).execute(&mut **tx).await?;
            true
        }
        None => {
            sqlx::query("DELETE FROM recovery_codes WHERE user_id = $1 AND hash = $2")
                .bind(user_id)
                .bind(db::hash_token(&plain_code(code)))
                .execute(&mut **tx)
                .await?
                .rows_affected()
                > 0
        }
    };
    Ok(passed)
}

async fn second_factor_passes(state: &AppState, user_id: Uuid, code: &str) -> ApiResult<bool> {
    let mut tx = state.pool.begin().await?;
    let passed = second_factor_passes_tx(&mut tx, state, user_id, code).await?;
    tx.commit().await?;
    Ok(passed)
}

#[derive(Deserialize)]
struct NoticesBody {
    on: bool,
}

/// Whether the caller is told by email when something goes wrong in their organizations.
async fn set_notices(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<NoticesBody>) -> ApiResult<Json<Value>> {
    let (_, _, user_id) = person(&state, &headers).await?;
    sqlx::query("UPDATE users SET notices = $2 WHERE id = $1").bind(user_id).bind(body.on).execute(&state.pool).await?;
    Ok(Json(json!({ "notices": body.on })))
}

#[derive(Deserialize)]
struct PasswordOnly {
    password: String,
}

/// Begins switching a second factor on: makes the secret and shows it, as text and as a QR code.
/// Nothing changes at sign-in until a code made with it has been given back.
async fn second_factor_start(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<PasswordOnly>) -> ApiResult<Json<Value>> {
    let (actor, _, user_id) = person(&state, &headers).await?;
    if state.accounts.locked(&actor.name) {
        return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS, "too many wrong passwords for this address; try again in a few minutes"));
    }
    let row = sqlx::query("SELECT password, totp_enabled_at IS NOT NULL AS enabled FROM users WHERE id = $1").bind(user_id).fetch_one(&state.pool).await?;
    if !password_matches(body.password, row.get("password")).await {
        state.accounts.failed(&actor.name);
        return Err(ApiError::new(StatusCode::FORBIDDEN, "the password is not right"));
    }
    state.accounts.succeeded(&actor.name);
    if row.get::<bool, _>("enabled") {
        return Err(ApiError::new(StatusCode::CONFLICT, "a second factor is already switched on; switch it off first to set up another"));
    }
    let secret = random_bytes(20)?;
    let sealed = state
        .master
        .seal(&secret, &totp_context(user_id))
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "the second factor cannot be stored"))?;
    sqlx::query("UPDATE users SET totp_secret = $2, totp_last_step = 0 WHERE id = $1").bind(user_id).bind(sealed).execute(&state.pool).await?;
    let uri = crate::totp::uri("Fyrtal", &actor.name, &secret);
    Ok(Json(json!({ "secret": crate::totp::base32(&secret), "uri": uri, "qr": crate::totp::qr(&uri) })))
}

#[derive(Deserialize)]
struct CodeOnly {
    code: String,
}

/// Switches the second factor on, once a code shows that the app has the secret.
/// Answers with the recovery codes, which are shown this once.
async fn second_factor_confirm(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<CodeOnly>) -> ApiResult<Json<Value>> {
    let (actor, _, user_id) = person(&state, &headers).await?;
    if state.accounts.locked(&actor.name) {
        return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS, "too many wrong codes for this address; try again in a few minutes"));
    }
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query("SELECT name, totp_secret, totp_enabled_at IS NOT NULL AS enabled FROM users WHERE id = $1 FOR UPDATE").bind(user_id).fetch_one(&mut *tx).await?;
    let sealed = row.get::<Option<String>, _>("totp_secret").filter(|_| !row.get::<bool, _>("enabled"));
    let Some(sealed) = sealed else {
        return Err(ApiError::new(StatusCode::CONFLICT, "there is no second factor waiting to be confirmed; start again"));
    };
    let secret = open_totp_secret(&state.master, user_id, &sealed)?;
    let digits: String = body.code.chars().filter(|c| !c.is_whitespace()).collect();
    let Some(step) = crate::totp::step_of(&secret, &digits, now_secs(), 0) else {
        state.accounts.failed(&actor.name);
        return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "that code is not right; check that the app shows this account and that the device's clock is right"));
    };
    state.accounts.succeeded(&actor.name);
    sqlx::query("UPDATE users SET totp_enabled_at = now(), totp_last_step = $2 WHERE id = $1").bind(user_id).bind(step as i64).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = $1").bind(user_id).execute(&mut *tx).await?;
    let mut codes = Vec::new();
    for _ in 0..RECOVERY_CODES {
        let hex: String = random_bytes(5)?.iter().map(|b| format!("{b:02x}")).collect();
        sqlx::query("INSERT INTO recovery_codes (user_id, hash) VALUES ($1, $2)").bind(user_id).bind(db::hash_token(&hex)).execute(&mut *tx).await?;
        codes.push(format!("{}-{}", &hex[..5], &hex[5..]));
    }
    // Whoever else was signed in as this person signed in without it.
    sqlx::query("DELETE FROM tokens WHERE user_id = $1 AND session AND id <> $2").bind(user_id).bind(actor.token_id).execute(&mut *tx).await?;
    audit_account(&mut tx, Some(actor.token_id), &actor.name, "account.second-factor-on", &actor.name, json!({})).await?;
    state.mail.queue(&mut tx, &actor.name, Message::second_factor(&row.get::<String, _>("name"), true)).await?;
    tx.commit().await?;
    state.mail.wake();
    Ok(Json(json!({ "second_factor": true, "recovery_codes": codes })))
}

#[derive(Deserialize)]
struct SecondFactorOff {
    password: String,
    code: String,
}

async fn clear_second_factor(tx: &mut Transaction<'_, Postgres>, user_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE users SET totp_secret = NULL, totp_enabled_at = NULL, totp_last_step = 0 WHERE id = $1").bind(user_id).execute(&mut **tx).await?;
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = $1").bind(user_id).execute(&mut **tx).await?;
    Ok(())
}

/// Switches the second factor off. Needs the password and a code, so a session left open is not enough.
async fn second_factor_off(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<SecondFactorOff>) -> ApiResult<Json<Value>> {
    let (actor, _, user_id) = person(&state, &headers).await?;
    if state.accounts.locked(&actor.name) {
        return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS, "too many wrong attempts for this address; try again in a few minutes"));
    }
    let row = sqlx::query("SELECT name, password FROM users WHERE id = $1").bind(user_id).fetch_one(&state.pool).await?;
    if !password_matches(body.password, row.get("password")).await {
        state.accounts.failed(&actor.name);
        return Err(ApiError::new(StatusCode::FORBIDDEN, "the password is not right"));
    }
    let mut tx = state.pool.begin().await?;
    if !second_factor_passes_tx(&mut tx, &state, user_id, body.code.trim()).await? {
        state.accounts.failed(&actor.name);
        return Err(ApiError::new(StatusCode::FORBIDDEN, "that code is not right"));
    }
    state.accounts.succeeded(&actor.name);
    clear_second_factor(&mut tx, user_id).await?;
    audit_account(&mut tx, Some(actor.token_id), &actor.name, "account.second-factor-off", &actor.name, json!({})).await?;
    state.mail.queue(&mut tx, &actor.name, Message::second_factor(&row.get::<String, _>("name"), false)).await?;
    tx.commit().await?;
    state.mail.wake();
    Ok(Json(json!({ "second_factor": false })))
}

/// For someone who lost their device and their recovery codes: an operator switches the second factor off.
async fn operator_clear_second_factor(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<EmailBody>) -> ApiResult<Json<Value>> {
    let actor = operator(&state, &headers).await?;
    let email = body.email.trim().to_lowercase();
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query("SELECT id, name FROM users WHERE email = $1 AND totp_enabled_at IS NOT NULL")
        .bind(&email)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no account with that address has a second factor"))?;
    clear_second_factor(&mut tx, row.get("id")).await?;
    // Sessions end too: whoever asked may not be who holds them.
    sqlx::query("DELETE FROM tokens WHERE user_id = $1 AND session").bind(row.get::<Uuid, _>("id")).execute(&mut *tx).await?;
    db::audit(&mut tx, Some(actor.token_id), &actor.name, "account.second-factor-cleared", &email, json!({})).await?;
    state.mail.queue(&mut tx, &email, Message::second_factor(&row.get::<String, _>("name"), false)).await?;
    tx.commit().await?;
    state.mail.wake();
    Ok(Json(json!({ "email": email, "second_factor": false })))
}

/// What a link is for, shown before it is used.
async fn show_link(State(state): State<AppState>, Path(token): Path<String>) -> ApiResult<Json<Value>> {
    let mut tx = state.pool.begin().await?;
    for purpose in ["invite", "reset"] {
        if let Ok(row) = link(&mut tx, &token, purpose).await {
            return Ok(Json(json!({
                "purpose": purpose,
                "organization": row.get::<Option<String>, _>("org_name"),
                "role": row.get::<Option<String>, _>("role"),
                "email": row.get::<Option<String>, _>("email"),
            })));
        }
    }
    Err(ApiError::new(StatusCode::NOT_FOUND, "this link is not valid any more; ask for a new one"))
}

#[derive(Deserialize)]
struct LinkBody {
    link: String,
    #[serde(default)]
    password: String,
}

/// Someone who has an account already takes up an invitation.
async fn accept(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<LinkBody>) -> ApiResult<Json<Value>> {
    let (actor, _, user_id) = person(&state, &headers).await?;
    let mut tx = state.pool.begin().await?;
    let invite = link(&mut tx, &body.link, "invite").await?;
    let (org, org_name, role): (Uuid, String, String) = (invite.get("org_id"), invite.get("org_name"), invite.get("role"));
    let joined = sqlx::query("INSERT INTO memberships (user_id, org_id, role) VALUES ($1, $2, $3) ON CONFLICT (user_id, org_id) DO NOTHING")
        .bind(user_id)
        .bind(org)
        .bind(&role)
        .execute(&mut *tx)
        .await?;
    if joined.rows_affected() == 0 {
        return Err(ApiError::new(StatusCode::CONFLICT, format!("you already belong to {org_name}")));
    }
    sqlx::query("DELETE FROM links WHERE id = $1").bind(invite.get::<Uuid, _>("id")).execute(&mut *tx).await?;
    sqlx::query("UPDATE tokens SET org_id = $2 WHERE id = $1").bind(actor.token_id).bind(org).execute(&mut *tx).await?;
    db::audit(&mut tx, Some(actor.token_id), &actor.name, "member.join", &org_name, json!({ "role": role })).await?;
    tx.commit().await?;
    Ok(Json(json!({ "organization": org_name })))
}

/// Sets a new password through a reset link, and signs every session of that person out.
async fn reset(State(state): State<AppState>, Json(body): Json<LinkBody>) -> ApiResult<Json<Value>> {
    check_password(&body.password)?;
    let new = hash_password(body.password).await?;
    let mut tx = state.pool.begin().await?;
    let row = link(&mut tx, &body.link, "reset").await?;
    let user_id: Uuid = row.get("user_id");
    let link_org: Option<Uuid> = row.get("org_id");
    let created_by: String = row.get("created_by");
    let org_operator: bool = row.get("org_operator");
    // Re-check single-organization ownership at redemption time for owner-issued reset links,
    // so an owner cannot reset the password of someone who joined another org afterwards.
    if let Some(org) = link_org.filter(|_| created_by != "forgot" && !org_operator) {
        let elsewhere: i64 = sqlx::query("SELECT count(*) FROM memberships WHERE user_id = $1 AND org_id <> $2")
            .bind(user_id)
            .bind(org)
            .fetch_one(&mut *tx)
            .await?
            .get(0);
        if elsewhere > 0 {
            sqlx::query("DELETE FROM links WHERE id = $1").bind(row.get::<Uuid, _>("id")).execute(&mut *tx).await?;
            tx.commit().await?;
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "this account also belongs to another organization; use forgot-password or ask an operator",
            ));
        }
    }
    let email: Option<String> = row.get("email");
    sqlx::query("UPDATE users SET password = $2 WHERE id = $1").bind(user_id).bind(new).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM tokens WHERE user_id = $1 AND session").bind(user_id).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM links WHERE id = $1").bind(row.get::<Uuid, _>("id")).execute(&mut *tx).await?;
    audit_account(&mut tx, None, email.as_deref().unwrap_or(""), "member.password-reset", email.as_deref().unwrap_or(""), json!({ "issued_by": created_by })).await?;
    tx.commit().await?;
    Ok(Json(json!({ "email": email })))
}

// ---------- members ----------

async fn members(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, READ).await?;
    let members: Vec<Value> = sqlx::query(
        "SELECT u.id, u.email, u.name, m.role, m.environments, extract(epoch FROM m.created_at)::double precision AS since
         FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.org_id = $1 ORDER BY m.created_at",
    )
    .bind(org)
    .fetch_all(&state.pool)
    .await?
    .iter()
    .map(|r| {
        json!({
            "id": r.get::<Uuid, _>("id"), "email": r.get::<String, _>("email"), "name": r.get::<String, _>("name"),
            "role": r.get::<String, _>("role"), "since": r.get::<f64, _>("since"),
            "environments": r.get::<Value, _>("environments"),
            "you": actor.user_id == Some(r.get::<Uuid, _>("id")),
        })
    })
    .collect();
    Ok(Json(json!({ "organization": actor.org_name, "members": members })))
}

/// Refuses a change that would leave the organization without an owner.
async fn keep_an_owner(tx: &mut Transaction<'_, Postgres>, org: Uuid, without: Uuid) -> ApiResult<()> {
    let others: i64 = sqlx::query("SELECT count(*) FROM memberships WHERE org_id = $1 AND role = 'owner' AND user_id <> $2")
        .bind(org)
        .bind(without)
        .fetch_one(&mut **tx)
        .await?
        .get(0);
    if others == 0 {
        return Err(ApiError::new(StatusCode::CONFLICT, "an organization needs at least one owner; make someone else an owner first"));
    }
    Ok(())
}

async fn member_email(tx: &mut Transaction<'_, Postgres>, org: Uuid, member: Uuid) -> ApiResult<(String, String)> {
    // Locked, so two changes to the same organization's owners cannot both pass the check above.
    sqlx::query("SELECT 1 FROM memberships WHERE org_id = $1 FOR UPDATE").bind(org).fetch_all(&mut **tx).await?;
    let row = sqlx::query("SELECT u.email, m.role FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.org_id = $1 AND m.user_id = $2")
        .bind(org)
        .bind(member)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such member"))?;
    Ok((row.get("email"), row.get("role")))
}

#[derive(Deserialize)]
struct RoleBody {
    role: String,
}

async fn set_role(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(member): Path<Uuid>,
    Json(body): Json<RoleBody>,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, OWNER).await?;
    rank(&body.role).ok_or_else(|| bad("a role is viewer, developer or owner"))?;
    let mut tx = state.pool.begin().await?;
    let (email, was) = member_email(&mut tx, org, member).await?;
    if was == "owner" && body.role != "owner" {
        keep_an_owner(&mut tx, org, member).await?;
    }
    sqlx::query("UPDATE memberships SET role = $3 WHERE org_id = $1 AND user_id = $2")
        .bind(org)
        .bind(member)
        .bind(&body.role)
        .execute(&mut *tx)
        .await?;
    db::audit(&mut tx, Some(actor.token_id), &actor.name, "member.role", &email, json!({ "from": was, "to": body.role })).await?;
    tx.commit().await?;
    Ok(Json(json!({ "email": email, "role": body.role })))
}

/// Removes a member. Owners remove anyone; anyone may leave.
async fn remove_member(State(state): State<AppState>, headers: HeaderMap, Path(member): Path<Uuid>) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, READ).await?;
    if actor.role != "owner" && actor.user_id != Some(member) {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "only an owner removes other members"));
    }
    let mut tx = state.pool.begin().await?;
    let (email, was) = member_email(&mut tx, org, member).await?;
    if was == "owner" {
        keep_an_owner(&mut tx, org, member).await?;
    }
    sqlx::query("DELETE FROM memberships WHERE org_id = $1 AND user_id = $2").bind(org).bind(member).execute(&mut *tx).await?;
    db::audit(&mut tx, Some(actor.token_id), &actor.name, "member.remove", &email, json!({ "role": was })).await?;
    // Their sessions here end; API tokens they made stay, as the organization's, until an owner revokes them.
    sqlx::query("DELETE FROM tokens WHERE org_id = $1 AND user_id = $2 AND session").bind(org).bind(member).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(json!({ "removed": email })))
}

/// What a new link is for and who made it.
struct NewLink<'a> {
    purpose: &'a str,
    org: Option<Uuid>,
    role: Option<&'a str>,
    user_id: Option<Uuid>,
    note: &'a str,
    by: &'a str,
    hours: i64,
}

async fn new_link(tx: &mut Transaction<'_, Postgres>, new: NewLink<'_>) -> ApiResult<(Uuid, String)> {
    let token = new_secret(match new.purpose {
        "invite" => "fyi",
        "verify" => "fyv",
        _ => "fyr",
    })?;
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO links (id, hash, purpose, org_id, role, user_id, note, created_by, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now() + make_interval(hours => $9))",
    )
    .bind(id)
    .bind(db::hash_token(&token))
    .bind(new.purpose)
    .bind(new.org)
    .bind(new.role)
    .bind(new.user_id)
    .bind(new.note)
    .bind(new.by)
    .bind(new.hours as i32)
    .execute(&mut **tx)
    .await?;
    Ok((id, token))
}

/// A link with which the member sets a new password. An owner may make one
/// only for someone who belongs to no other organization: a new password opens
/// every organization the person is in, and those are not this owner's to open.
async fn reset_link(State(state): State<AppState>, headers: HeaderMap, Path(member): Path<Uuid>) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, OWNER).await?;
    let mut tx = state.pool.begin().await?;
    let (email, _) = member_email(&mut tx, org, member).await?;
    let elsewhere: i64 = sqlx::query("SELECT count(*) FROM memberships WHERE user_id = $1 AND org_id <> $2")
        .bind(member)
        .bind(org)
        .fetch_one(&mut *tx)
        .await?
        .get(0);
    if elsewhere > 0 && !actor.operator {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!("{email} also belongs to another organization, so only the installation's operators can reset this password"),
        ));
    }
    let (_, token) = new_link(&mut tx, NewLink { purpose: "reset", org: Some(org), role: None, user_id: Some(member), note: &email, by: &actor.name, hours: RESET_HOURS }).await?;
    db::audit(&mut tx, Some(actor.token_id), &actor.name, "member.reset-link", &email, json!({})).await?;
    let emailed = if state.mail.enabled() && !mailed_enough(&mut tx, &email).await? {
        state.mail.queue(&mut tx, &email, Message::reset(&state.mail.link(&format!("/#/reset/{token}")), RESET_HOURS)).await?;
        true
    } else {
        false
    };
    tx.commit().await?;
    if emailed {
        state.mail.wake();
    }
    Ok(Json(json!({ "email": email, "link": token, "path": format!("/#/reset/{token}"), "expires_in_hours": RESET_HOURS, "emailed": emailed })))
}

// ---------- invitations ----------

#[derive(Deserialize)]
struct InviteBody {
    role: String,
    /// Who it is for; shown in the list, not checked against who uses it.
    #[serde(default)]
    note: String,
    /// Where to send the link, on an installation that sends email.
    #[serde(default)]
    email: String,
}

async fn invite(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<InviteBody>) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, OWNER).await?;
    rank(&body.role).ok_or_else(|| bad("a role is viewer, developer or owner"))?;
    let to = match body.email.trim() {
        "" => None,
        given => Some(valid_email(given).ok_or_else(|| bad("that is not an email address"))?),
    };
    // Without a note, the address says who the invitation is for.
    let note: String = match (body.note.trim(), &to) {
        ("", Some(address)) => address.clone(),
        (note, _) => note.chars().take(120).collect(),
    };
    let mut tx = state.pool.begin().await?;
    let (id, token) = new_link(&mut tx, NewLink { purpose: "invite", org: Some(org), role: Some(&body.role), user_id: None, note: &note, by: &actor.name, hours: INVITE_DAYS * 24 }).await?;
    db::audit(&mut tx, Some(actor.token_id), &actor.name, "member.invite", &note, json!({ "role": body.role })).await?;
    let emailed = match &to {
        Some(address) if state.mail.enabled() => {
            if mailed_enough(&mut tx, address).await? {
                return Err(ApiError::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    format!("{address} was written to several times this hour; wait before mailing again"),
                ));
            }
            let message = Message::invite(&actor.org_name, &actor.name, &body.role, &state.mail.link(&format!("/#/join/{token}")), INVITE_DAYS);
            state.mail.queue(&mut tx, address, message).await?;
            true
        }
        _ => false,
    };
    tx.commit().await?;
    state.mail.wake();
    // The link is shown once; only its hash is kept.
    Ok(Json(json!({ "id": id, "link": token, "path": format!("/#/join/{token}"), "role": body.role, "expires_in_days": INVITE_DAYS, "emailed": emailed })))
}

async fn invites(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let (_, org) = user(&state, &headers, OWNER).await?;
    let invites: Vec<Value> = sqlx::query(
        "SELECT id, role, note, created_by, extract(epoch FROM expires_at)::double precision AS expires
         FROM links WHERE org_id = $1 AND purpose = 'invite' AND expires_at > now() ORDER BY created_at DESC",
    )
    .bind(org)
    .fetch_all(&state.pool)
    .await?
    .iter()
    .map(|r| {
        json!({
            "id": r.get::<Uuid, _>("id"), "role": r.get::<String, _>("role"), "note": r.get::<String, _>("note"),
            "created_by": r.get::<String, _>("created_by"), "expires": r.get::<f64, _>("expires"),
        })
    })
    .collect();
    Ok(Json(json!({ "invites": invites })))
}

async fn withdraw_invite(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    let (_, org) = user(&state, &headers, OWNER).await?;
    let gone = sqlx::query("DELETE FROM links WHERE id = $1 AND org_id = $2 AND purpose = 'invite'")
        .bind(id)
        .bind(org)
        .execute(&state.pool)
        .await?;
    Ok(Json(json!({ "withdrawn": gone.rows_affected() > 0 })))
}

// ---------- organizations ----------

const USAGE: &str = "
    SELECT o.name, o.operator, o.cpu_quota, o.memory_quota_mb, o.volume_quota_mb, o.suspended, o.closed_at IS NOT NULL AS closed,
           COALESCE((SELECT sum(cents) FROM credits c WHERE c.org_id = o.id), 0)::bigint AS credit_cents,
           COALESCE((SELECT sum(total_cents) FROM invoices i WHERE i.org_id = o.id AND i.state = 'open'), 0)::bigint AS unpaid_cents,
           extract(epoch FROM o.created_at)::double precision AS created,
           (SELECT count(*) FROM memberships m WHERE m.org_id = o.id) AS members,
           (SELECT count(*) FROM projects p WHERE p.org_id = o.id) AS projects,
           COALESCE((SELECT sum(cpu) FROM projects p WHERE p.org_id = o.id), 0)::double precision AS cpu,
           COALESCE((SELECT sum(memory_mb) FROM projects p WHERE p.org_id = o.id), 0)::bigint AS memory_mb,
           COALESCE((SELECT sum(volume_mb) FROM projects p WHERE p.org_id = o.id), 0)::bigint AS volume_mb
    FROM organizations o";

fn usage_json(r: &sqlx::postgres::PgRow) -> Value {
    json!({
        "name": r.get::<String, _>("name"), "operator": r.get::<bool, _>("operator"), "created": r.get::<f64, _>("created"),
        "members": r.get::<i64, _>("members"), "projects": r.get::<i64, _>("projects"),
        "suspended": r.get::<bool, _>("suspended"), "closed": r.get::<bool, _>("closed"),
        "credit": r.get::<i64, _>("credit_cents") as f64 / 100.0, "unpaid": r.get::<i64, _>("unpaid_cents") as f64 / 100.0,
        "reserved": { "cpu": r.get::<f64, _>("cpu"), "memory_mb": r.get::<i64, _>("memory_mb"), "volume_mb": r.get::<i64, _>("volume_mb") },
        "limit": {
            "cpu": r.get::<Option<f64>, _>("cpu_quota"), "memory_mb": r.get::<Option<i64>, _>("memory_quota_mb"),
            "volume_mb": r.get::<Option<i64>, _>("volume_quota_mb"),
        },
    })
}

/// The caller's own organization: what it reserves and what it may.
async fn organization(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let (_, org) = user(&state, &headers, READ).await?;
    let row = sqlx::query(sqlx::AssertSqlSafe(format!("{USAGE} WHERE o.id = $1"))).bind(org).fetch_one(&state.pool).await?;
    Ok(Json(usage_json(&row)))
}

/// Every organization of the installation, for its operators.
async fn organizations(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    operator(&state, &headers).await?;
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!("{USAGE} ORDER BY o.created_at"))).fetch_all(&state.pool).await?;
    Ok(Json(json!({ "organizations": rows.iter().map(usage_json).collect::<Vec<_>>() })))
}

#[derive(Deserialize)]
struct QuotaBody {
    cpu: Option<f64>,
    memory_mb: Option<i64>,
    volume_mb: Option<i64>,
}

/// Sets what an organization may reserve; a missing figure is no limit.
async fn set_quota(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<QuotaBody>,
) -> ApiResult<Json<Value>> {
    let actor = operator(&state, &headers).await?;
    if body.cpu.is_some_and(|v| !(0.0..=100_000.0).contains(&v)) || body.memory_mb.is_some_and(|v| v < 0) || body.volume_mb.is_some_and(|v| v < 0) {
        return Err(bad("a limit is a number that is not negative, or nothing for no limit"));
    }
    let mut tx = state.pool.begin().await?;
    let changed = sqlx::query("UPDATE organizations SET cpu_quota = $2, memory_quota_mb = $3, volume_quota_mb = $4 WHERE name = $1")
        .bind(&name)
        .bind(body.cpu)
        .bind(body.memory_mb)
        .bind(body.volume_mb)
        .execute(&mut *tx)
        .await?;
    if changed.rows_affected() == 0 {
        return Err(ApiError::new(StatusCode::NOT_FOUND, format!("no organization named {name:?}")));
    }
    db::audit(
        &mut tx,
        Some(actor.token_id),
        &actor.name,
        "organization.limit",
        &name,
        json!({ "cpu": body.cpu, "memory_mb": body.memory_mb, "volume_mb": body.volume_mb }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "organization": name })))
}

#[derive(Deserialize)]
struct EmailBody {
    email: String,
}

/// An operator's way to let anyone back in: a reset link for any account.
async fn operator_reset(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<EmailBody>) -> ApiResult<Json<Value>> {
    let actor = operator(&state, &headers).await?;
    let email = body.email.trim().to_lowercase();
    let mut tx = state.pool.begin().await?;
    let user_id: Uuid = sqlx::query("SELECT id FROM users WHERE email = $1")
        .bind(&email)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no account with this address"))?
        .get(0);
    let (_, token) = new_link(&mut tx, NewLink { purpose: "reset", org: None, role: None, user_id: Some(user_id), note: &email, by: &actor.name, hours: RESET_HOURS }).await?;
    db::audit(&mut tx, Some(actor.token_id), &actor.name, "member.reset-link", &email, json!({ "by": "operator" })).await?;
    state.mail.queue(&mut tx, &email, Message::reset(&state.mail.link(&format!("/#/reset/{token}")), RESET_HOURS)).await?;
    tx.commit().await?;
    state.mail.wake();
    Ok(Json(json!({ "email": email, "link": token, "path": format!("/#/reset/{token}"), "expires_in_hours": RESET_HOURS, "emailed": state.mail.enabled() })))
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/auth/config", get(config))
        .route("/v1/auth/signup", post(signup))
        .route("/v1/auth/signin", post(signin))
        .route("/v1/auth/signout", post(signout))
        .route("/v1/auth/switch", post(switch))
        .route("/v1/auth/password", post(change_password))
        .route("/v1/account", get(account))
        .route("/v1/account/delete", post(request_delete))
        .route("/v1/account/keep", post(keep_account))
        .route("/v1/account/notices", put(set_notices))
        .route("/v1/account/second-factor/start", post(second_factor_start))
        .route("/v1/account/second-factor/confirm", post(second_factor_confirm))
        .route("/v1/account/second-factor/off", post(second_factor_off))
        .route("/v1/users/second-factor/clear", post(operator_clear_second_factor))
        .route("/v1/auth/links/{token}", get(show_link))
        .route("/v1/auth/accept", post(accept))
        .route("/v1/auth/reset", post(reset))
        .route("/v1/auth/forgot", post(forgot))
        .route("/v1/auth/verify", post(verify))
        .route("/v1/auth/verify/again", post(verify_again))
        .route("/v1/members", get(members))
        .route("/v1/members/{member}", put(set_role).delete(remove_member))
        .route("/v1/members/{member}/reset", post(reset_link))
        .route("/v1/invites", get(invites).post(invite))
        .route("/v1/invites/{id}", delete(withdraw_invite))
        .route("/v1/organization", get(organization))
        .route("/v1/organizations", get(organizations).post(new_org))
        .route("/v1/organizations/{name}/limit", put(set_quota))
        .route("/v1/users/reset", post(operator_reset))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_addresses_are_checked_and_lower_cased() {
        assert_eq!(valid_email(" Ada@Example.COM ").as_deref(), Some("ada@example.com"));
        for wrong in ["", "ada", "ada@", "@example.com", "ada@example", "a da@example.com", "ada@@example.com", "ada@.com", "ada@example."] {
            assert!(valid_email(wrong).is_none(), "{wrong:?} was accepted");
        }
    }

    #[test]
    fn organization_names_fit_in_a_hostname() {
        assert!(valid_org_name("acme").is_ok());
        assert!(valid_org_name("acme-2").is_ok());
        for wrong in ["ab", "Acme", "acme_co", "-acme", "acme-", "a.b.c", "default", "console", &"a".repeat(31)] {
            assert!(valid_org_name(wrong).is_err(), "{wrong:?} was accepted");
        }
    }

    #[test]
    fn roles_are_ordered() {
        assert!(rank("viewer") < rank("developer") && rank("developer") < rank("owner"));
        assert_eq!(rank("admin"), None);
    }

    #[tokio::test]
    async fn a_password_matches_only_itself() {
        let hash = hash_password("correct horse battery".into()).await.ok().unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(password_matches("correct horse battery".into(), hash.clone()).await);
        assert!(!password_matches("correct horse batterz".into(), hash).await);
        assert!(!password_matches("anything".into(), "not a hash".into()).await);
    }

    #[test]
    fn wrong_passwords_pause_sign_in_for_that_address_only() {
        let accounts = Accounts::new(Signup::Open, Quota { cpu: 1.0, memory_mb: 1, volume_mb: 1 });
        for _ in 0..MAX_FAILURES - 1 {
            accounts.failed("ada@example.com");
        }
        assert!(!accounts.locked("ada@example.com"));
        accounts.failed("ada@example.com");
        assert!(accounts.locked("ada@example.com"));
        assert!(!accounts.locked("bob@example.com"));
        accounts.succeeded("ada@example.com");
        assert!(!accounts.locked("ada@example.com"));
    }

    #[test]
    fn short_passwords_are_refused() {
        assert!(check_password("123456789").is_err());
        assert!(check_password("1234567890").is_ok());
    }
}
