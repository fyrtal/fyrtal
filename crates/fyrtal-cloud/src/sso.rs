//! Signing in through Google, Microsoft Entra ID or GitHub.
//!
//! The operator registers the console with each provider it wants and gives
//! the control plane the client's id and secret. The console then offers a
//! button per provider. Google and Microsoft speak OpenID Connect; GitHub
//! speaks OAuth and is asked for the person's addresses.
//!
//! - **The provider vouches for an address.** Only an address the provider
//!   says is verified counts. It finds the person's account, and the provider's
//!   own id for the person is remembered, so a later change of address at the
//!   provider still finds the same account.
//! - **The token comes straight from the provider,** over TLS, in exchange for
//!   a code that was bound to this browser (a cookie holding the `state`), with
//!   PKCE. That is what OpenID Connect allows in place of checking the ID token's
//!   signature; its issuer, audience, expiry and nonce are still checked.
//! - **An organization can claim its domains.** Someone whose verified address
//!   is in a claimed domain joins the organization on signing in, with the
//!   role the owners chose (viewer or developer), and an account is made for
//!   them if they have none. A domain is claimed by an owner whose own address
//!   is in it, and by one organization only.
//! - **An organization can require it.** Then its members' sessions opened with
//!   a password do not count in it; API tokens still do.
//!
//! The provider's own second factor stands in for Fyrtal's: a person who signs
//! in through a provider is not asked for the code of an authenticator app.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::Row;

use crate::api::{user, ApiError, ApiResult, AppState, OWNER};

/// How long a person has at the provider before the attempt is void.
pub(crate) const ATTEMPT_MINUTES: i32 = 10;
pub(crate) const STATE_COOKIE: &str = "fyrtal_sso";

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    Google,
    Microsoft,
    GitHub,
}

#[derive(Clone)]
pub struct Provider {
    pub kind: Kind,
    pub client_id: String,
    pub client_secret: String,
    /// For Microsoft: a tenant's id, or `organizations` for work accounts of any tenant.
    pub tenant: String,
}

impl Provider {
    pub fn name(&self) -> &'static str {
        match self.kind {
            Kind::Google => "google",
            Kind::Microsoft => "microsoft",
            Kind::GitHub => "github",
        }
    }

    fn title(&self) -> &'static str {
        match self.kind {
            Kind::Google => "Google",
            Kind::Microsoft => "Microsoft",
            Kind::GitHub => "GitHub",
        }
    }

    fn authorize_url(&self) -> String {
        match self.kind {
            Kind::Google => "https://accounts.google.com/o/oauth2/v2/auth".into(),
            Kind::Microsoft => format!("https://login.microsoftonline.com/{}/oauth2/v2.0/authorize", self.tenant),
            Kind::GitHub => "https://github.com/login/oauth/authorize".into(),
        }
    }

    fn token_url(&self) -> String {
        match self.kind {
            Kind::Google => "https://oauth2.googleapis.com/token".into(),
            Kind::Microsoft => format!("https://login.microsoftonline.com/{}/oauth2/v2.0/token", self.tenant),
            Kind::GitHub => "https://github.com/login/oauth/access_token".into(),
        }
    }

    fn scope(&self) -> &'static str {
        match self.kind {
            Kind::GitHub => "read:user user:email",
            _ => "openid email profile",
        }
    }

    /// Whether the tenant is one named tenant, whose directory vouches for its own addresses.
    fn single_tenant(&self) -> bool {
        !matches!(self.tenant.as_str(), "common" | "organizations" | "consumers")
    }
}

/// The providers this installation offers, and where they send people back to.
#[derive(Default)]
pub struct Sso {
    pub providers: Vec<Provider>,
    /// The console's address, as people's browsers know it.
    pub console_url: String,
    pub http: reqwest::Client,
}

impl Sso {
    fn provider(&self, name: &str) -> Option<&Provider> {
        self.providers.iter().find(|p| p.name() == name)
    }

    fn redirect_uri(&self, provider: &Provider) -> String {
        format!("{}/v1/auth/sso/{}/callback", self.console_url, provider.name())
    }

    /// The providers to show on the sign-in page.
    pub fn offered(&self) -> Vec<Value> {
        self.providers.iter().map(|p| json!({ "name": p.name(), "title": p.title() })).collect()
    }
}

/// Who the provider says signed in.
#[derive(Debug, PartialEq)]
pub struct Identity {
    pub subject: String,
    pub email: String,
    pub name: String,
}

pub(crate) fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

pub(crate) fn random() -> ApiResult<String> {
    Ok(fyrtal_seal::Key::generate().map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "no randomness available"))?.to_hex())
}

pub(crate) fn encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

pub(crate) fn form(pairs: &[(&str, &str)]) -> String {
    pairs.iter().map(|(k, v)| format!("{}={}", encode(k), encode(v))).collect::<Vec<_>>().join("&")
}

pub(crate) fn challenge(verifier: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// The claims of an ID token, unchecked: the part between the dots.
fn claims_of(id_token: &str) -> Option<Value> {
    let payload = id_token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Checks an ID token's claims and reads the person from them.
pub fn check_claims(provider: &Provider, claims: &Value, nonce: &str, now: i64) -> Result<Identity, String> {
    let text = |k: &str| claims.get(k).and_then(Value::as_str).unwrap_or_default();
    let issuer = text("iss");
    let issuer_ok = match provider.kind {
        Kind::Google => matches!(issuer, "https://accounts.google.com" | "accounts.google.com"),
        Kind::Microsoft => {
            let tenant = issuer.strip_prefix("https://login.microsoftonline.com/").and_then(|r| r.strip_suffix("/v2.0")).unwrap_or_default();
            !tenant.is_empty() && (!provider.single_tenant() || tenant == provider.tenant)
        }
        Kind::GitHub => false,
    };
    if !issuer_ok {
        return Err(format!("the token was issued by {issuer:?}"));
    }
    let audience_ok = match &claims["aud"] {
        Value::String(aud) => *aud == provider.client_id,
        Value::Array(auds) => auds.iter().any(|a| a.as_str() == Some(&provider.client_id)),
        _ => false,
    };
    if !audience_ok {
        return Err("the token is meant for another application".into());
    }
    if claims["exp"].as_i64().unwrap_or(0) + 60 < now {
        return Err("the token has expired".into());
    }
    if text("nonce") != nonce || nonce.is_empty() {
        return Err("the token belongs to another sign-in".into());
    }
    let subject = text("sub");
    if subject.is_empty() {
        return Err("the token names nobody".into());
    }
    let email = match provider.kind {
        Kind::Google => {
            let verified = claims["email_verified"] == json!(true) || claims["email_verified"] == json!("true");
            if !verified {
                return Err("Google has not verified this address".into());
            }
            text("email")
        }
        Kind::Microsoft => {
            // Entra does not verify `email` in every tenant. A named tenant vouches for its
            // directory; across tenants only an address whose domain the tenant proved counts.
            let proven = claims["xms_edov"] == json!(true) || claims["xms_edov"] == json!("1") || claims["xms_edov"] == json!(1);
            if provider.single_tenant() {
                if text("email").is_empty() { text("preferred_username") } else { text("email") }
            } else if proven {
                text("email")
            } else {
                return Err("Microsoft does not vouch for this address; the operator should name one tenant or add the xms_edov claim".into());
            }
        }
        Kind::GitHub => "",
    };
    let email = crate::accounts::valid_email(email).ok_or("the provider gave no usable address")?;
    let name = [text("name"), text("given_name")].into_iter().find(|n| !n.is_empty()).unwrap_or(&email).to_string();
    Ok(Identity { subject: subject.to_string(), email, name })
}

/// Trades the code for the person's identity.
async fn identify(sso: &Sso, provider: &Provider, code: &str, verifier: &str, nonce: &str) -> Result<Identity, String> {
    let redirect = sso.redirect_uri(provider);
    let body = form(&[
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", &redirect),
        ("client_id", &provider.client_id),
        ("client_secret", &provider.client_secret),
        ("code_verifier", verifier),
    ]);
    let answer: Value = sso
        .http
        .post(provider.token_url())
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ACCEPT, "application/json")
        .body(body)
        .send()
        .await
        .map_err(|e| format!("cannot reach {}: {e}", provider.title()))?
        .json()
        .await
        .map_err(|_| format!("{} gave an answer that is not JSON", provider.title()))?;
    if let Some(error) = answer["error"].as_str() {
        return Err(format!("{} refused: {}", provider.title(), answer["error_description"].as_str().unwrap_or(error)));
    }
    if provider.kind != Kind::GitHub {
        let claims = answer["id_token"].as_str().and_then(claims_of).ok_or_else(|| format!("{} gave no ID token", provider.title()))?;
        return check_claims(provider, &claims, nonce, now_secs());
    }
    let token = answer["access_token"].as_str().ok_or("GitHub gave no access token")?;
    let get = |url: &str| {
        sso.http
            .get(url)
            .bearer_auth(token)
            .header(header::ACCEPT, "application/vnd.github+json")
            .header(header::USER_AGENT, concat!("fyrtal-control/", env!("CARGO_PKG_VERSION")))
    };
    let person: Value = get("https://api.github.com/user").send().await.map_err(|e| e.to_string())?.json().await.map_err(|e| e.to_string())?;
    let emails: Value = get("https://api.github.com/user/emails").send().await.map_err(|e| e.to_string())?.json().await.map_err(|e| e.to_string())?;
    github_identity(&person, &emails)
}

/// The person GitHub describes: their id, and their primary address if GitHub verified it.
pub fn github_identity(person: &Value, emails: &Value) -> Result<Identity, String> {
    let subject = person["id"].as_u64().map(|id| id.to_string()).ok_or("GitHub named nobody")?;
    let primary = emails
        .as_array()
        .into_iter()
        .flatten()
        .find(|e| e["primary"] == json!(true) && e["verified"] == json!(true))
        .and_then(|e| e["email"].as_str())
        .ok_or("GitHub has no verified primary address for this account")?;
    let email = crate::accounts::valid_email(primary).ok_or("GitHub gave no usable address")?;
    let name = person["name"].as_str().or(person["login"].as_str()).unwrap_or(&email).to_string();
    Ok(Identity { subject, email, name })
}

pub(crate) fn state_cookie(state: &AppState, headers: &HeaderMap, value: &str, seconds: i64) -> String {
    let host = headers.get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or_default();
    let secure = state.console_hostname.as_deref().is_some_and(|name| host.split(':').next() == Some(name));
    // Lax, not Strict: it has to come back with the provider's redirect, a navigation from another site.
    format!("{STATE_COOKIE}={value}; Path=/v1/auth; HttpOnly; SameSite=Lax; Max-Age={seconds}{}", if secure { "; Secure" } else { "" })
}

pub(crate) fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(n, _)| *n == name)
        .map(|(_, v)| v)
}

/// Leaving for the provider.
async fn start(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> ApiResult<Response> {
    let provider = state.sso.provider(&name).ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "this installation offers no such provider"))?;
    let (attempt, nonce, verifier) = (random()?, random()?, random()?);
    sqlx::query("DELETE FROM sso_attempts WHERE created_at < now() - make_interval(mins => $1)").bind(ATTEMPT_MINUTES).execute(&state.pool).await?;
    sqlx::query("INSERT INTO sso_attempts (state, provider, nonce, verifier) VALUES ($1, $2, $3, $4)")
        .bind(crate::db::hash_token(&attempt))
        .bind(provider.name())
        .bind(&nonce)
        .bind(&verifier)
        .execute(&state.pool)
        .await?;
    let redirect = state.sso.redirect_uri(provider);
    let code_challenge = challenge(&verifier);
    let mut query = vec![
        ("response_type", "code"),
        ("client_id", provider.client_id.as_str()),
        ("redirect_uri", redirect.as_str()),
        ("scope", provider.scope()),
        ("state", attempt.as_str()),
        ("code_challenge", code_challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];
    if provider.kind != Kind::GitHub {
        query.push(("nonce", &nonce));
        query.push(("prompt", "select_account"));
    }
    let to = format!("{}?{}", provider.authorize_url(), form(&query));
    Ok(([(header::SET_COOKIE, state_cookie(&state, &headers, &attempt, ATTEMPT_MINUTES as i64 * 60))], Redirect::to(&to)).into_response())
}

#[derive(Deserialize)]
struct Back {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

/// The console's sign-in page, with what went wrong.
pub(crate) fn back_to_signin(state: &AppState, headers: &HeaderMap, message: &str) -> Response {
    let to = format!("/#/signin?sso_error={}", encode(message));
    ([(header::SET_COOKIE, state_cookie(state, headers, "", 0))], Redirect::to(&to)).into_response()
}

/// Coming back from the provider.
async fn callback(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>, Query(back): Query<Back>) -> Response {
    match finish(&state, &headers, &name, back).await {
        Ok(response) => response,
        Err(message) => back_to_signin(&state, &headers, &message),
    }
}

async fn finish(state: &AppState, headers: &HeaderMap, name: &str, back: Back) -> Result<Response, String> {
    let internal = |_| "something went wrong on our side; try again".to_string();
    let provider = state.sso.provider(name).ok_or("this installation offers no such provider")?;
    if let Some(error) = back.error {
        return Err(back.error_description.unwrap_or(error));
    }
    let (code, attempt) = back.code.zip(back.state).ok_or("the provider sent nobody back")?;
    // The attempt must be this browser's own: the same value in its cookie as in the redirect.
    if !cookie_value(headers, STATE_COOKIE).is_some_and(|c| crate::api::same(c, &attempt)) {
        return Err("this sign-in was started in another browser or has expired; start again".into());
    }
    let row = sqlx::query(
        "DELETE FROM sso_attempts WHERE state = $1 AND provider = $2 AND created_at > now() - make_interval(mins => $3) RETURNING nonce, verifier",
    )
    .bind(crate::db::hash_token(&attempt))
    .bind(provider.name())
    .bind(ATTEMPT_MINUTES)
    .fetch_optional(&state.pool)
    .await
    .map_err(internal)?
    .ok_or("this sign-in has expired; start again")?;
    let identity = identify(&state.sso, provider, &code, &row.get::<String, _>("verifier"), &row.get::<String, _>("nonce")).await?;
    let (token, organization) = crate::accounts::sso_session(state, provider.name(), &identity).await.map_err(|e| e.message().to_string())?;
    let cookie = crate::accounts::session_cookie_header(state, headers, &token);
    eprintln!("fyrtal-control: {} signed in through {} into {organization}", identity.email, provider.title());
    // Appended, not inserted: inserting the second would drop the session.
    Ok((axum::response::AppendHeaders([(header::SET_COOKIE, cookie), (header::SET_COOKIE, state_cookie(state, headers, "", 0))]), Redirect::to("/#/")).into_response())
}

// ---------- an organization's settings ----------

#[derive(Deserialize)]
struct Settings {
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default = "viewer")]
    role: String,
    #[serde(default)]
    required: bool,
}

/// Mail services anyone can sign up with. Not exhaustive: the proof of a domain is still an address in it.
const PUBLIC_MAIL: &[&str] = &[
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com", "ymail.com", "icloud.com",
    "me.com", "mac.com", "aol.com", "proton.me", "protonmail.com", "pm.me", "gmx.com", "gmx.de", "gmx.net", "web.de", "mail.com",
    "yandex.com", "yandex.ru", "mail.ru", "zoho.com", "tutanota.com", "tuta.io", "fastmail.com", "hey.com", "qq.com", "163.com",
    "ukr.net", "i.ua", "t-online.de", "orange.fr", "free.fr", "laposte.net", "libero.it", "seznam.cz", "wp.pl", "o2.pl", "onet.pl",
];

pub(crate) fn viewer() -> String {
    "viewer".into()
}

fn valid_domain(d: &str) -> bool {
    d.len() <= 253
        && d.contains('.')
        && d.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
}

async fn get_settings(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let (_, org) = user(&state, &headers, OWNER).await?;
    let row = sqlx::query("SELECT sso_domains, sso_role, sso_required FROM organizations WHERE id = $1").bind(org).fetch_one(&state.pool).await?;
    Ok(Json(json!({
        "domains": row.get::<Vec<String>, _>("sso_domains"),
        "role": row.get::<String, _>("sso_role"),
        "required": row.get::<bool, _>("sso_required"),
        "providers": state.sso.offered(),
        "redirect_uri": format!("{}/v1/auth/oidc/callback", state.sso.console_url),
        "own": crate::oidc::settings_of(&state, org).await?,
    })))
}

async fn put_settings(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<Settings>) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, OWNER).await?;
    let bad = |m: String| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, m);
    if !matches!(body.role.as_str(), "viewer" | "developer") {
        return Err(bad("people who join through a provider are viewers or developers; make owners by hand".into()));
    }
    let mut domains: Vec<String> = body.domains.iter().map(|d| d.trim().trim_start_matches('@').to_ascii_lowercase()).filter(|d| !d.is_empty()).collect();
    domains.sort();
    domains.dedup();
    let own_domain = actor.name.rsplit_once('@').map(|(_, d)| d.to_ascii_lowercase()).unwrap_or_default();
    for d in &domains {
        if !valid_domain(d) {
            return Err(bad(format!("{d:?} is not a domain")));
        }
        // An address in the domain, confirmed when it signed up, is the proof the domain is the organization's.
        if *d != own_domain && !actor.operator {
            return Err(bad(format!("claim {d} from an account whose address is in it")));
        }
        // A domain anyone can have an address in is nobody's to claim.
        if PUBLIC_MAIL.contains(&d.as_str()) {
            return Err(bad(format!("{d} is a public mail service; claim your organization's own domain")));
        }
    }
    if body.required {
        let own: bool = sqlx::query("SELECT EXISTS (SELECT 1 FROM org_oidc WHERE org_id = $1)").bind(org).fetch_one(&state.pool).await?.get(0);
        if state.sso.providers.is_empty() && !own {
            return Err(bad("this installation offers no provider to require".into()));
        }
        // Whoever requires it must be inside already, or they would lock themselves out.
        let via: String = sqlx::query("SELECT via FROM tokens WHERE id = $1").bind(actor.token_id).fetch_one(&state.pool).await?.get(0);
        if via == "password" {
            return Err(bad("sign in through a provider first, then require it".into()));
        }
    }
    let mut tx = state.pool.begin().await?;
    let taken: Option<String> = sqlx::query("SELECT name FROM organizations WHERE id <> $1 AND sso_domains && $2 LIMIT 1")
        .bind(org)
        .bind(&domains)
        .fetch_optional(&mut *tx)
        .await?
        .map(|r| r.get(0));
    if taken.is_some() {
        return Err(ApiError::new(StatusCode::CONFLICT, "another organization has claimed one of these domains"));
    }
    sqlx::query("UPDATE organizations SET sso_domains = $2, sso_role = $3, sso_required = $4 WHERE id = $1")
        .bind(org)
        .bind(&domains)
        .bind(&body.role)
        .bind(body.required)
        .execute(&mut *tx)
        .await?;
    crate::db::audit(&mut tx, Some(actor.token_id), &actor.name, "organization.sso", &actor.org_name, json!({ "domains": domains, "role": body.role, "required": body.required })).await?;
    tx.commit().await?;
    Ok(Json(json!({ "domains": domains, "role": body.role, "required": body.required })))
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/auth/sso/{provider}/start", get(start))
        .route("/v1/auth/sso/{provider}/callback", get(callback))
        .route("/v1/organization/sso", get(get_settings).put(put_settings))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider(kind: Kind, tenant: &str) -> Provider {
        Provider { kind, client_id: "client-1".into(), client_secret: "s".into(), tenant: tenant.into() }
    }

    fn google_claims() -> Value {
        json!({ "iss": "https://accounts.google.com", "aud": "client-1", "exp": 2000, "nonce": "n1", "sub": "1077",
                "email": "Ada@Example.com", "email_verified": true, "name": "Ada" })
    }

    #[test]
    fn a_google_token_is_checked_and_read() {
        let p = provider(Kind::Google, "");
        let id = check_claims(&p, &google_claims(), "n1", 1000).unwrap();
        assert_eq!(id, Identity { subject: "1077".into(), email: "ada@example.com".into(), name: "Ada".into() });
        let with = |k: &str, v: Value| {
            let mut c = google_claims();
            c[k] = v;
            check_claims(&p, &c, "n1", 1000)
        };
        assert!(with("iss", json!("https://evil.example")).is_err());
        assert!(with("aud", json!("someone-else")).is_err());
        assert!(with("aud", json!(["x", "client-1"])).is_ok());
        assert!(with("exp", json!(100)).is_err());
        assert!(with("nonce", json!("other")).is_err());
        assert!(with("email_verified", json!(false)).is_err());
        assert!(check_claims(&p, &google_claims(), "", 1000).is_err(), "an empty nonce matches nothing");
    }

    #[test]
    fn microsoft_addresses_count_only_where_a_tenant_vouches_for_them() {
        let tenant = "8b1c0e7a-0000-4000-8000-00000000abcd";
        let claims = json!({ "iss": format!("https://login.microsoftonline.com/{tenant}/v2.0"), "tid": tenant, "aud": "client-1",
                             "exp": 2000, "nonce": "n", "sub": "s1", "preferred_username": "bo@contoso.com", "name": "Bo" });
        let one = provider(Kind::Microsoft, tenant);
        assert_eq!(check_claims(&one, &claims, "n", 1000).unwrap().email, "bo@contoso.com");
        assert!(check_claims(&provider(Kind::Microsoft, "00000000-0000-4000-8000-000000000000"), &claims, "n", 1000).is_err(), "another tenant");

        let any = provider(Kind::Microsoft, "organizations");
        let mut with_email = claims.clone();
        with_email["email"] = json!("bo@contoso.com");
        assert!(check_claims(&any, &with_email, "n", 1000).is_err(), "unproven across tenants");
        with_email["xms_edov"] = json!(true);
        assert_eq!(check_claims(&any, &with_email, "n", 1000).unwrap().email, "bo@contoso.com");
    }

    #[test]
    fn github_gives_its_verified_primary_address() {
        let person = json!({ "id": 42, "login": "ada", "name": null });
        let emails = json!([{ "email": "old@x.org", "primary": false, "verified": true }, { "email": "ada@x.org", "primary": true, "verified": true }]);
        assert_eq!(github_identity(&person, &emails).unwrap(), Identity { subject: "42".into(), email: "ada@x.org".into(), name: "ada".into() });
        let unverified = json!([{ "email": "ada@x.org", "primary": true, "verified": false }]);
        assert!(github_identity(&person, &unverified).is_err());
    }

    #[test]
    fn pkce_and_forms_are_encoded_as_the_standards_say() {
        // RFC 7636, appendix B.
        assert_eq!(challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        assert_eq!(form(&[("redirect_uri", "https://c.example/cb?x=1"), ("scope", "openid email")]), "redirect_uri=https%3A%2F%2Fc.example%2Fcb%3Fx%3D1&scope=openid%20email");
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"sub":"1"}"#);
        assert_eq!(claims_of(&format!("h.{payload}.sig")).unwrap()["sub"], "1");
        assert!(claims_of("garbage").is_none());
    }

    #[test]
    fn claimed_domains_are_plain_domains() {
        assert!(valid_domain("acme.com") && valid_domain("eu.acme-corp.io"));
        for bad in ["acme", "-a.com", "a..com", "Acme.com", "a b.com", ""] {
            assert!(!valid_domain(bad), "{bad}");
        }
    }
}
