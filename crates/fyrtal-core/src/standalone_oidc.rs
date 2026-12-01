//! Single-provider OpenID Connect login for standalone `fyrtal-control`.
//!
//! Allows self-hosted teams to sign in with Okta, Entra ID, Google Workspace,
//! Keycloak, Authentik, or any standard OIDC provider (PKCE S256 + JWKS
//! RS256/PS256/ES256 verification) without pulling in `fyrtal-cloud`'s SaaS
//! accounts, signup, or billing modules.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::api::{authenticate, ApiError, ApiResult, AppState, SESSION_COOKIE};
use crate::db;

const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_DOCUMENT: usize = 256 * 1024;
const SESSION_DAYS: i64 = 7;

#[derive(Clone, Debug)]
pub struct StandaloneOidc {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub console_url: String,
    pub allowed_domains: Vec<String>,
    pub default_role: String,
    pub admin_emails: Vec<String>,
}

impl StandaloneOidc {
    pub fn redirect_uri(&self) -> String {
        format!("{}/v1/auth/standalone-oidc/callback", self.console_url.trim_end_matches('/'))
    }

    pub fn role_for_email(&self, email: &str) -> &str {
        let lower = email.to_ascii_lowercase();
        if self.admin_emails.iter().any(|a| a == &lower) {
            "owner"
        } else {
            &self.default_role
        }
    }

    fn cookie_secure(&self) -> bool {
        self.console_url.starts_with("https://")
    }
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/auth/standalone-oidc/start", get(start))
        .route("/v1/auth/standalone-oidc/callback", get(callback))
        .route("/v1/auth/standalone-oidc/signout", post(signout))
}

#[derive(Debug, Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Vec<String>,
}

fn random_b64url(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    SystemRandom::new().fill(&mut buf).expect("system random");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

fn b64url_decode(text: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text.trim_end_matches('='))
        .map_err(|_| "not base64url".to_string())
}

fn pkce_challenge(verifier: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest.as_ref())
}

async fn fetch_json(url: &str) -> Result<Value, String> {
    let client = crate::outbound::client_for(url, FETCH_TIMEOUT).await?;
    let response = client
        .get(url)
        .header(header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|e| format!("cannot reach {url}: {e}"))?;
    if !response.status().is_success() {
        return Err(format!("{url} answered {}", response.status()));
    }
    let bytes = response.bytes().await.map_err(|e| e.to_string())?;
    if bytes.len() > MAX_DOCUMENT {
        return Err(format!("{url} is too large"));
    }
    serde_json::from_slice(&bytes).map_err(|_| format!("{url} is not JSON"))
}

async fn discover(issuer: &str) -> Result<Discovery, String> {
    let issuer = issuer.trim_end_matches('/');
    let url = format!("{issuer}/.well-known/openid-configuration");
    let found: Discovery = serde_json::from_value(fetch_json(&url).await?)
        .map_err(|_| "the OIDC discovery document is missing required endpoints or jwks_uri".to_string())?;
    if found.issuer.trim_end_matches('/') != issuer {
        return Err(format!("the OIDC provider calls itself {:?}, not {issuer:?}", found.issuer));
    }
    for endpoint in [&found.authorization_endpoint, &found.token_endpoint, &found.jwks_uri] {
        crate::outbound::check_url(endpoint)?;
    }
    Ok(found)
}

/// Verifies a JWT ID token signature against a JWKS document; returns decoded claims.
pub fn verify_signature(token: &str, jwks: &Value) -> Result<Value, String> {
    use ring::signature::{self as sig, RsaPublicKeyComponents, UnparsedPublicKey};
    let parts: Vec<&str> = token.split('.').collect();
    let [head, body, signature] = parts.as_slice() else {
        return Err("the ID token is not a signed JWT".into());
    };
    let header: Value = serde_json::from_slice(&b64url_decode(head)?).map_err(|_| "ID token header is not JSON")?;
    let alg = header["alg"].as_str().unwrap_or_default();
    let kid = header["kid"].as_str();
    let signed = format!("{head}.{body}");
    let signature = b64url_decode(signature)?;
    let family = match alg {
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => "RSA",
        "ES256" | "ES384" => "EC",
        other => return Err(format!("tokens signed with {other:?} are not accepted")),
    };
    let candidates = jwks["keys"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|k| k["kty"] == family)
        .filter(|k| k.get("use").is_none_or(|u| u == "sig"))
        .filter(|k| kid.is_none_or(|kid| k["kid"] == kid));
    for key in candidates {
        let field = |name: &str| key[name].as_str().map(b64url_decode).transpose().ok().flatten();
        let verified = match family {
            "RSA" => {
                let (Some(n), Some(e)) = (field("n"), field("e")) else { continue };
                let algorithm: &sig::RsaParameters = match alg {
                    "RS256" => &sig::RSA_PKCS1_2048_8192_SHA256,
                    "RS384" => &sig::RSA_PKCS1_2048_8192_SHA384,
                    "RS512" => &sig::RSA_PKCS1_2048_8192_SHA512,
                    "PS256" => &sig::RSA_PSS_2048_8192_SHA256,
                    "PS384" => &sig::RSA_PSS_2048_8192_SHA384,
                    _ => &sig::RSA_PSS_2048_8192_SHA512,
                };
                RsaPublicKeyComponents { n: &n, e: &e }
                    .verify(algorithm, signed.as_bytes(), &signature)
                    .is_ok()
            }
            _ => {
                let (Some(x), Some(y)) = (field("x"), field("y")) else { continue };
                let algorithm: &dyn sig::VerificationAlgorithm = match (alg, key["crv"].as_str()) {
                    ("ES256", Some("P-256")) => &sig::ECDSA_P256_SHA256_FIXED,
                    ("ES384", Some("P-384")) => &sig::ECDSA_P384_SHA384_FIXED,
                    _ => continue,
                };
                let point: Vec<u8> = [&[4u8][..], &x, &y].concat();
                UnparsedPublicKey::new(algorithm, point)
                    .verify(signed.as_bytes(), &signature)
                    .is_ok()
            }
        };
        if verified {
            return serde_json::from_slice(&b64url_decode(body)?).map_err(|_| "ID token claims are not JSON".to_string());
        }
    }
    Err("the ID token signature does not match the provider's JWKS".into())
}

fn normalize_email(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let (local, domain) = trimmed.split_once('@')?;
    if local.is_empty() || domain.is_empty() || !domain.contains('.') || trimmed.len() > 254 || trimmed.chars().any(char::is_whitespace) {
        return None;
    }
    Some(trimmed)
}

/// Validates standard OIDC ID token claims and returns the normalized user email.
pub fn check_claims(
    claims: &Value,
    issuer: &str,
    client_id: &str,
    nonce: &str,
    now: i64,
    allowed_domains: &[String],
) -> Result<String, String> {
    let text = |k: &str| claims.get(k).and_then(Value::as_str).unwrap_or_default();
    if text("iss").trim_end_matches('/') != issuer.trim_end_matches('/') {
        return Err(format!("ID token was issued by {:?}, expected {issuer:?}", text("iss")));
    }
    let audience_ok = match &claims["aud"] {
        Value::String(aud) => aud == client_id,
        Value::Array(auds) => auds.iter().any(|a| a == client_id) && claims.get("azp").is_none_or(|azp| azp == client_id),
        _ => false,
    };
    if !audience_ok {
        return Err("ID token audience does not match this client".into());
    }
    if claims["exp"].as_i64().unwrap_or(0) + 60 < now {
        return Err("ID token has expired".into());
    }
    if nonce.is_empty() || text("nonce") != nonce {
        return Err("ID token nonce mismatch".into());
    }
    if text("sub").is_empty() {
        return Err("ID token has no subject".into());
    }
    if claims["email_verified"] == json!(false) || claims["email_verified"] == json!("false") {
        return Err("email address is not verified by the identity provider".into());
    }
    let address = [text("email"), text("preferred_username"), text("upn")]
        .into_iter()
        .find(|a| a.contains('@'))
        .unwrap_or_default();
    let email = normalize_email(address).ok_or("the identity provider did not return an email address")?;
    if !allowed_domains.is_empty() {
        let domain = email.rsplit_once('@').map(|(_, d)| d).unwrap_or_default();
        if !allowed_domains.iter().any(|d| d == domain) {
            return Err(format!("{email} is not in an allowed domain"));
        }
    }
    Ok(email)
}

fn redirect_with_error(message: &str) -> Response {
    let encoded: String = message
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    Redirect::temporary(&format!("/#oidc_error={encoded}")).into_response()
}

async fn start(State(state): State<AppState>) -> ApiResult<Response> {
    let Some(cfg) = state.standalone_oidc.as_ref() else {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "standalone OIDC login is not configured"));
    };
    let doc = discover(&cfg.issuer)
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, format!("OIDC discovery failed: {e}")))?;

    let state_token = random_b64url(24);
    let nonce = random_b64url(24);
    let verifier = random_b64url(32);
    let challenge = pkce_challenge(&verifier);

    // Prune stale attempts opportunistically.
    let _ = sqlx::query("DELETE FROM sso_attempts WHERE created_at < now() - interval '15 minutes'")
        .execute(&state.pool)
        .await;
    sqlx::query("INSERT INTO sso_attempts (state, provider, nonce, verifier) VALUES ($1, 'standalone-oidc', $2, $3)")
        .bind(&state_token)
        .bind(&nonce)
        .bind(&verifier)
        .execute(&state.pool)
        .await?;

    let mut auth_url = reqwest::Url::parse(&doc.authorization_endpoint)
        .map_err(|_| ApiError::new(StatusCode::BAD_GATEWAY, "invalid authorization_endpoint"))?;
    auth_url
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &cfg.client_id)
        .append_pair("redirect_uri", &cfg.redirect_uri())
        .append_pair("scope", "openid email profile")
        .append_pair("state", &state_token)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");

    Ok(Redirect::temporary(auth_url.as_str()).into_response())
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

async fn callback(State(state): State<AppState>, Query(q): Query<CallbackQuery>) -> Response {
    let Some(cfg) = state.standalone_oidc.as_ref() else {
        return redirect_with_error("OIDC login is not configured");
    };
    if let Some(err) = q.error {
        let detail = q.error_description.unwrap_or(err);
        return redirect_with_error(&detail);
    }
    let (Some(code), Some(state_token)) = (q.code, q.state) else {
        return redirect_with_error("missing authorization code or state");
    };

    let attempt = match sqlx::query(
        "DELETE FROM sso_attempts
         WHERE state = $1 AND provider = 'standalone-oidc' AND created_at > now() - interval '10 minutes'
         RETURNING nonce, verifier",
    )
    .bind(&state_token)
    .fetch_optional(&state.pool)
    .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return redirect_with_error("sign-in attempt expired or already used; try again"),
        Err(e) => {
            eprintln!("fyrtal-control: standalone OIDC callback DB error: {e}");
            return redirect_with_error("internal error");
        }
    };
    let nonce: String = attempt.get("nonce");
    let verifier: String = attempt.get("verifier");

    let doc = match discover(&cfg.issuer).await {
        Ok(d) => d,
        Err(e) => return redirect_with_error(&format!("OIDC discovery failed: {e}")),
    };
    let token_client = match crate::outbound::client_for(&doc.token_endpoint, FETCH_TIMEOUT).await {
        Ok(c) => c,
        Err(e) => return redirect_with_error(&e),
    };

    let use_basic = !doc.token_endpoint_auth_methods_supported.is_empty()
        && doc.token_endpoint_auth_methods_supported.iter().any(|m| m == "client_secret_basic")
        && !doc.token_endpoint_auth_methods_supported.iter().any(|m| m == "client_secret_post");

    let redirect_uri = cfg.redirect_uri();
    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "authorization_code"),
        ("code", &code),
        ("redirect_uri", &redirect_uri),
        ("code_verifier", &verifier),
    ];
    let mut req = token_client.post(&doc.token_endpoint).header(header::ACCEPT, "application/json");
    if use_basic {
        req = req.basic_auth(&cfg.client_id, Some(&cfg.client_secret));
    } else {
        form.push(("client_id", &cfg.client_id));
        if !cfg.client_secret.is_empty() {
            form.push(("client_secret", &cfg.client_secret));
        }
    }
    let resp = match req.form(&form).send().await {
        Ok(r) => r,
        Err(e) => return redirect_with_error(&format!("token exchange failed: {e}")),
    };
    if !resp.status().is_success() {
        return redirect_with_error(&format!("identity provider token endpoint answered {}", resp.status()));
    }
    let token_body: Value = match resp.json().await {
        Ok(v) => v,
        Err(_) => return redirect_with_error("token endpoint did not return JSON"),
    };
    let Some(id_token) = token_body["id_token"].as_str() else {
        return redirect_with_error("identity provider did not return an id_token");
    };
    let jwks = match fetch_json(&doc.jwks_uri).await {
        Ok(j) => j,
        Err(e) => return redirect_with_error(&format!("fetching JWKS failed: {e}")),
    };
    let claims = match verify_signature(id_token, &jwks) {
        Ok(c) => c,
        Err(e) => return redirect_with_error(&e),
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
    let email = match check_claims(&claims, &doc.issuer, &cfg.client_id, &nonce, now, &cfg.allowed_domains) {
        Ok(email) => email,
        Err(e) => return redirect_with_error(&e),
    };
    let role = cfg.role_for_email(&email).to_string();

    // Standalone control plane runs with the single operator organization ("default").
    let org_id: Uuid = match sqlx::query("SELECT id FROM organizations WHERE operator = true ORDER BY created_at LIMIT 1")
        .fetch_optional(&state.pool)
        .await
    {
        Ok(Some(r)) => r.get(0),
        Ok(None) => return redirect_with_error("no operator organization found"),
        Err(e) => {
            eprintln!("fyrtal-control: standalone OIDC org lookup error: {e}");
            return redirect_with_error("internal error");
        }
    };

    let raw_session = random_b64url(32);
    let token_id = Uuid::new_v4();
    let hash = db::hash_token(&raw_session);

    let mut tx = match state.pool.begin().await {
        Ok(tx) => tx,
        Err(e) => {
            eprintln!("fyrtal-control: standalone OIDC tx error: {e}");
            return redirect_with_error("internal error");
        }
    };
    let inserted = sqlx::query(
        "INSERT INTO tokens (id, org_id, name, kind, role, hash, session, via, expires_at)
         VALUES ($1, $2, $3, 'user', $4, $5, true, 'standalone-oidc', now() + make_interval(days => $6))",
    )
    .bind(token_id)
    .bind(org_id)
    .bind(&email)
    .bind(&role)
    .bind(&hash)
    .bind(SESSION_DAYS as i32)
    .execute(&mut *tx)
    .await;
    if let Err(e) = inserted {
        eprintln!("fyrtal-control: standalone OIDC insert session error: {e}");
        return redirect_with_error("internal error");
    }
    let _ = db::audit(
        &mut tx,
        Some(token_id),
        &email,
        "auth.standalone_oidc",
        &email,
        json!({ "role": role, "issuer": cfg.issuer }),
    )
    .await;
    if let Err(e) = tx.commit().await {
        eprintln!("fyrtal-control: standalone OIDC commit error: {e}");
        return redirect_with_error("internal error");
    }

    let max_age = SESSION_DAYS * 86_400;
    let secure = if cfg.cookie_secure() { "; Secure" } else { "" };
    let cookie = format!("{SESSION_COOKIE}={raw_session}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}");
    ([(header::SET_COOKIE, cookie)], Redirect::temporary("/")).into_response()
}

async fn signout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Ok(actor) = authenticate(&state, &headers).await {
        if actor.session {
            let _ = sqlx::query("DELETE FROM tokens WHERE id = $1").bind(actor.token_id).execute(&state.pool).await;
        }
    }
    let secure = state.standalone_oidc.as_ref().is_some_and(|c| c.cookie_secure());
    let sec = if secure { "; Secure" } else { "" };
    let clear = format!("{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{sec}");
    ([(header::SET_COOKIE, clear)], Json(json!({ "signed_out": true }))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};

    #[test]
    fn verifies_es256_id_token_and_checks_claims() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let pub_bytes = pair.public_key().as_ref();
        assert_eq!(pub_bytes[0], 0x04);
        let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]);
        let y = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]);
        let jwks = json!({
            "keys": [{ "kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig", "x": x, "y": y }]
        });

        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&json!({ "alg": "ES256", "kid": "k1" })).unwrap());
        let claims = json!({
            "iss": "https://idp.example.com",
            "aud": "fyrtal-client",
            "sub": "user-123",
            "nonce": "n-1",
            "exp": 2_000_000_000i64,
            "email": "Alice@Acme.com",
            "email_verified": true
        });
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        let signing_input = format!("{header}.{payload}");
        let sig = pair.sign(&rng, signing_input.as_bytes()).unwrap();
        let jwt = format!(
            "{signing_input}.{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig.as_ref())
        );

        let verified = verify_signature(&jwt, &jwks).unwrap();
        let email = check_claims(&verified, "https://idp.example.com", "fyrtal-client", "n-1", 1_900_000_000, &["acme.com".into()]).unwrap();
        assert_eq!(email, "alice@acme.com");

        // Rejects disallowed domain, wrong nonce, expired token.
        assert!(check_claims(&verified, "https://idp.example.com", "fyrtal-client", "n-1", 1_900_000_000, &["other.com".into()]).is_err());
        assert!(check_claims(&verified, "https://idp.example.com", "fyrtal-client", "bad", 1_900_000_000, &[]).is_err());
        assert!(check_claims(&verified, "https://idp.example.com", "fyrtal-client", "n-1", 2_000_001_000, &[]).is_err());
    }

    #[test]
    fn maps_admin_emails_to_owner_and_others_to_default_role() {
        let cfg = StandaloneOidc {
            issuer: "https://idp.example.com".into(),
            client_id: "c".into(),
            client_secret: "s".into(),
            console_url: "https://fyrtal.example.com".into(),
            allowed_domains: vec!["acme.com".into()],
            default_role: "developer".into(),
            admin_emails: vec!["ops@acme.com".into()],
        };
        assert_eq!(cfg.role_for_email("ops@acme.com"), "owner");
        assert_eq!(cfg.role_for_email("OPS@ACME.COM"), "owner");
        assert_eq!(cfg.role_for_email("dev@acme.com"), "developer");
    }
}
