//! An organization's own sign-in provider: any OpenID Connect provider its
//! owners name, such as Okta, Auth0, Keycloak, JumpCloud or their own Entra ID
//! tenant.
//!
//! An owner gives the provider's issuer and the client registered there for
//! the console, with the redirect address `<console>/v1/auth/oidc/callback`,
//! the same for every organization. Someone signs in by typing their address;
//! its domain finds the organization that claimed it, and so the provider.
//!
//! The installation's own providers are a few it knows. This one is whatever an
//! owner says, so it is trusted less:
//!
//! - **Only for the organization's own domains.** The provider signs in an
//!   address only if its domain is one the organization claimed (an owner with
//!   an address in it, not a public mail service, and one organization per
//!   domain). It cannot vouch for anyone else.
//! - **Only into the organization.** A session it opens counts in that
//!   organization and in no other the person belongs to, so a provider run
//!   badly, or by someone hostile, reaches no further than its own organization.
//! - **The ID token's signature is checked** against the keys the provider
//!   publishes, besides its issuer, audience, expiry and nonce. Only RSA and
//!   ECDSA signatures are accepted; `none` and shared-secret ones are not.
//! - **Its addresses lead to the internet.** Discovery, token and key addresses
//!   must be HTTPS and must not resolve into a private network, as for hooks.
//! - The provider's own second factor stands in for Fyrtal's.

use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::api::{user, ApiError, ApiResult, AppState, OWNER};
use crate::sso::{self, Identity};

const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
/// A discovery document or key set larger than this is not one.
const MAX_DOCUMENT: usize = 256 * 1024;

fn secret_context(org: Uuid) -> String {
    format!("org-oidc-secret:{org}")
}

/// What the `via` of a session opened through an organization's provider says.
pub fn via(org: Uuid) -> String {
    format!("org:{org}")
}

/// The parts of a provider's discovery document that are used.
#[derive(Debug, Deserialize)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Vec<String>,
}

async fn fetch_json(url: &str) -> Result<Value, String> {
    let client = crate::outbound::client_for(url, FETCH_TIMEOUT).await?;
    let response = client.get(url).header(header::ACCEPT, "application/json").send().await.map_err(|e| format!("cannot reach {url}: {e}"))?;
    if !response.status().is_success() {
        return Err(format!("{url} answered {}", response.status()));
    }
    let bytes = response.bytes().await.map_err(|e| e.to_string())?;
    if bytes.len() > MAX_DOCUMENT {
        return Err(format!("{url} is too large"));
    }
    serde_json::from_slice(&bytes).map_err(|_| format!("{url} is not JSON"))
}

/// Reads and checks a provider's discovery document.
pub async fn discover(issuer: &str) -> Result<Discovery, String> {
    let issuer = issuer.trim_end_matches('/');
    let found: Discovery = serde_json::from_value(fetch_json(&format!("{issuer}/.well-known/openid-configuration")).await?)
        .map_err(|_| "the provider's discovery document lacks an issuer, endpoints or keys".to_string())?;
    if found.issuer.trim_end_matches('/') != issuer {
        return Err(format!("the provider calls itself {:?}, not {issuer:?}", found.issuer));
    }
    for url in [&found.authorization_endpoint, &found.token_endpoint, &found.jwks_uri] {
        crate::outbound::check_url(url)?;
    }
    Ok(found)
}

fn b64(text: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(text.trim_end_matches('=')).map_err(|_| "not base64url".to_string())
}

/// Checks a token's signature against a key set; returns its claims.
pub fn verify_signature(token: &str, jwks: &Value) -> Result<Value, String> {
    use ring::signature::{self as sig, RsaPublicKeyComponents, UnparsedPublicKey};
    let parts: Vec<&str> = token.split('.').collect();
    let [head, body, signature] = parts.as_slice() else {
        return Err("the ID token is not a signed token".into());
    };
    let header: Value = serde_json::from_slice(&b64(head)?).map_err(|_| "the ID token's header is not JSON")?;
    let alg = header["alg"].as_str().unwrap_or_default();
    let kid = header["kid"].as_str();
    let signed = format!("{head}.{body}");
    let signature = b64(signature)?;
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
        let field = |name: &str| key[name].as_str().map(b64).transpose().ok().flatten();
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
                RsaPublicKeyComponents { n: &n, e: &e }.verify(algorithm, signed.as_bytes(), &signature).is_ok()
            }
            _ => {
                let (Some(x), Some(y)) = (field("x"), field("y")) else { continue };
                let algorithm: &dyn sig::VerificationAlgorithm = match (alg, key["crv"].as_str()) {
                    ("ES256", Some("P-256")) => &sig::ECDSA_P256_SHA256_FIXED,
                    ("ES384", Some("P-384")) => &sig::ECDSA_P384_SHA384_FIXED,
                    _ => continue,
                };
                let point: Vec<u8> = [&[4u8][..], &x, &y].concat();
                UnparsedPublicKey::new(algorithm, point).verify(signed.as_bytes(), &signature).is_ok()
            }
        };
        if verified {
            return serde_json::from_slice(&b64(body)?).map_err(|_| "the ID token's claims are not JSON".to_string());
        }
    }
    Err("the ID token's signature does not match the provider's keys".into())
}

/// What an organization's provider may say about someone, checked.
pub fn check_claims(claims: &Value, issuer: &str, client_id: &str, nonce: &str, now: i64, domains: &[String]) -> Result<Identity, String> {
    let text = |k: &str| claims.get(k).and_then(Value::as_str).unwrap_or_default();
    if text("iss") != issuer {
        return Err(format!("the token was issued by {:?}", text("iss")));
    }
    let audience_ok = match &claims["aud"] {
        Value::String(aud) => aud == client_id,
        Value::Array(auds) => auds.iter().any(|a| a == client_id) && claims.get("azp").is_none_or(|azp| azp == client_id),
        _ => false,
    };
    if !audience_ok {
        return Err("the token is meant for another application".into());
    }
    if claims["exp"].as_i64().unwrap_or(0) + 60 < now {
        return Err("the token has expired".into());
    }
    if nonce.is_empty() || text("nonce") != nonce {
        return Err("the token belongs to another sign-in".into());
    }
    let subject = text("sub");
    if subject.is_empty() {
        return Err("the token names nobody".into());
    }
    if claims["email_verified"] == json!(false) || claims["email_verified"] == json!("false") {
        return Err("the provider has not verified this address".into());
    }
    // Directories such as Entra ID put the address in the user name.
    let address = [text("email"), text("preferred_username"), text("upn")].into_iter().find(|a| a.contains('@')).unwrap_or_default();
    let email = crate::accounts::valid_email(address).ok_or("the provider gave no address")?;
    let domain = email.rsplit_once('@').map(|(_, d)| d).unwrap_or_default();
    if !domains.iter().any(|d| d == domain) {
        return Err(format!("{email} is not in a domain this organization has claimed"));
    }
    let name = [text("name"), text("given_name")].into_iter().find(|n| !n.is_empty()).unwrap_or(&email).to_string();
    Ok(Identity { subject: subject.to_string(), email, name })
}

/// What an owner sees of their organization's provider. Never the secret.
pub async fn settings_of(state: &AppState, org: Uuid) -> ApiResult<Option<Value>> {
    Ok(sqlx::query("SELECT issuer, client_id, updated_by, extract(epoch FROM updated_at)::double precision AS updated_at FROM org_oidc WHERE org_id = $1")
        .bind(org)
        .fetch_optional(&state.pool)
        .await?
        .map(|r| {
            json!({
                "issuer": r.get::<String, _>("issuer"), "client_id": r.get::<String, _>("client_id"),
                "updated_by": r.get::<String, _>("updated_by"), "updated_at": r.get::<f64, _>("updated_at"),
            })
        }))
}

#[derive(Deserialize)]
struct Settings {
    issuer: String,
    client_id: String,
    /// Left out to keep the one there is.
    #[serde(default)]
    client_secret: Option<String>,
}

async fn put_settings(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<Settings>) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, OWNER).await?;
    let bad = |m: String| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, m);
    let issuer = body.issuer.trim().trim_end_matches('/').to_string();
    let client_id = body.client_id.trim().to_string();
    if issuer.len() > 500 || client_id.is_empty() || client_id.len() > 300 {
        return Err(bad("give the provider's issuer and the client's id".into()));
    }
    crate::outbound::check_url(&issuer).map_err(bad)?;
    // Asked now, so a mistake shows here and not when someone tries to sign in.
    discover(&issuer).await.map_err(|e| bad(format!("cannot use {issuer}: {e}")))?;
    let secret = body.client_secret.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if secret.is_some_and(|s| s.len() > 2000) {
        return Err(bad("the client secret is too long".into()));
    }
    let sealed = secret
        .map(|s| state.master.seal(s.as_bytes(), &secret_context(org)))
        .transpose()
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "cannot seal the secret"))?;
    let mut tx = state.pool.begin().await?;
    let changed = match sealed {
        Some(sealed) => sqlx::query(
            "INSERT INTO org_oidc (org_id, issuer, client_id, secret_sealed, updated_by) VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (org_id) DO UPDATE SET issuer = $2, client_id = $3, secret_sealed = $4, updated_by = $5, updated_at = now()",
        )
        .bind(org)
        .bind(&issuer)
        .bind(&client_id)
        .bind(sealed)
        .bind(&actor.name)
        .execute(&mut *tx)
        .await?
        .rows_affected(),
        None => sqlx::query("UPDATE org_oidc SET issuer = $2, client_id = $3, updated_by = $4, updated_at = now() WHERE org_id = $1")
            .bind(org)
            .bind(&issuer)
            .bind(&client_id)
            .bind(&actor.name)
            .execute(&mut *tx)
            .await?
            .rows_affected(),
    };
    if changed == 0 {
        return Err(bad("give the client's secret".into()));
    }
    crate::db::audit(&mut tx, Some(actor.token_id), &actor.name, "organization.oidc", &actor.org_name, json!({ "issuer": issuer, "client_id": client_id, "secret_changed": secret.is_some() })).await?;
    tx.commit().await?;
    Ok(Json(json!({ "issuer": issuer, "client_id": client_id })))
}

async fn delete_settings(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, OWNER).await?;
    let required: bool = sqlx::query("SELECT sso_required FROM organizations WHERE id = $1").bind(org).fetch_one(&state.pool).await?.get(0);
    if required && state.sso.providers.is_empty() {
        return Err(ApiError::new(StatusCode::CONFLICT, "members could not sign in at all; stop requiring single sign-on first"));
    }
    let mut tx = state.pool.begin().await?;
    sqlx::query("DELETE FROM org_oidc WHERE org_id = $1").bind(org).execute(&mut *tx).await?;
    crate::db::audit(&mut tx, Some(actor.token_id), &actor.name, "organization.oidc_removed", &actor.org_name, json!({})).await?;
    tx.commit().await?;
    Ok(Json(json!({ "removed": true })))
}

#[derive(Deserialize)]
struct StartQuery {
    email: String,
}

/// Leaving for the provider of the organization that claimed the address's domain.
async fn start(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StartQuery>) -> Response {
    match begin(&state, &headers, &q.email).await {
        Ok(response) => response,
        Err(message) => sso::back_to_signin(&state, &headers, &message),
    }
}

async fn begin(state: &AppState, headers: &HeaderMap, email: &str) -> Result<Response, String> {
    let internal = |_| "something went wrong on our side; try again".to_string();
    let email = crate::accounts::valid_email(email).ok_or("that is not an address")?;
    let domain = email.rsplit_once('@').map(|(_, d)| d.to_string()).unwrap_or_default();
    let row = sqlx::query("SELECT c.org_id, c.issuer, c.client_id FROM org_oidc c JOIN organizations o ON o.id = c.org_id WHERE $1 = ANY(o.sso_domains) AND o.closed_at IS NULL")
        .bind(&domain)
        .fetch_optional(&state.pool)
        .await
        .map_err(internal)?
        .ok_or_else(|| format!("no organization signs in {domain} through its own provider; sign in with your password or another button"))?;
    let org: Uuid = row.get("org_id");
    let found = discover(&row.get::<String, _>("issuer")).await.map_err(|e| format!("your organization's provider cannot be used: {e}"))?;
    let (attempt, nonce, verifier) = (sso::random().map_err(|e| e.message().to_string())?, sso::random().map_err(|e| e.message().to_string())?, sso::random().map_err(|e| e.message().to_string())?);
    sqlx::query("DELETE FROM sso_attempts WHERE created_at < now() - make_interval(mins => $1)").bind(sso::ATTEMPT_MINUTES).execute(&state.pool).await.map_err(internal)?;
    sqlx::query("INSERT INTO sso_attempts (state, provider, nonce, verifier, org_id) VALUES ($1, 'org', $2, $3, $4)")
        .bind(crate::db::hash_token(&attempt))
        .bind(&nonce)
        .bind(&verifier)
        .bind(org)
        .execute(&state.pool)
        .await
        .map_err(internal)?;
    let redirect = format!("{}/v1/auth/oidc/callback", state.sso.console_url);
    let challenge = sso::challenge(&verifier);
    let client_id: String = row.get("client_id");
    let query = sso::form(&[
        ("response_type", "code"),
        ("client_id", &client_id),
        ("redirect_uri", &redirect),
        ("scope", "openid email profile"),
        ("state", &attempt),
        ("nonce", &nonce),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
        ("login_hint", &email),
    ]);
    let separator = if found.authorization_endpoint.contains('?') { '&' } else { '?' };
    let to = format!("{}{separator}{query}", found.authorization_endpoint);
    Ok(([(header::SET_COOKIE, sso::state_cookie(state, headers, &attempt, sso::ATTEMPT_MINUTES as i64 * 60))], Redirect::to(&to)).into_response())
}

#[derive(Deserialize)]
struct Back {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

/// Coming back from an organization's provider.
async fn callback(State(state): State<AppState>, headers: HeaderMap, Query(back): Query<Back>) -> Response {
    match finish(&state, &headers, back).await {
        Ok(response) => response,
        Err(message) => sso::back_to_signin(&state, &headers, &message),
    }
}

async fn finish(state: &AppState, headers: &HeaderMap, back: Back) -> Result<Response, String> {
    let internal = |_| "something went wrong on our side; try again".to_string();
    if let Some(error) = back.error {
        return Err(back.error_description.unwrap_or(error));
    }
    let (code, attempt) = back.code.zip(back.state).ok_or("the provider sent nobody back")?;
    if !sso::cookie_value(headers, sso::STATE_COOKIE).is_some_and(|c| crate::api::same(c, &attempt)) {
        return Err("this sign-in was started in another browser or has expired; start again".into());
    }
    let row = sqlx::query(
        "DELETE FROM sso_attempts WHERE state = $1 AND provider = 'org' AND created_at > now() - make_interval(mins => $2)
         RETURNING nonce, verifier, org_id",
    )
    .bind(crate::db::hash_token(&attempt))
    .bind(sso::ATTEMPT_MINUTES)
    .fetch_optional(&state.pool)
    .await
    .map_err(internal)?
    .ok_or("this sign-in has expired; start again")?;
    let org: Uuid = row.get::<Option<Uuid>, _>("org_id").ok_or("this sign-in names no organization")?;
    let settings = sqlx::query("SELECT c.issuer, c.client_id, c.secret_sealed, o.sso_domains FROM org_oidc c JOIN organizations o ON o.id = c.org_id WHERE c.org_id = $1")
        .bind(org)
        .fetch_optional(&state.pool)
        .await
        .map_err(internal)?
        .ok_or("the organization no longer signs in through its own provider")?;
    let client_id: String = settings.get("client_id");
    let secret = state
        .master
        .open(&settings.get::<String, _>("secret_sealed"), &secret_context(org))
        .ok()
        .and_then(|s| String::from_utf8(s).ok())
        .ok_or("the organization's client secret cannot be opened; an owner should enter it again")?;
    let found = discover(&settings.get::<String, _>("issuer")).await?;

    let redirect = format!("{}/v1/auth/oidc/callback", state.sso.console_url);
    let verifier: String = row.get("verifier");
    // The default way to show the secret is HTTP Basic; a provider that says it takes only the form gets the form.
    let basic = found.token_endpoint_auth_methods_supported.is_empty() || found.token_endpoint_auth_methods_supported.iter().any(|m| m == "client_secret_basic");
    let mut fields = vec![("grant_type", "authorization_code"), ("code", code.as_str()), ("redirect_uri", redirect.as_str()), ("code_verifier", verifier.as_str())];
    if !basic {
        fields.push(("client_id", &client_id));
        fields.push(("client_secret", &secret));
    }
    let client = crate::outbound::client_for(&found.token_endpoint, FETCH_TIMEOUT).await?;
    let mut request = client
        .post(&found.token_endpoint)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ACCEPT, "application/json")
        .body(sso::form(&fields));
    if basic {
        request = request.basic_auth(sso::encode(&client_id), Some(sso::encode(&secret)));
    }
    let answer: Value = request.send().await.map_err(|e| format!("cannot reach the provider: {e}"))?.json().await.map_err(|_| "the provider's answer is not JSON".to_string())?;
    if let Some(error) = answer["error"].as_str() {
        return Err(format!("the provider refused: {}", answer["error_description"].as_str().unwrap_or(error)));
    }
    let id_token = answer["id_token"].as_str().ok_or("the provider gave no ID token")?;
    let claims = verify_signature(id_token, &fetch_json(&found.jwks_uri).await?)?;
    let identity = check_claims(&claims, &found.issuer, &client_id, &row.get::<String, _>("nonce"), sso::now_secs(), &settings.get::<Vec<String>, _>("sso_domains"))?;
    let (token, organization) = crate::accounts::sso_session(state, &via(org), &identity).await.map_err(|e| e.message().to_string())?;
    eprintln!("fyrtal-control: {} signed in through the provider of {organization}", identity.email);
    let cookie = crate::accounts::session_cookie_header(state, headers, &token);
    // Appended, not inserted: inserting the second would drop the session.
    Ok((axum::response::AppendHeaders([(header::SET_COOKIE, cookie), (header::SET_COOKIE, sso::state_cookie(state, headers, "", 0))]), Redirect::to("/#/")).into_response())
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/auth/oidc/start", get(start))
        .route("/v1/auth/oidc/callback", get(callback))
        .route("/v1/organization/oidc", axum::routing::put(put_settings).delete(delete_settings))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};

    fn enc(bytes: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    /// A key pair, its key set, and a way to sign tokens with it.
    fn signer(kid: &str) -> (impl Fn(&Value, &Value) -> String, Value) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let point = pair.public_key().as_ref().to_vec();
        let jwks = json!({ "keys": [{ "kty": "EC", "crv": "P-256", "kid": kid, "use": "sig", "x": enc(&point[1..33]), "y": enc(&point[33..]) }] });
        let sign = move |header: &Value, claims: &Value| {
            let signed = format!("{}.{}", enc(header.to_string().as_bytes()), enc(claims.to_string().as_bytes()));
            let signature = pair.sign(&SystemRandom::new(), signed.as_bytes()).unwrap();
            format!("{signed}.{}", enc(signature.as_ref()))
        };
        (sign, jwks)
    }

    fn claims() -> Value {
        json!({ "iss": "https://acme.okta.com", "aud": "client-1", "exp": 2000, "nonce": "n1", "sub": "00u1",
                "email": "Bob@Acme.com", "email_verified": true, "name": "Bob" })
    }

    #[test]
    fn a_token_signed_by_the_providers_key_is_accepted() {
        let (sign, jwks) = signer("k1");
        let token = sign(&json!({ "alg": "ES256", "kid": "k1" }), &claims());
        assert_eq!(verify_signature(&token, &jwks).unwrap()["sub"], "00u1");
        // Without a key id, every key of the right kind is tried.
        let token = sign(&json!({ "alg": "ES256" }), &claims());
        assert!(verify_signature(&token, &jwks).is_ok());
    }

    #[test]
    fn a_token_that_was_changed_or_signed_by_another_is_refused() {
        let (sign, jwks) = signer("k1");
        let (other, _) = signer("k1");
        let token = sign(&json!({ "alg": "ES256", "kid": "k1" }), &claims());
        let parts: Vec<&str> = token.split('.').collect();
        let mut changed = claims();
        changed["email"] = json!("ceo@acme.com");
        let forged = format!("{}.{}.{}", parts[0], enc(changed.to_string().as_bytes()), parts[2]);
        assert!(verify_signature(&forged, &jwks).is_err());
        assert!(verify_signature(&other(&json!({ "alg": "ES256", "kid": "k1" }), &claims()), &jwks).is_err());
        assert!(verify_signature(&sign(&json!({ "alg": "ES256", "kid": "k2" }), &claims()), &jwks).is_err(), "no key with that id");
        let unsigned = format!("{}.{}.", enc(br#"{"alg":"none"}"#), enc(claims().to_string().as_bytes()));
        assert!(verify_signature(&unsigned, &jwks).unwrap_err().contains("not accepted"));
        let hmac = format!("{}.{}.{}", enc(br#"{"alg":"HS256"}"#), enc(claims().to_string().as_bytes()), enc(b"x"));
        assert!(verify_signature(&hmac, &jwks).is_err());
        assert!(verify_signature("not-a-token", &jwks).is_err());
    }

    #[test]
    fn the_provider_vouches_only_for_its_organizations_domains() {
        let domains = vec!["acme.com".to_string()];
        let check = |c: &Value| check_claims(c, "https://acme.okta.com", "client-1", "n1", 1000, &domains);
        assert_eq!(check(&claims()).unwrap(), Identity { subject: "00u1".into(), email: "bob@acme.com".into(), name: "Bob".into() });
        let with = |k: &str, v: Value| {
            let mut c = claims();
            c[k] = v;
            check(&c)
        };
        assert!(with("email", json!("victim@other.com")).unwrap_err().contains("not in a domain"));
        assert!(with("iss", json!("https://evil.example")).is_err());
        assert!(with("aud", json!("client-2")).is_err());
        assert!(with("exp", json!(100)).is_err());
        assert!(with("nonce", json!("n2")).is_err());
        assert!(with("email_verified", json!(false)).is_err());
        let mut no_email = claims();
        no_email.as_object_mut().unwrap().remove("email");
        no_email.as_object_mut().unwrap().remove("email_verified");
        no_email["preferred_username"] = json!("bob@acme.com");
        assert_eq!(check(&no_email).unwrap().email, "bob@acme.com", "a directory's user name will do");
        let mut shared = claims();
        shared["aud"] = json!(["client-1", "other"]);
        shared["azp"] = json!("other");
        assert!(check(&shared).is_err(), "a token another client asked for");
    }
}
