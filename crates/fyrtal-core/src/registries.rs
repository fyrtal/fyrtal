//! Credentials for image registries.
//!
//! Fyrtal pulls images and never builds them. A private image needs a user
//! name and a token for its registry; they belong to a project and are kept
//! like secrets: the password can be written and replaced, never read back,
//! and is opened only in the answer to the host that pulls the image.

use std::collections::HashMap;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use fyrtal_spec::pod::{canonical_registry, ParsedImageRef};
use reqwest::header::{ACCEPT, AUTHORIZATION, WWW_AUTHENTICATE};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

use crate::api::{project_id, user, ApiError, ApiResult, AppState, OWNER, READ, WRITE};
use crate::{db, deploy, outbound};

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
    let server = canonical_registry(&server).to_string();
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
    let server = canonical_registry(&server).to_string();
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

const ACCEPT_MANIFESTS: &str = concat!(
    "application/vnd.oci.image.index.v1+json, ",
    "application/vnd.docker.distribution.manifest.list.v2+json, ",
    "application/vnd.oci.image.manifest.v1+json, ",
    "application/vnd.docker.distribution.manifest.v2+json"
);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveRequest {
    image: String,
}

fn parse_bearer(header: &str) -> Option<HashMap<String, String>> {
    let rest = header
        .trim()
        .strip_prefix("Bearer ")
        .or_else(|| header.trim().strip_prefix("bearer "))?;
    let mut map = HashMap::new();
    let mut s = rest.trim();
    while !s.is_empty() {
        let eq = s.find('=')?;
        let key = s[..eq].trim().to_ascii_lowercase();
        s = &s[eq + 1..];
        let val = if let Some(after_quote) = s.strip_prefix('"') {
            let end = after_quote.find('"')?;
            let v = after_quote[..end].to_string();
            s = after_quote[end + 1..].trim_start_matches(|c: char| c == ',' || c.is_whitespace());
            v
        } else {
            let end = s.find(',').unwrap_or(s.len());
            let v = s[..end].trim().to_string();
            s = s[end..].trim_start_matches(|c: char| c == ',' || c.is_whitespace());
            v
        };
        map.insert(key, val);
    }
    map.contains_key("realm").then_some(map)
}

/// Resolves an OCI image reference to its immutable `@sha256:...` digest and
/// available platforms using the project's stored registry credentials.
///
/// Useful for pre-deploy credential checks and deterministic digest pinning in CI.
pub async fn resolve(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<ResolveRequest>,
) -> ApiResult<Json<Value>> {
    let (_, org) = user(&state, &headers, READ).await?;
    let parsed = ParsedImageRef::parse(&body.image)
        .map_err(|e| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, format!("{e}")))?;

    // Look up project credentials for this canonical registry if the project exists.
    let creds: Option<(String, String)> = match project_id(&state, org, &name).await {
        Ok(pid) => {
            let row = sqlx::query("SELECT username, password FROM registries WHERE project_id = $1 AND server = $2")
                .bind(pid)
                .bind(&parsed.auth_server)
                .fetch_optional(&state.pool)
                .await?;
            match row {
                Some(r) => {
                    let sealed_key: String = sqlx::query("SELECT secret_key FROM projects WHERE id = $1")
                        .bind(pid)
                        .fetch_one(&state.pool)
                        .await?
                        .get(0);
                    let key = deploy::open_project_key(&state, pid, &sealed_key)?;
                    let pw = key
                        .open(
                            &r.get::<String, _>("password"),
                            &deploy::registry_context(pid, &parsed.auth_server),
                        )
                        .and_then(|b| Ok(String::from_utf8(b)?))
                        .map_err(|e| {
                            eprintln!("fyrtal-control: cannot open registry password: {e:#}");
                            ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
                        })?;
                    Some((r.get("username"), pw))
                }
                None => None,
            }
        }
        Err(_) => None,
    };

    let manifest_url = format!(
        "{}/v2/{}/manifests/{}",
        parsed.base_url(),
        parsed.repository,
        parsed.reference
    );
    let client = outbound::client_for(&manifest_url, Duration::from_secs(15))
        .await
        .map_err(|e| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, e))?;

    let mut token: Option<String> = None;
    let mut final_resp = None;
    for attempt in 0..2 {
        let mut req = client.get(&manifest_url).header(ACCEPT, ACCEPT_MANIFESTS);
        if let Some(t) = token.as_deref() {
            req = req.header(AUTHORIZATION, format!("Bearer {t}"));
        } else if attempt == 0 {
            if let Some((u, p)) = &creds {
                req = req.basic_auth(u, Some(p));
            }
        }
        let resp = req
            .send()
            .await
            .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, format!("cannot reach {}: {e}", parsed.auth_server)))?;
        if resp.status() == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
            if let Some(hdr) = resp.headers().get(WWW_AUTHENTICATE).and_then(|v| v.to_str().ok()) {
                if let Some(params) = parse_bearer(hdr) {
                    let realm = &params["realm"];
                    let token_client = outbound::client_for(realm, Duration::from_secs(10))
                        .await
                        .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, format!("unsafe registry auth realm: {e}")))?;
                    let mut q = Vec::new();
                    if let Some(s) = params.get("service") {
                        q.push(("service", s.as_str()));
                    }
                    if let Some(sc) = params.get("scope") {
                        q.push(("scope", sc.as_str()));
                    }
                    let mut treq = token_client.get(realm).query(&q);
                    if let Some((u, p)) = &creds {
                        treq = treq.basic_auth(u, Some(p));
                    }
                    let tresp = treq.send().await.map_err(|e| {
                        ApiError::new(StatusCode::BAD_GATEWAY, format!("registry auth failed: {e}"))
                    })?;
                    if tresp.status().is_success() {
                        if let Ok(v) = tresp.json::<Value>().await {
                            token = v["token"]
                                .as_str()
                                .or_else(|| v["access_token"].as_str())
                                .map(str::to_string);
                            if token.is_some() {
                                continue;
                            }
                        }
                    }
                }
            }
        }
        final_resp = Some(resp);
        break;
    }

    let resp = final_resp.ok_or_else(|| ApiError::new(StatusCode::BAD_GATEWAY, "registry request failed"))?;
    let status = resp.status();
    if !status.is_success() {
        let msg = match status {
            reqwest::StatusCode::UNAUTHORIZED => format!(
                "registry {} rejected credentials (401); check the project's credentials for {}",
                parsed.auth_server, parsed.auth_server
            ),
            reqwest::StatusCode::FORBIDDEN => {
                format!("registry {} denied pull permission (403)", parsed.auth_server)
            }
            reqwest::StatusCode::NOT_FOUND => format!("image {:?} was not found (404)", body.image),
            reqwest::StatusCode::TOO_MANY_REQUESTS => {
                format!("registry {} rate-limited the request (429)", parsed.auth_server)
            }
            other => format!("registry {} returned {other}", parsed.auth_server),
        };
        return Err(ApiError::new(StatusCode::BAD_GATEWAY, msg));
    }

    let header_digest = resp
        .headers()
        .get("docker-content-digest")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, format!("reading manifest failed: {e}")))?;
    if bytes.len() > 4 * 1024 * 1024 {
        return Err(ApiError::new(StatusCode::BAD_GATEWAY, "registry manifest exceeds 4 MiB"));
    }
    let computed = {
        use sha2::{Digest, Sha256};
        let d = Sha256::digest(&bytes);
        format!("sha256:{}", d.iter().map(|b| format!("{b:02x}")).collect::<String>())
    };
    let digest = header_digest.unwrap_or(computed);
    let manifest: Value = serde_json::from_slice(&bytes)
        .map_err(|_| ApiError::new(StatusCode::BAD_GATEWAY, "registry returned invalid OCI manifest JSON"))?;

    let platforms: Vec<String> = manifest["manifests"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|m| {
                    let os = m["platform"]["os"].as_str()?;
                    let arch = m["platform"]["architecture"].as_str()?;
                    (os != "unknown").then(|| format!("{os}/{arch}"))
                })
                .collect()
        })
        .unwrap_or_default();

    let pinned = if parsed.auth_server == "docker.io" {
        format!("docker.io/{}@{digest}", parsed.repository)
    } else {
        format!("{}/{}@{digest}", parsed.registry_host, parsed.repository)
    };

    Ok(Json(json!({
        "image": body.image,
        "registry": parsed.auth_server,
        "repository": parsed.repository,
        "reference": parsed.reference,
        "digest": digest,
        "pinned": pinned,
        "authenticated": creds.is_some(),
        "platforms": platforms,
    })))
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
