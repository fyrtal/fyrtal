//! The console and the API for people, over HTTPS under a public hostname.
//!
//! The plain listener stays for the machine itself and for development. When
//! the installation has a hostname for its console, this serves the same
//! routes over TLS, with a certificate obtained the same way as the ones for
//! customers' hostnames, and answers on port 80 only to prove ownership of the
//! name and to send browsers to HTTPS.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use axum::extract::{Path, State};
use axum::http::{header, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::service::TowerToHyperService;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use sqlx::Row;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::api::AppState;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const RENEW_BEFORE: i64 = 30 * 24 * 3600;
const STORED_SYNC_EVERY: Duration = Duration::from_secs(60);
const KEY_CONTEXT: &str = "console-key";

/// The console listener's current certificate; empty until the first one is issued.
pub type Slot = Arc<RwLock<Option<Arc<ServerConfig>>>>;

fn config(cert_pem: &str, key_pem: &str) -> Result<ServerConfig> {
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_pem.as_bytes())
        .collect::<Result<_, _>>()
        .context("reading the console certificate")?;
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_pem.as_bytes())?
        .ok_or_else(|| anyhow!("the console certificate has no private key"))?;
    let provider = fyrtal_pki::tls::pqc_public_provider();
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

/// Loads the console's certificate, obtaining a new one when there is none or
/// the stored one is close to its end. Does nothing without a console hostname.
pub async fn renew(state: &AppState) -> Result<()> {
    let Some(hostname) = state.console_hostname.as_deref() else {
        return Ok(());
    };
    let rows = sqlx::query("SELECT key, value FROM platform WHERE key IN ('console_cert', 'console_key', 'console_name')")
        .fetch_all(&state.pool)
        .await?;
    let get = |k: &str| rows.iter().find(|r| r.get::<String, _>("key") == k).map(|r| r.get::<String, _>("value"));
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs() as i64;
    let loaded = state.console_tls.read().map(|slot| slot.is_some()).unwrap_or(false);

    if let (Some(cert), Some(sealed), Some(name)) = (get("console_cert"), get("console_key"), get("console_name")) {
        if name == hostname {
            if let Ok(end) = fyrtal_pki::not_after(&cert) {
                // Always load any still-valid stored cert before attempting renewal so HTTPS stays up.
                if end > now && !loaded {
                    let key = String::from_utf8(state.master.open(&sealed, KEY_CONTEXT)?)?;
                    install(state, &cert, &key)?;
                }
                if end - now > RENEW_BEFORE {
                    return Ok(());
                }
            }
        }
    }
    // Not more than one attempt a minute: a name that does not point here yet
    // must not use up the certificate authority's limits.
    {
        let mut last = state.console_attempt.lock().map_err(|_| anyhow!("console state is poisoned"))?;
        if last.is_some_and(|at: std::time::Instant| at.elapsed() < Duration::from_secs(60)) {
            return Ok(());
        }
        *last = Some(std::time::Instant::now());
    }
    let (cert, key, _) = crate::public::issue_console(state, hostname).await?;
    let sealed = state.master.seal(key.as_bytes(), KEY_CONTEXT)?;
    let mut tx = state.pool.begin().await?;
    for (k, v) in [("console_cert", cert.as_str()), ("console_key", sealed.as_str()), ("console_name", hostname)] {
        sqlx::query("INSERT INTO platform (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value")
            .bind(k)
            .bind(v)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    install(state, &cert, &key)?;
    eprintln!("fyrtal-control: the console has a certificate for {hostname}");
    Ok(())
}

fn install(state: &AppState, cert: &str, key: &str) -> Result<()> {
    let built = Arc::new(config(cert, key)?);
    *state.console_tls.write().map_err(|_| anyhow!("console state is poisoned"))? = Some(built);
    Ok(())
}

/// Applies a stored console certificate to `slot` when it matches `expected_host`,
/// is unexpired at `now`, and differs from `last_cert` (or `slot` is still empty).
/// Returns `Ok(true)` when a new TLS configuration was installed.
fn apply_stored_cert(
    slot: &Slot,
    last_cert: &mut Option<String>,
    expected_host: &str,
    stored_name: Option<&str>,
    stored_cert: Option<&str>,
    stored_key: Option<&str>,
    now: i64,
) -> Result<bool> {
    let (Some(name), Some(cert), Some(key)) = (stored_name, stored_cert, stored_key) else {
        return Ok(false);
    };
    if name != expected_host {
        return Ok(false);
    }
    let loaded = slot.read().map(|g| g.is_some()).unwrap_or(false);
    if loaded && last_cert.as_deref() == Some(cert) {
        return Ok(false);
    }
    let end = match fyrtal_pki::not_after(cert) {
        Ok(ts) => ts,
        Err(_) => return Ok(false),
    };
    if end <= now {
        return Ok(false);
    }
    let built = Arc::new(config(cert, key)?);
    *slot.write().map_err(|_| anyhow!("console state is poisoned"))? = Some(built);
    *last_cert = Some(cert.to_string());
    Ok(true)
}

/// Read-only reload of the stored console TLS certificate from PostgreSQL.
/// Used by every replica (including passive HA replicas that do not run ACME
/// issuance) so they load the current certificate on startup and pick up
/// renewals performed by the active leader.
pub async fn sync_stored(state: &AppState, last_cert: &mut Option<String>) -> Result<bool> {
    let Some(hostname) = state.console_hostname.as_deref() else {
        return Ok(false);
    };
    let rows = sqlx::query("SELECT key, value FROM platform WHERE key IN ('console_cert', 'console_key', 'console_name')")
        .fetch_all(&state.pool)
        .await?;
    let get = |k: &str| rows.iter().find(|r| r.get::<String, _>("key") == k).map(|r| r.get::<String, _>("value"));
    let (Some(cert), Some(sealed), Some(name)) = (get("console_cert"), get("console_key"), get("console_name")) else {
        return Ok(false);
    };
    if name != hostname {
        return Ok(false);
    }
    let loaded = state.console_tls.read().map(|g| g.is_some()).unwrap_or(false);
    if loaded && last_cert.as_deref() == Some(cert.as_str()) {
        return Ok(false);
    }
    let key = String::from_utf8(state.master.open(&sealed, KEY_CONTEXT)?)?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs() as i64;
    apply_stored_cert(&state.console_tls, last_cert, hostname, Some(&name), Some(&cert), Some(&key), now)
}

/// Periodically reloads the stored console certificate on every replica so
/// passive HA replicas always serve a valid, up-to-date certificate.
pub async fn watch_stored(state: AppState) {
    let mut last_cert: Option<String> = None;
    loop {
        if let Err(e) = sync_stored(&state, &mut last_cert).await {
            eprintln!("fyrtal-control: console certificate reload failed: {e:#}");
        }
        tokio::time::sleep(STORED_SYNC_EVERY).await;
    }
}

async fn hsts(request: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let mut response = next.run(request).await;
    response.headers_mut().insert(
        header::STRICT_TRANSPORT_SECURITY,
        header::HeaderValue::from_static("max-age=31536000"),
    );
    response
}

/// Serves `router` over TLS until the process ends. Connections that arrive
/// before the first certificate is issued are closed.
pub async fn serve(listener: TcpListener, router: Router, slot: Slot) -> Result<()> {
    let router = router.layer(axum::middleware::from_fn(hsts));
    loop {
        let (tcp, _) = match listener.accept().await {
            Ok(conn) => conn,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(config) = slot.read().ok().and_then(|g| g.clone()) else {
            continue;
        };
        let router = router.clone();
        tokio::spawn(async move {
            let accepted = tokio::time::timeout(HANDSHAKE_TIMEOUT, TlsAcceptor::from(config).accept(tcp)).await;
            let Ok(Ok(tls)) = accepted else {
                return;
            };
            let service = TowerToHyperService::new(router);
            let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(TokioIo::new(tls), service)
                .await;
        });
    }
}

/// Port 80 of the console: challenge answers, and a redirect for everything else.
pub fn http_router(state: AppState) -> Router {
    Router::new()
        .route("/.well-known/acme-challenge/{token}", get(challenge))
        .fallback(to_https)
        .with_state(state)
}

async fn challenge(State(state): State<AppState>, Path(token): Path<String>) -> Response {
    let answer = sqlx::query("SELECT key_authorization FROM acme_challenges WHERE token = $1")
        .bind(&token)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten()
        .map(|r| r.get::<String, _>(0));
    match answer {
        Some(text) => ([(header::CONTENT_TYPE, "text/plain")], text).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn to_https(State(state): State<AppState>, uri: Uri) -> Response {
    match state.console_hostname.as_deref() {
        Some(host) => {
            let path = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
            (StatusCode::PERMANENT_REDIRECT, [(header::LOCATION, format!("https://{host}{path}"))]).into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_a_listener_from_a_certificate_and_its_key() {
        let ca = fyrtal_pki::create_ca("test").unwrap();
        let leaf = fyrtal_pki::issue_server(&ca, &["console.example.com".to_string()], Duration::from_secs(3600)).unwrap();
        assert!(config(&leaf.cert_pem, &leaf.key_pem).is_ok());
        let other = fyrtal_pki::issue_server(&ca, &["other.example.com".to_string()], Duration::from_secs(3600)).unwrap();
        assert!(config(&leaf.cert_pem, &other.key_pem).is_err(), "a key that does not match is refused");
    }

    #[test]
    fn stored_cert_sync_loads_rotates_and_skips_unchanged_mismatched_or_expired() {
        let ca = fyrtal_pki::create_ca("test").unwrap();
        let host = "console.example.com";
        let cert_a = fyrtal_pki::issue_server(&ca, &[host.to_string()], Duration::from_secs(7200)).unwrap();
        let cert_b = fyrtal_pki::issue_server(&ca, &[host.to_string()], Duration::from_secs(7200)).unwrap();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        let slot: Slot = Arc::new(RwLock::new(None));
        let mut last = None;

        // Mismatched hostname is ignored.
        assert!(!apply_stored_cert(&slot, &mut last, host, Some("other.example.com"), Some(&cert_a.cert_pem), Some(&cert_a.key_pem), now).unwrap());
        assert!(slot.read().unwrap().is_none());

        // Expired certificate (simulated by now far in the future) is ignored.
        assert!(!apply_stored_cert(&slot, &mut last, host, Some(host), Some(&cert_a.cert_pem), Some(&cert_a.key_pem), now + 100_000).unwrap());
        assert!(slot.read().unwrap().is_none());

        // Valid cert A populates the slot.
        assert!(apply_stored_cert(&slot, &mut last, host, Some(host), Some(&cert_a.cert_pem), Some(&cert_a.key_pem), now).unwrap());
        assert!(slot.read().unwrap().is_some());

        // Repeating cert A is a no-op.
        assert!(!apply_stored_cert(&slot, &mut last, host, Some(host), Some(&cert_a.cert_pem), Some(&cert_a.key_pem), now).unwrap());

        // Rotating to cert B replaces the slot.
        assert!(apply_stored_cert(&slot, &mut last, host, Some(host), Some(&cert_b.cert_pem), Some(&cert_b.key_pem), now).unwrap());
        assert_eq!(last.as_deref(), Some(cert_b.cert_pem.as_str()));
    }
}
