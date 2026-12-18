//! Public hostnames: their certificates and the table the edges route by.
//!
//! A public connection is never decrypted on the way: the edge reads the
//! server name and passes the bytes to the pod's supervisor, which holds the
//! hostname's certificate. So the certificate and its key are obtained here
//! and handed to the hosts that run the service, like secrets.
//!
//! Certificates come from a public certificate authority through ACME when one
//! is configured. Without one, they come from a certificate authority this
//! installation makes for itself. Browsers do not trust it; it exists so that
//! every other part of the path can be built and tested without a public name.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::http::StatusCode;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::api::{ApiError, ApiResult, AppState};
use crate::db;

/// Certificates are replaced when they have this long left.
const RENEW_BEFORE_DAYS: f64 = 30.0;
/// How long this installation's own certificates last.
const OWN_CERTIFICATE_VALID_FOR: Duration = Duration::from_secs(90 * 24 * 3600);
const CHECK_EVERY: Duration = Duration::from_secs(5);
/// After a challenge answer is handed to the hosts, their edges need a moment to load it.
const EDGE_RELOAD_MARGIN: Duration = Duration::from_secs(2);

/// The public certificate authority to use, when one is configured.
pub struct Acme {
    pub client: fyrtal_acme::Client,
    pub directory: String,
    pub contact: Option<String>,
}

fn key_context(hostname: &str) -> String {
    format!("public-key:{hostname}")
}

fn internal(what: &str, e: anyhow::Error) -> ApiError {
    eprintln!("fyrtal-control: {what}: {e:#}");
    ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

/// The certificates a service's pods present to the public, with their keys.
pub async fn certificates(state: &AppState, project: Uuid, service: &str) -> ApiResult<Vec<Value>> {
    let rows = sqlx::query(
        "SELECT hostname, cert_pem, key_sealed FROM hostnames
         WHERE project_id = $1 AND service = $2 AND cert_pem IS NOT NULL AND key_sealed IS NOT NULL ORDER BY hostname",
    )
    .bind(project)
    .bind(service)
    .fetch_all(&state.pool)
    .await?;
    let mut certs = Vec::new();
    for r in rows {
        let hostname: String = r.get("hostname");
        let key = state
            .master
            .open(&r.get::<String, _>("key_sealed"), &key_context(&hostname))
            .and_then(|bytes| Ok(String::from_utf8(bytes)?))
            .map_err(|e| internal("cannot open a public key", e))?;
        certs.push(json!({ "hostname": hostname, "cert_pem": r.get::<String, _>("cert_pem"), "key_pem": key }));
    }
    Ok(certs)
}

/// What every edge needs: where each public hostname is served, and the
/// answers to challenges from certificate authorities.
pub async fn edge_table(state: &AppState) -> ApiResult<Value> {
    // A hostname is routed once its pods can present a certificate for it.
    let names = sqlx::query("SELECT hostname, project_id, service FROM hostnames WHERE cert_pem IS NOT NULL ORDER BY hostname")
        .fetch_all(&state.pool)
        .await?;
    let projects: Vec<Uuid> = names.iter().map(|r| r.get("project_id")).collect();
    let serving =
        crate::agent_api::serving(state, "p.project_id = ANY($1)", &projects, fyrtal_spec::pod::PUBLIC_PORT).await?;
    let mut routes = serde_json::Map::new();
    for r in &names {
        let addrs = serving
            .get(&(r.get("project_id"), r.get("service")))
            .cloned()
            .unwrap_or_default();
        routes.insert(r.get("hostname"), json!(addrs));
    }
    let challenges: serde_json::Map<String, Value> = sqlx::query("SELECT token, key_authorization FROM acme_challenges")
        .fetch_all(&state.pool)
        .await?
        .iter()
        .map(|r| (r.get("token"), json!(r.get::<String, _>("key_authorization"))))
        .collect();
    // Always read the latest key ring from DB (cheap 3-row lookup on edge_generation bumps)
    // so multi-replica control planes stay consistent right after a rotation.
    let ring = match db::edge_keys(&state.pool, &state.master).await {
        Ok(fresh) => {
            if let Ok(mut guard) = state.edge_keys.write() {
                *guard = fresh.clone();
            }
            fresh
        }
        Err(_) => state
            .edge_keys
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone(),
    };
    // The key goes to every host with the table: edges sign with `key`, pods verify
    // against both `key` and `previous_key` during rotation overlap.
    let mut out = json!({
        "routes": routes,
        "challenges": challenges,
        "key": ring.current,
    });
    if let Some(prev) = ring.previous {
        out["previous_key"] = json!(prev);
    }
    Ok(out)
}

/// Periodically rotates the installation's `edge.key` on the leader control plane.
/// Each rotation promotes the previous key into `previous_key` and bumps `edge_generation`
/// so edges and pods accept both keys seamlessly with zero dropped connections.
pub async fn run_edge_key_rotator(state: AppState, interval: Duration) {
    let check_every = interval.min(Duration::from_secs(60)).max(Duration::from_secs(5));
    let interval_secs = interval.as_secs() as i64;
    loop {
        tokio::time::sleep(check_every).await;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let due = match db::edge_keys(&state.pool, &state.master).await {
            Ok(ring) => now.saturating_sub(ring.rotated_at) >= interval_secs,
            Err(e) => {
                eprintln!("fyrtal-control: edge key check failed: {e:#}");
                continue;
            }
        };
        if !due {
            continue;
        }
        match db::rotate_edge_key(&state.pool, &state.master).await {
            Ok(ring) => {
                if let Ok(mut guard) = state.edge_keys.write() {
                    *guard = ring;
                }
                state.changed.notify_waiters();
                eprintln!("fyrtal-control: rotated edge signing key (dual-key overlap active)");
            }
            Err(e) => eprintln!("fyrtal-control: edge key rotation failed: {e:#}"),
        }
    }
}

/// This installation's own certificate authority for public names.
pub async fn own_ca(state: &AppState) -> Result<fyrtal_pki::Ca> {
    db::stored_ca(&state.pool, &state.master, "public_ca", "public names (not publicly trusted)").await
}

struct Issued {
    cert_pem: String,
    key_pem: String,
    not_after: i64,
    issuer: &'static str,
}

/// Obtains a certificate for one hostname.
async fn issue(state: &AppState, project: Option<Uuid>, hostname: &str, wait_for_edges: bool) -> Result<Issued> {
    let names = [hostname.to_string()];
    let Some(acme) = &state.acme else {
        let leaf = fyrtal_pki::issue_server(&own_ca(state).await?, &names, OWN_CERTIFICATE_VALID_FOR)?;
        return Ok(Issued {
            cert_pem: leaf.cert_pem,
            key_pem: leaf.key_pem,
            not_after: leaf.not_after,
            issuer: "own",
        });
    };
    let account = account(state, acme).await?;
    let (key_pem, csr) = fyrtal_pki::new_key_and_public_csr(&names)?;
    let cert_pem = acme
        .client
        .order(&account, &names, &Challenges { state, project, wait_for_edges }, &csr)
        .await?;
    let dns = fyrtal_pki::leaf_dns_names(&cert_pem)?;
    if !dns.iter().any(|n| n.eq_ignore_ascii_case(hostname)) {
        anyhow::bail!("the certificate returned by ACME does not cover {hostname:?}");
    }
    Ok(Issued {
        not_after: fyrtal_pki::not_after(&cert_pem)?,
        cert_pem,
        key_pem,
        issuer: "acme",
    })
}

/// The account at the certificate authority, registered on first use.
async fn account(state: &AppState, acme: &Acme) -> Result<fyrtal_acme::Account> {
    let context = format!("acme-account:{}", acme.directory);
    let stored: Option<String> = sqlx::query("SELECT value FROM platform WHERE key = 'acme_account'")
        .fetch_optional(&state.pool)
        .await?
        .map(|r| r.get(0));
    // An account made at another directory is of no use at this one; the
    // context it was sealed under tells them apart.
    if let Some(account) = stored.and_then(|sealed| state.master.open(&sealed, &context).ok()) {
        return Ok(serde_json::from_slice(&account)?);
    }
    let account = acme.client.register(acme.contact.as_deref()).await.context("registering with the certificate authority")?;
    let sealed = state.master.seal(&serde_json::to_vec(&account)?, &context)?;
    sqlx::query("INSERT INTO platform (key, value) VALUES ('acme_account', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value")
        .bind(sealed)
        .execute(&state.pool)
        .await?;
    eprintln!("fyrtal-control: registered an account at {}", acme.directory);
    Ok(account)
}

/// Puts challenge answers where the certificate authority will look for them:
/// on every edge, on the console's own listener, or in the built-in DNS-01 responder.
struct Challenges<'s> {
    state: &'s AppState,
    /// Owning project (or `None` for the console's own hostname), used to derive the DNS-01 CNAME label.
    project: Option<Uuid>,
    /// True for app hostnames served by fleet edges; false for the console's own port-80 listener.
    wait_for_edges: bool,
}

impl Challenges<'_> {
    async fn set(&self, token: &str, key_authorization: Option<&str>) -> Result<()> {
        let mut tx = self.state.pool.begin().await?;
        match key_authorization {
            Some(value) => {
                sqlx::query(
                    "INSERT INTO acme_challenges (token, key_authorization) VALUES ($1, $2)
                     ON CONFLICT (token) DO UPDATE SET key_authorization = EXCLUDED.key_authorization, created_at = now()",
                )
                .bind(token)
                .bind(value)
                .execute(&mut *tx)
                .await?;
            }
            None => {
                sqlx::query("DELETE FROM acme_challenges WHERE token = $1").bind(token).execute(&mut *tx).await?;
            }
        }
        // Only the edges need to know; no host fetches its pods again for this.
        if self.wait_for_edges {
            db::bump_edge(&mut tx).await?;
        }
        tx.commit().await?;
        if self.wait_for_edges {
            self.state.changed.notify_waiters();
        }
        Ok(())
    }
}

impl fyrtal_acme::Solver for Challenges<'_> {
    fn present<'a>(
        &'a self,
        _hostname: &'a str,
        token: &'a str,
        key_authorization: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            self.set(token, Some(key_authorization)).await?;
            if !self.wait_for_edges {
                // Console port 80 reads directly from PostgreSQL; no fleet edge propagation needed.
                return Ok(());
            }
            // The authority may ask any edge, so all dedicated edge hosts (or all hosts when
            // edges are co-located on compute hosts) must have the answer.
            for _ in 0..60 {
                let row = sqlx::query(sqlx::AssertSqlSafe(format!(
                    "WITH online AS (
                        SELECT role, ({edge_behind}) AS behind
                        FROM hosts h WHERE h.last_seen_at > now() - make_interval(secs => $1)
                     ),
                     targets AS (
                        SELECT behind FROM online
                        WHERE CASE WHEN EXISTS (SELECT 1 FROM online WHERE role = 'edge')
                                   THEN role = 'edge' ELSE true END
                     )
                     SELECT count(*) AS total, count(*) FILTER (WHERE behind) AS behind FROM targets",
                    edge_behind = db::EDGE_BEHIND
                )))
                .bind(db::HOST_SEEN_WITHIN_SECS as f64)
                .fetch_one(&self.state.pool)
                .await?;
                let total: i64 = row.get("total");
                let behind: i64 = row.get("behind");
                if total == 0 {
                    anyhow::bail!("no host is online to serve the ACME challenge");
                }
                if behind == 0 {
                    tokio::time::sleep(EDGE_RELOAD_MARGIN).await;
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            anyhow::bail!("some hosts did not take the challenge answer within 30 seconds")
        })
    }

    fn cleanup<'a>(&'a self, token: &'a str) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            if let Err(e) = self.set(token, None).await {
                eprintln!("fyrtal-control: cannot remove a challenge answer: {e:#}");
            }
        })
    }

    fn preferred_kind<'a>(
        &'a self,
        hostname: &'a str,
    ) -> Pin<Box<dyn Future<Output = fyrtal_acme::ChallengeKind> + Send + 'a>> {
        Box::pin(async move {
            let Some(zone) = self.state.acme_dns_zone.as_deref() else {
                return fyrtal_acme::ChallengeKind::Http01;
            };
            let expected = crate::acme_dns::target(zone, self.project, hostname);
            if crate::acme_dns::cname_points_to(hostname, &expected, self.state.acme_dns_resolver).await {
                fyrtal_acme::ChallengeKind::Dns01
            } else {
                fyrtal_acme::ChallengeKind::Http01
            }
        })
    }

    fn present_dns01<'a>(
        &'a self,
        hostname: &'a str,
        txt_value: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            if self.state.acme_dns_zone.is_none() {
                anyhow::bail!("DNS-01 validation requires --acme-dns-zone to be configured");
            }
            let lbl = crate::acme_dns::label(self.project, hostname);
            sqlx::query(
                "INSERT INTO acme_dns_challenges (label, txt_value) VALUES ($1, $2)
                 ON CONFLICT (label, txt_value) DO UPDATE SET created_at = now()",
            )
            .bind(&lbl)
            .bind(txt_value)
            .execute(&self.state.pool)
            .await?;
            Ok(())
        })
    }

    fn cleanup_dns01<'a>(
        &'a self,
        hostname: &'a str,
        txt_value: &'a str,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            let lbl = crate::acme_dns::label(self.project, hostname);
            if let Err(e) = sqlx::query("DELETE FROM acme_dns_challenges WHERE label = $1 AND txt_value = $2")
                .bind(&lbl)
                .bind(txt_value)
                .execute(&self.state.pool)
                .await
            {
                eprintln!("fyrtal-control: cannot remove a DNS-01 challenge answer: {e:#}");
            }
        })
    }
}

/// Keeps every hostname's certificate present and fresh. Runs until the process ends.
pub async fn run(state: AppState) {
    let mut last_pruned = std::time::Instant::now();
    // Load/renew console TLS immediately on startup before sleeping.
    if let Err(e) = crate::console::renew(&state).await {
        eprintln!("fyrtal-control: cannot renew the console's certificate: {e:#}");
    }
    loop {
        tokio::select! {
            _ = state.certificates.notified() => {}
            _ = tokio::time::sleep(CHECK_EVERY) => {}
        }
        // Samples of what pods used are kept for an hour; stale ACME challenges too.
        if last_pruned.elapsed() > Duration::from_secs(60) {
            last_pruned = std::time::Instant::now();
            let _ = sqlx::query("DELETE FROM pod_samples WHERE at < now() - interval '1 hour'").execute(&state.pool).await;
            let _ = sqlx::query("DELETE FROM acme_challenges WHERE created_at < now() - interval '1 hour'").execute(&state.pool).await;
            let _ = sqlx::query("DELETE FROM acme_dns_challenges WHERE created_at < now() - interval '1 hour'").execute(&state.pool).await;
        }
        if let Err(e) = crate::console::renew(&state).await {
            eprintln!("fyrtal-control: cannot renew the console's certificate: {e:#}");
        }
        if let Err(e) = renew_due(&state).await {
            eprintln!("fyrtal-control: certificate pass failed: {e:#}");
        }
    }
}

async fn renew_due(state: &AppState) -> Result<()> {
    let due: Vec<(String, Uuid)> = sqlx::query(
        "SELECT hostname, project_id FROM hostnames
         WHERE (cert_pem IS NULL OR not_after < now() + make_interval(days => $1)) AND next_attempt_at <= now()
         ORDER BY created_at LIMIT 5",
    )
    .bind(RENEW_BEFORE_DAYS as i32)
    .fetch_all(&state.pool)
    .await?
    .iter()
    .map(|r| (r.get(0), r.get(1)))
    .collect();
    let now_secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    for (hostname, project) in due {
        match issue(state, Some(project), &hostname, true).await {
            Ok(issued) => {
                let sealed = state.master.seal(issued.key_pem.as_bytes(), &key_context(&hostname))?;
                // Prevent tight renewal loops on short-lived certificates (<= RENEW_BEFORE_DAYS):
                // wait until 2/3 of the certificate's remaining lifetime has elapsed.
                let lifetime = (issued.not_after - now_secs).max(0);
                let next_try = if lifetime <= (RENEW_BEFORE_DAYS as i64) * 86400 {
                    now_secs + (lifetime * 2 / 3).max(60)
                } else {
                    now_secs
                };
                let mut tx = state.pool.begin().await?;
                let updated = sqlx::query(
                    "UPDATE hostnames SET cert_pem = $2, key_sealed = $3, not_after = to_timestamp($4), issuer = $5,
                            state = 'issued', error = NULL, attempts = 0, next_attempt_at = to_timestamp($6)
                     WHERE hostname = $1 AND project_id = $7",
                )
                .bind(&hostname)
                .bind(&issued.cert_pem)
                .bind(sealed)
                .bind(issued.not_after as f64)
                .bind(issued.issuer)
                .bind(next_try as f64)
                .bind(project)
                .execute(&mut *tx)
                .await?
                .rows_affected();
                if updated > 0 {
                    db::audit(&mut tx, None, "system", "certificate.issue", &hostname, json!({ "issuer": issued.issuer })).await?;
                    // The hostname's pods get the certificate, and every edge the route.
                    db::bump_for_project(&mut tx, project).await?;
                }
                tx.commit().await?;
                if updated > 0 {
                    state.changed.notify_waiters();
                    eprintln!("fyrtal-control: certificate for {hostname} issued ({})", issued.issuer);
                }
            }
            Err(e) => {
                let message = format!("{e:#}");
                eprintln!("fyrtal-control: no certificate for {hostname}: {message}");
                // One minute, then doubling up to six hours: a name that does not
                // point here yet must not use up the authority's limits.
                sqlx::query(
                    "UPDATE hostnames SET error = $2, attempts = attempts + 1,
                            state = CASE WHEN cert_pem IS NULL THEN 'failed' ELSE state END,
                            next_attempt_at = now() + make_interval(secs => LEAST(60 * power(2, LEAST(attempts, 12)), 21600))
                     WHERE hostname = $1 AND project_id = $3",
                )
                .bind(&hostname)
                .bind(&message)
                .bind(project)
                .execute(&state.pool)
                .await?;
            }
        }
    }
    Ok(())
}

/// Issues a certificate for the console's own hostname without waiting for fleet edges.
pub async fn issue_console(state: &AppState, hostname: &str) -> Result<(String, String, i64)> {
    let issued = issue(state, None, hostname, false).await?;
    Ok((issued.cert_pem, issued.key_pem, issued.not_after))
}
