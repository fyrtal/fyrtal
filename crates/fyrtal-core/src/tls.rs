//! The TLS listener agents connect to.
//!
//! The server presents a certificate from the platform CA under the names the
//! operator configured. A client may present a certificate from the same CA; if
//! it does and the certificate names a host, the connection is that host's.
//! Presenting none is allowed at this level, because a host that is registering
//! has none yet; every other route insists on one.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use axum::{Extension, Router};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::service::TowerToHyperService;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

use crate::agent_api::Peer;

/// The listener's own certificate is replaced daily and valid for a month, so a
/// control plane that runs for years never serves an expired one.
const SERVER_CERT_VALID_FOR: Duration = Duration::from_secs(30 * 24 * 3600);
const SERVER_CERT_RENEW_EVERY: Duration = Duration::from_secs(24 * 3600);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub fn server_config(platform: &fyrtal_pki::Ca, names: &[String]) -> Result<ServerConfig> {
    let leaf = fyrtal_pki::issue_server(platform, names, SERVER_CERT_VALID_FOR)?;
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut leaf.cert_pem.as_bytes())
        .collect::<Result<_, _>>()
        .context("reading the listener certificate")?;
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut leaf.key_pem.as_bytes())?
        .ok_or_else(|| anyhow!("the listener has no private key"))?;

    // Only the platform CA certifies hosts.
    let mut roots = RootCertStore::empty();
    for ca in rustls_pemfile::certs(&mut platform.cert_pem.as_bytes()) {
        roots.add(ca?)?;
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .allow_unauthenticated()
        .build()
        .context("building the host certificate verifier")?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

/// The host a verified client certificate belongs to, if it names one.
fn peer_of(certs: Option<&[CertificateDer<'_>]>) -> Peer {
    let host = certs
        .and_then(|c| c.first())
        .and_then(|cert| fyrtal_pki::dns_names(cert.as_ref()).ok())
        .and_then(|names| {
            names
                .iter()
                .find_map(|n| fyrtal_pki::host_id_of(n).and_then(|id| Uuid::parse_str(id).ok()))
        });
    Peer { host }
}

/// Serves `router` over TLS until the process ends.
pub async fn serve(listener: TcpListener, router: Router, platform: Arc<fyrtal_pki::Ca>, names: Vec<String>) -> Result<()> {
    let current = Arc::new(RwLock::new(Arc::new(server_config(&platform, &names)?)));

    let renewing = current.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(SERVER_CERT_RENEW_EVERY).await;
            match server_config(&platform, &names) {
                Ok(config) => {
                    if let Ok(mut guard) = renewing.write() {
                        *guard = Arc::new(config);
                    }
                }
                Err(e) => eprintln!("fyrtal-control: cannot renew the agent listener's certificate: {e:#}"),
            }
        }
    });

    loop {
        let (tcp, _) = match listener.accept().await {
            Ok(conn) => conn,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let config = current.read().map(|g| g.clone()).map_err(|_| anyhow!("listener state is poisoned"))?;
        let router = router.clone();
        tokio::spawn(async move {
            let accepted = tokio::time::timeout(HANDSHAKE_TIMEOUT, TlsAcceptor::from(config).accept(tcp)).await;
            let Ok(Ok(tls)) = accepted else {
                return; // not TLS, an untrusted certificate, or too slow
            };
            let peer = peer_of(tls.get_ref().1.peer_certificates());
            // Each connection gets its own copy of the routes, carrying who is connected.
            let service = TowerToHyperService::new(router.layer(Extension(peer)));
            let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(TokioIo::new(tls), service)
                .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn der(pem: &str) -> Vec<CertificateDer<'static>> {
        rustls_pemfile::certs(&mut pem.as_bytes()).collect::<Result<_, _>>().unwrap()
    }

    #[test]
    fn recognises_a_host_from_its_certificate() {
        let ca = fyrtal_pki::create_ca("platform").unwrap();
        let host = Uuid::new_v4();
        let request = fyrtal_pki::new_key_and_csr().unwrap();
        let identity = fyrtal_pki::host_identity(&host.simple().to_string());
        let signed = fyrtal_pki::sign_csr(&ca, &identity, &request.csr_pem, Duration::from_secs(60)).unwrap();
        assert_eq!(peer_of(Some(&der(&signed.cert_pem))).host, Some(host));
    }

    #[test]
    fn a_service_certificate_or_none_is_not_a_host() {
        let ca = fyrtal_pki::create_ca("project p1").unwrap();
        let leaf = fyrtal_pki::issue_leaf(&ca, "api.production.p1.fyrtal.internal", Duration::from_secs(60)).unwrap();
        assert_eq!(peer_of(Some(&der(&leaf.cert_pem))).host, None);
        assert_eq!(peer_of(None).host, None);
        assert_eq!(peer_of(Some(&[])).host, None);
    }

    #[test]
    fn builds_a_listener_configuration() {
        let ca = fyrtal_pki::create_ca("platform").unwrap();
        assert!(server_config(&ca, &["control.example.com".to_string()]).is_ok());
        assert!(server_config(&ca, &[]).is_err());
    }
}
