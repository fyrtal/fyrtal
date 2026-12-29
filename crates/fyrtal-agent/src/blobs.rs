//! Host-to-host content-addressed OCI blob peer cache over Post-Quantum mTLS.
//!
//! Serves already-verified layer/config blobs from `<state_dir>/images/blobs/sha256/<hex>`
//! exclusively to peer Fyrtal hosts authenticated by the Platform CA.
//!
//! Security model:
//! - Mutual TLS 1.3 with Post-Quantum key exchange (`X25519MLKEM768` / `MLKEM1024`),
//!   client certificate strictly verified against `platform-ca.pem`.
//! - Serves ONLY `GET /v2/blobs/sha256:<64-lowercase-hex>` — no directory listing,
//!   no tag/manifest lookup, no path traversal.
//! - Calling hosts ALWAYS authenticate against the upstream registry for the image
//!   manifest first (proving project authorization) and verify the SHA-256 digest of
//!   every byte received from a peer.

use std::fs;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{anyhow, Context, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as AsyncBufReader};
use tokio::net::TcpListener;
use tokio::sync::{RwLock, Semaphore};
use tokio_rustls::TlsAcceptor;

/// Maximum concurrent peer blob downloads served by one host.
const MAX_PEER_STREAMS: usize = 16;
/// Maximum HTTP request header line length.
const MAX_REQUEST_LINE: usize = 1024;

/// Validates `GET /v2/blobs/sha256:<64-hex> HTTP/1.1` and returns the 64-char hex digest.
pub fn parse_blob_request(request_line: &str) -> Option<&str> {
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    let _version = parts.next()?;
    if method != "GET" && method != "HEAD" {
        return None;
    }
    let hex = target.strip_prefix("/v2/blobs/sha256:")?;
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    Some(hex)
}

fn load_tls_acceptor(ca_path: &Path, identity_path: &Path) -> Result<TlsAcceptor> {
    let ca_bytes = fs::read(ca_path).with_context(|| format!("reading {}", ca_path.display()))?;
    let mut roots = RootCertStore::empty();
    let mut ca_reader = BufReader::new(ca_bytes.as_slice());
    for cert in rustls_pemfile::certs(&mut ca_reader) {
        let cert = cert.context("parsing platform CA cert")?;
        roots.add(cert).context("adding platform CA to root store")?;
    }
    if roots.is_empty() {
        return Err(anyhow!("no certificates found in {}", ca_path.display()));
    }

    let id_bytes = fs::read(identity_path)
        .with_context(|| format!("reading host identity {}", identity_path.display()))?;
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut BufReader::new(id_bytes.as_slice()))
        .collect::<std::result::Result<_, _>>()
        .context("parsing host certificate chain")?;
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut BufReader::new(id_bytes.as_slice()))
        .context("parsing host private key")?
        .ok_or_else(|| anyhow!("no private key in {}", identity_path.display()))?;

    let verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        fyrtal_pki::tls::pqc_mtls_provider(),
    )
    .build()
    .context("building mTLS client verifier")?;

    let config = ServerConfig::builder_with_provider(fyrtal_pki::tls::pqc_mtls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("configuring TLS 1.3")?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .context("loading host certificate and key")?;

    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Runs the host-to-host peer blob cache server until aborted.
/// Automatically reloads the TLS acceptor whenever `host-identity.pem` rotates.
pub async fn serve(
    listen: SocketAddr,
    blobs_dir: PathBuf,
    ca_path: PathBuf,
    identity_path: PathBuf,
) -> Result<()> {
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("binding blob peer cache on {listen}"))?;
    eprintln!("fyrtal-agent: peer OCI blob cache listening on https://{listen} (mTLS)");

    let acceptor: Arc<RwLock<Option<(SystemTime, TlsAcceptor)>>> = Arc::new(RwLock::new(None));
    let sem = Arc::new(Semaphore::new(MAX_PEER_STREAMS));

    loop {
        let (tcp, _peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("fyrtal-agent: blob peer accept error: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = sem.clone().try_acquire_owned() else {
            drop(tcp);
            continue;
        };
        let blobs_dir = blobs_dir.clone();
        let ca_path = ca_path.clone();
        let identity_path = identity_path.clone();
        let acceptor_cache = acceptor.clone();

        tokio::spawn(async move {
            let _permit = permit;
            let tls_acceptor = match current_acceptor(&acceptor_cache, &ca_path, &identity_path).await {
                Ok(a) => a,
                Err(_) => return,
            };
            let Ok(Ok(stream)) =
                tokio::time::timeout(Duration::from_secs(10), tls_acceptor.accept(tcp)).await
            else {
                return;
            };
            let _ = handle_connection(stream, &blobs_dir).await;
        });
    }
}

async fn current_acceptor(
    cache: &Arc<RwLock<Option<(SystemTime, TlsAcceptor)>>>,
    ca_path: &Path,
    identity_path: &Path,
) -> Result<TlsAcceptor> {
    let mtime = fs::metadata(identity_path)
        .and_then(|m| m.modified())
        .unwrap_or(SystemTime::UNIX_EPOCH);
    {
        let guard = cache.read().await;
        if let Some((cached_mtime, acc)) = guard.as_ref() {
            if *cached_mtime == mtime {
                return Ok(acc.clone());
            }
        }
    }
    let fresh = load_tls_acceptor(ca_path, identity_path)?;
    *cache.write().await = Some((mtime, fresh.clone()));
    Ok(fresh)
}

async fn handle_connection<S>(stream: S, blobs_dir: &Path) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut reader = AsyncBufReader::new(stream);
    let mut line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut line)).await??;
    if n == 0 || line.len() > MAX_REQUEST_LINE {
        return Ok(());
    }
    let is_head = line.starts_with("HEAD ");
    // Drain request headers (bounded).
    for _ in 0..32 {
        let mut hdr = String::new();
        let m = tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut hdr)).await??;
        if m == 0 || hdr == "\r\n" || hdr == "\n" {
            break;
        }
    }
    let mut stream = reader.into_inner();
    let Some(hex) = parse_blob_request(line.trim()) else {
        stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await?;
        return Ok(());
    };
    let blob_path = blobs_dir.join(hex);
    let Ok(mut file) = tokio::fs::File::open(&blob_path).await else {
        stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await?;
        return Ok(());
    };
    let len = file.metadata().await?.len();
    let header = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: application/octet-stream\r\n\
         Content-Length: {len}\r\n\
         Docker-Content-Digest: sha256:{hex}\r\n\
         Cache-Control: public, immutable\r\n\
         Connection: close\r\n\r\n"
    );
    stream.write_all(header.as_bytes()).await?;
    if !is_head {
        tokio::io::copy(&mut file, &mut stream).await?;
    }
    stream.shutdown().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_only_strict_sha256_blob_requests() {
        let hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(
            parse_blob_request(&format!("GET /v2/blobs/sha256:{hex} HTTP/1.1")),
            Some(hex)
        );
        assert_eq!(
            parse_blob_request(&format!("HEAD /v2/blobs/sha256:{hex} HTTP/1.1")),
            Some(hex)
        );
        for bad in [
            "POST /v2/blobs/sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef HTTP/1.1",
            "GET /v2/blobs/sha256:../etc/passwd HTTP/1.1",
            "GET /v2/blobs/sha256:ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789 HTTP/1.1",
            "GET /v2/blobs/sha256:short HTTP/1.1",
            "GET /v2/catalog HTTP/1.1",
        ] {
            assert_eq!(parse_blob_request(bad), None, "{bad}");
        }
    }
}
