//! The pod's door to the internet.
//!
//! A public connection reaches the pod from an edge, which has read the
//! server name and passed everything else on untouched. Here it is decrypted,
//! with the hostname's public certificate and without asking the caller for
//! one, and its requests are passed to the application as plain HTTP. Between
//! the browser and this process the bytes are encrypted once; nothing in
//! between can read them.
//!
//! The application has to know who is calling: to limit how often one address
//! may try a password, to log, to decide by country. Its own peer is always
//! this process, so every request is given the caller's address in
//! `X-Forwarded-For` and `X-Real-IP`, and `X-Forwarded-Proto: https`. Whatever
//! the caller sent under those names is removed first, so an application can
//! believe them.
//!
//! The address comes from the edge, in a PROXY protocol header that starts
//! every connection. This port can be reached by others than the edge, so the
//! header is believed only with the edge's signature on it: a keyed digest
//! over the time and the addresses, made with a key the installation gives to
//! its edges and its pods and to nobody else. A connection without a good one
//! is closed.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use fyrtal_spec::pod::PublicRoute;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{HeaderName, HeaderValue, HOST, UPGRADE};
use hyper::{Request, Response, StatusCode, Uri, Version};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::logs::{note, Log};
use crate::stats::{Counted, Flow};

/// Path-routing and protocol settings for the public listener.
#[derive(Clone, Default)]
pub struct RouterConfig {
    /// This pod's own mTLS identity (routes targeting this identity go to the local `app` socket).
    pub self_identity: String,
    /// Whether the local container speaks cleartext HTTP/2 (h2c / gRPC).
    pub self_h2c: bool,
    /// Optional path-prefix routes across services of the same project.
    pub routes: Vec<PublicRoute>,
    /// Live mesh state (certificates + peer service endpoints) for cross-service path routing.
    pub mesh: crate::mesh::Shared,
    /// Shared mTLS tunnel pool to peer services.
    pub tunnels: Arc<crate::mesh::Tunnels>,
    /// Round-robin counter for peer endpoints.
    pub rr: Arc<AtomicUsize>,
    /// Where requests are counted by status and duration.
    pub http: Arc<crate::stats::Http>,
    /// This pod's host `/64` IPv6 prefix so cross-service path routes prefer co-located pods.
    pub local_prefix: Option<[u8; 8]>,
}

const RELOAD_EVERY: Duration = Duration::from_secs(2);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(60);
const HTTP2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const HTTP2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_CONNECTIONS: usize = 8192;
const MAX_IDLE_HTTP1: usize = 32;
const MAX_IDLE_PEER_HTTP1: usize = 16;
const MAX_PEER_SLOTS: usize = 64;
const HTTP1_IDLE_TTL: Duration = Duration::from_secs(60);
const PROXY_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
/// The addition to the header that carries the edge's signature; see the edge's `proxy.rs`.
const SIGNATURE_TLV: u8 = 0xE1;
const SIGNED_AS: &[u8] = b"fyrtal-edge-v1";
/// How far the edge's clock and this one may differ, and so for how long an overheard signature could be used again.
const SIGNATURE_AGE: u64 = 120;
/// A caller has this long to send a request's first lines.
const REQUEST_HEAD_TIMEOUT: Duration = Duration::from_secs(30);
/// What a caller may have sent to pass itself off as someone else.
const CALLERS_OWN: [&str; 5] = ["x-forwarded-for", "x-real-ip", "x-forwarded-proto", "x-forwarded-host", "forwarded"];

/// One hostname's certificate, as the agent stores it for the pod.
#[derive(Deserialize)]
struct Entry {
    hostname: String,
    cert_pem: String,
    key_pem: String,
}

type Shared = Arc<RwLock<Option<TlsAcceptor>>>;

#[derive(Debug)]
struct WildcardSniResolver {
    exact: HashMap<String, Arc<CertifiedKey>>,
    wildcard: HashMap<String, Arc<CertifiedKey>>,
}

impl ResolvesServerCert for WildcardSniResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name()?.trim_end_matches('.').to_ascii_lowercase();
        if let Some(cert) = self.exact.get(&sni) {
            return Some(cert.clone());
        }
        if let Some((_, parent)) = sni.split_once('.') {
            if let Some(cert) = self.wildcard.get(parent) {
                return Some(cert.clone());
            }
        }
        None
    }
}

/// Builds the SNI certificate resolver from `public.json` (supporting exact and `*.parent` wildcards).
fn build_sni_resolver(json: &[u8]) -> Result<(Arc<rustls::crypto::CryptoProvider>, Arc<dyn ResolvesServerCert>)> {
    let entries: Vec<Entry> = serde_json::from_slice(json).context("reading the public certificates")?;
    if entries.is_empty() {
        bail!("no public certificate yet");
    }
    let provider = fyrtal_pki::tls::pqc_public_provider();
    let mut exact = HashMap::new();
    let mut wildcard = HashMap::new();
    for e in &entries {
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut e.cert_pem.as_bytes())
            .collect::<Result<_, _>>()
            .with_context(|| format!("reading the certificate for {}", e.hostname))?;
        let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut e.key_pem.as_bytes())?
            .ok_or_else(|| anyhow!("no private key for {}", e.hostname))?;
        let signing = provider.key_provider.load_private_key(key)?;
        let certified = CertifiedKey::new(certs, signing);
        certified
            .keys_match()
            .with_context(|| format!("certificate and key for {} do not match", e.hostname))?;
        let name = e.hostname.trim_end_matches('.').to_ascii_lowercase();
        let certified = Arc::new(certified);
        if let Some(parent) = name.strip_prefix("*.") {
            wildcard.insert(parent.to_string(), certified);
        } else {
            exact.insert(name, certified);
        }
    }
    Ok((provider, Arc::new(WildcardSniResolver { exact, wildcard })))
}

/// Builds the listener's settings: one certificate per hostname, chosen by the
/// name the caller asks for. A caller that asks for no known name is refused.
fn acceptor(json: &[u8]) -> Result<TlsAcceptor> {
    let (provider, by_name) = build_sni_resolver(json)?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .with_no_client_auth()
        .with_cert_resolver(by_name);
    // Offer HTTP/2 and HTTP/1.1 to public clients; the supervisor translates
    // transparently to HTTP/1.1 or h2c/gRPC on the upstream leg.
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Builds the QUIC / HTTP/3 TLS 1.3 `ServerConfig` sharing the same SNI certificates.
pub(crate) fn quic_tls_config(json: &[u8]) -> Result<Arc<ServerConfig>> {
    let (provider, by_name) = build_sni_resolver(json)?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(by_name);
    config.max_early_data_size = 0;
    config.alpn_protocols = vec![b"h3".to_vec()];
    Ok(Arc::new(config))
}

type FileStamp = (SystemTime, u64, u64);

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let m = std::fs::metadata(path).ok()?;
    Some((m.modified().ok()?, m.len(), m.ino()))
}

async fn reload_loop(path: PathBuf, shared: Shared, log: Log, reload: Arc<tokio::sync::Notify>) {
    let mut loaded: Option<Option<FileStamp>> = None;
    loop {
        let stamp = file_stamp(&path);
        if loaded != Some(stamp) {
            loaded = Some(stamp);
            if stamp.is_none() {
                if let Ok(mut guard) = shared.write() {
                    if guard.take().is_some() {
                        note(&log, "public", "public certificates removed; the pod no longer serves public traffic");
                    }
                }
            } else {
                let built = std::fs::read(&path).map_err(anyhow::Error::from).and_then(|bytes| acceptor(&bytes));
                match built {
                    Ok(acceptor) => {
                        let first = shared.read().map(|g| g.is_none()).unwrap_or(false);
                        if let Ok(mut guard) = shared.write() {
                            *guard = Some(acceptor);
                        }
                        note(&log, "public", if first { "public certificate loaded; the pod is reachable from the edge" } else { "public certificate reloaded" });
                    }
                    Err(e) => note(&log, "public", &format!("cannot use the public certificate: {e:#}")),
                }
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(RELOAD_EVERY) => {}
            _ = reload.notified() => {}
        }
    }
}

/// Reads the PROXY protocol header an edge sends first, checks the edge's
/// signature on it against any active key in `keys`, and returns the caller's address.
async fn read_proxy_header_any<R: AsyncRead + Unpin>(stream: &mut R, keys: &[Vec<u8>], now_secs: u64) -> Result<SocketAddr> {
    let mut head = [0u8; 16];
    stream.read_exact(&mut head).await.context("the connection ended before its header")?;
    // Only "this connection is on behalf of that caller" is accepted; the edge sends nothing else.
    if &head[..12] != PROXY_SIGNATURE || head[12] != 0x21 {
        bail!("the connection did not come through an edge");
    }
    let len = usize::from(u16::from_be_bytes([head[14], head[15]]));
    if len > 512 {
        bail!("the edge's header is too long");
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await.context("the connection ended inside its header")?;
    let (addresses, caller) = match head[13] {
        0x11 if len >= 12 => {
            let ip = Ipv4Addr::new(body[0], body[1], body[2], body[3]);
            (12, SocketAddr::new(IpAddr::V4(ip), u16::from_be_bytes([body[8], body[9]])))
        }
        0x21 if len >= 36 => {
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&body[..16]);
            (36, SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), u16::from_be_bytes([body[32], body[33]])))
        }
        _ => bail!("the edge's header names no address"),
    };
    // After the addresses come additions, each a kind, a length and a value. One of them is the signature.
    let mut rest = &body[addresses..];
    while rest.len() >= 3 {
        let size = usize::from(u16::from_be_bytes([rest[1], rest[2]]));
        if rest.len() < 3 + size {
            break;
        }
        if rest[0] == SIGNATURE_TLV && size == 40 {
            let (time, mac) = rest[3..43].split_at(8);
            let signed_at = u64::from_be_bytes(time.try_into().expect("eight bytes"));
            if signed_at.abs_diff(now_secs) > SIGNATURE_AGE {
                bail!("the edge's signature is from another time");
            }
            let signed = [SIGNED_AS, time, &[head[13]], &body[..addresses]].concat();
            // Compared without stopping at the first difference across every key in the overlap ring.
            let ok = keys.iter().any(|key| {
                ring::hmac::verify(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key), &signed, mac).is_ok()
            });
            if !ok {
                bail!("the edge's signature is not right");
            }
            return Ok(caller);
        }
        rest = &rest[3 + size..];
    }
    bail!("the header carries no signature of an edge")
}

#[cfg(test)]
async fn read_proxy_header<R: AsyncRead + Unpin>(stream: &mut R, key: &[u8], now_secs: u64) -> Result<SocketAddr> {
    read_proxy_header_any(stream, &[key.to_vec()], now_secs).await
}

pub(crate) type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub(crate) type Body = BoxBody<Bytes, BoxError>;

fn answer(status: StatusCode, text: &'static str) -> Response<Body> {
    let mut response = Response::new(Full::new(Bytes::from_static(text.as_bytes())).map_err(|never| match never {}).boxed());
    *response.status_mut() = status;
    response.headers_mut().insert(hyper::header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    response
}

/// Makes the request say who is calling, and nothing the caller made up about that.
fn name_the_caller<B>(request: &mut Request<B>, caller: IpAddr) {
    let headers = request.headers_mut();
    for name in CALLERS_OWN {
        headers.remove(name);
    }
    // An IPv4 caller that arrived over a dual-stack socket is written as the IPv4 address it is.
    let caller = match caller {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(caller),
        v4 => v4,
    };
    if let Ok(value) = HeaderValue::from_str(&caller.to_string()) {
        headers.insert(HeaderName::from_static("x-forwarded-for"), value.clone());
        headers.insert(HeaderName::from_static("x-real-ip"), value);
    }
    headers.insert(HeaderName::from_static("x-forwarded-proto"), HeaderValue::from_static("https"));
}

/// Checks that the HTTP `Host` header (HTTP/1.1) or `:authority` pseudo-header (HTTP/2, HTTP/3)
/// matches the negotiated TLS SNI hostname.
fn host_matches_sni<B>(request: &Request<B>, sni: Option<&str>) -> bool {
    let Some(sni) = sni else {
        return true;
    };
    let raw = request
        .headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| request.uri().authority().map(|a| a.as_str()));
    let Some(raw) = raw else {
        return false;
    };
    let host = raw.split(':').next().unwrap_or(raw).trim_end_matches('.');
    host.eq_ignore_ascii_case(sni.trim_end_matches('.'))
}

/// Returns true if `req_path` matches route `prefix` on a path segment boundary.
/// `/` matches everything; `/api` matches `/api` and `/api/...` but not `/apiv2`.
fn path_matches(req_path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    let clean = prefix.trim_end_matches('/');
    req_path == clean
        || req_path
            .strip_prefix(clean)
            .is_some_and(|rest| rest.starts_with('/'))
}

enum Target<'a> {
    Local { h2c: bool },
    Peer(&'a PublicRoute),
    NotFound,
}

fn select_target<'a>(router: &'a RouterConfig, sni: Option<&str>, req_path: &str) -> Target<'a> {
    let Some(sni) = sni else {
        return Target::Local { h2c: router.self_h2c };
    };
    let sni_clean = sni.trim_end_matches('.');
    let mut has_host_routes = false;
    let mut best: Option<&PublicRoute> = None;
    for r in &router.routes {
        if r.hostname.trim_end_matches('.').eq_ignore_ascii_case(sni_clean) {
            has_host_routes = true;
            if path_matches(req_path, &r.path) && best.is_none_or(|b| r.path.len() > b.path.len()) {
                best = Some(r);
            }
        }
    }
    if !has_host_routes {
        return Target::Local { h2c: router.self_h2c };
    }
    match best {
        Some(r) if r.identity == router.self_identity => Target::Local { h2c: r.h2c || router.self_h2c },
        Some(r) => Target::Peer(r),
        None => Target::NotFound,
    }
}

/// Normalizes a request for an HTTP/1.1 upstream (ensuring `Host` header and origin-form URI).
fn prepare_http1<B>(request: &mut Request<B>, sni: Option<&str>) {
    if !request.headers().contains_key(HOST) {
        let authority = request
            .uri()
            .authority()
            .map(|a| a.as_str().to_string())
            .or_else(|| sni.map(str::to_string));
        if let Some(auth) = authority {
            if let Ok(val) = HeaderValue::from_str(&auth) {
                request.headers_mut().insert(HOST, val);
            }
        }
    }
    let pq = request
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    if let Ok(uri) = pq.parse::<Uri>() {
        *request.uri_mut() = uri;
    }
    *request.version_mut() = Version::HTTP_11;
}

/// Normalizes a request for an HTTP/2 cleartext (h2c / gRPC) upstream.
fn prepare_h2c<B>(request: &mut Request<B>, sni: Option<&str>) {
    let authority = request
        .uri()
        .authority()
        .map(|a| a.as_str().to_string())
        .or_else(|| request.headers().get(HOST).and_then(|v| v.to_str().ok()).map(str::to_string))
        .or_else(|| sni.map(str::to_string))
        .unwrap_or_else(|| "localhost".to_string());
    let pq = request
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    if let Ok(uri) = format!("http://{authority}{pq}").parse::<Uri>() {
        *request.uri_mut() = uri;
    }
    // RFC 9113 forbids connection-specific headers in HTTP/2.
    let headers = request.headers_mut();
    for forbidden in ["connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "host"] {
        headers.remove(forbidden);
    }
    *request.version_mut() = Version::HTTP_2;
}

struct IdleHttp1 {
    sender: hyper::client::conn::http1::SendRequest<Body>,
    returned_at: Instant,
}

/// Performs a bounded HTTP/2 cleartext (h2c) client handshake and waits for the
/// sender to become ready, aborting the background connection driver on timeout
/// or failure so stalled peers never leak tasks or wedge callers.
async fn handshake_h2c_stream<IO>(
    io: IO,
    on_done: impl FnOnce() + Send + 'static,
    wait: Duration,
) -> Option<hyper::client::conn::http2::SendRequest<Body>>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = timeout(
        wait,
        hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .keep_alive_interval(HTTP2_KEEPALIVE_INTERVAL)
            .keep_alive_timeout(HTTP2_KEEPALIVE_TIMEOUT)
            .handshake(TokioIo::new(io)),
    )
    .await
    .ok()?
    .ok()?;
    let conn_task = tokio::spawn(async move {
        let _ = connection.await;
        on_done();
    });
    match timeout(wait, sender.ready()).await {
        Ok(Ok(())) if !sender.is_closed() => Some(sender),
        _ => {
            conn_task.abort();
            None
        }
    }
}

/// Reusable upstream connection pool to the local container's `app` port.
///
/// Eliminates per-request TCP connect and HTTP handshake overhead for both
/// HTTP/1.1 (keep-alive pool) and h2c (multiplexed HTTP/2 session).
#[derive(Default)]
pub(crate) struct LocalPool {
    http1: Mutex<Vec<IdleHttp1>>,
    h2c: tokio::sync::Mutex<Option<(u64, hyper::client::conn::http2::SendRequest<Body>)>>,
    next_gen: AtomicU64,
}

impl LocalPool {
    fn take_http1(&self) -> Option<hyper::client::conn::http1::SendRequest<Body>> {
        let mut idle = self.http1.lock().ok()?;
        while let Some(entry) = idle.pop() {
            if entry.returned_at.elapsed() <= HTTP1_IDLE_TTL && !entry.sender.is_closed() {
                return Some(entry.sender);
            }
        }
        None
    }

    fn put_http1(&self, sender: hyper::client::conn::http1::SendRequest<Body>) {
        if sender.is_closed() {
            return;
        }
        if let Ok(mut idle) = self.http1.lock() {
            idle.retain(|e| e.returned_at.elapsed() <= HTTP1_IDLE_TTL && !e.sender.is_closed());
            if idle.len() < MAX_IDLE_HTTP1 {
                idle.push(IdleHttp1 {
                    sender,
                    returned_at: Instant::now(),
                });
            }
        }
    }

    async fn get_http1(
        &self,
        app: SocketAddr,
        flow: &Arc<Flow>,
    ) -> Option<hyper::client::conn::http1::SendRequest<Body>> {
        // Prefer a warm keep-alive connection; check readiness before consuming the request.
        while let Some(mut sender) = self.take_http1() {
            if sender.ready().await.is_ok() && !sender.is_closed() {
                return Some(sender);
            }
        }
        let plain = crate::mesh::connect_app(app).await.ok()?;
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(Counted::new(plain, flow)))
            .await
            .ok()?;
        tokio::spawn(async move {
            let _ = connection.with_upgrades().await;
        });
        Some(sender)
    }

    async fn get_h2c(
        &self,
        app: SocketAddr,
        flow: &Arc<Flow>,
    ) -> Option<hyper::client::conn::http2::SendRequest<Body>> {
        let mut failed_gen: Option<u64> = None;
        {
            let guard = self.h2c.lock().await;
            if let Some((gen, existing)) = guard.as_ref() {
                if !existing.is_closed() {
                    let gen = *gen;
                    let mut cloned = existing.clone();
                    drop(guard);
                    if timeout(HANDSHAKE_TIMEOUT, cloned.ready()).await.is_ok_and(|r| r.is_ok()) && !cloned.is_closed() {
                        return Some(cloned);
                    }
                    failed_gen = Some(gen);
                }
            }
        }
        let mut guard = self.h2c.lock().await;
        if let Some((gen, existing)) = guard.as_ref() {
            if Some(*gen) != failed_gen && !existing.is_closed() {
                let gen = *gen;
                let mut cloned = existing.clone();
                drop(guard);
                if timeout(HANDSHAKE_TIMEOUT, cloned.ready()).await.is_ok_and(|r| r.is_ok()) && !cloned.is_closed() {
                    return Some(cloned);
                }
                guard = self.h2c.lock().await;
                if guard.as_ref().is_some_and(|(cur, _)| *cur == gen) {
                    *guard = None;
                }
            } else {
                *guard = None;
            }
        }
        let plain = crate::mesh::connect_app(app).await.ok()?;
        let sender = handshake_h2c_stream(Counted::new(plain, flow), || {}, HANDSHAKE_TIMEOUT).await?;
        let gen = self.next_gen.fetch_add(1, Ordering::Relaxed) + 1;
        *guard = Some((gen, sender.clone()));
        Some(sender)
    }
}

async fn send_local(
    pool: &Arc<LocalPool>,
    app: SocketAddr,
    mut request: Request<Body>,
    sni: Option<&str>,
    h2c: bool,
    flow: &Arc<Flow>,
) -> Result<Response<Body>, Infallible> {
    if h2c {
        prepare_h2c(&mut request, sni);
        let Some(mut sender) = pool.get_h2c(app, flow).await else {
            flow.fail();
            return Ok(answer(StatusCode::BAD_GATEWAY, "The service is not accepting connections.\n"));
        };
        let response = match timeout(UPSTREAM_TIMEOUT, sender.send_request(request)).await {
            Ok(Ok(response)) => response,
            Ok(Err(_)) | Err(_) => {
                flow.fail();
                return Ok(answer(StatusCode::BAD_GATEWAY, "The service did not answer.\n"));
            }
        };
        return Ok(response.map(|body| body.map_err(BoxError::from).boxed()));
    }

    // WebSocket / protocol upgrades take over the connection, so bypass the keep-alive pool.
    if request.version() == Version::HTTP_11 && request.headers().contains_key(UPGRADE) {
        let Ok(plain) = crate::mesh::connect_app(app).await else {
            flow.fail();
            return Ok(answer(StatusCode::BAD_GATEWAY, "The service is not accepting connections.\n"));
        };
        return send_over(plain, request, sni, false, flow, None).await;
    }

    prepare_http1(&mut request, sni);
    let Some(mut sender) = pool.get_http1(app, flow).await else {
        flow.fail();
        return Ok(answer(StatusCode::BAD_GATEWAY, "The service is not accepting connections.\n"));
    };
    let response = match timeout(UPSTREAM_TIMEOUT, sender.send_request(request)).await {
        Ok(Ok(response)) => response,
        Ok(Err(_)) | Err(_) => {
            flow.fail();
            return Ok(answer(StatusCode::BAD_GATEWAY, "The service did not answer.\n"));
        }
    };
    // Return the connection to the pool once its response body finishes and hyper
    // confirms keep-alive reuse is ready.
    let pool_ret = pool.clone();
    tokio::spawn(async move {
        if timeout(UPSTREAM_TIMEOUT, sender.ready()).await.is_ok_and(|r| r.is_ok()) && !sender.is_closed() {
            pool_ret.put_http1(sender);
        }
    });
    Ok(response.map(|body| body.map_err(BoxError::from).boxed()))
}

struct IdlePeerHttp1 {
    sender: hyper::client::conn::http1::SendRequest<Body>,
    tls_id: u64,
    returned_at: Instant,
}

#[derive(Default)]
struct PeerSlot {
    http1: Mutex<Vec<IdlePeerHttp1>>,
    h2c: tokio::sync::Mutex<Option<(u64, u64, hyper::client::conn::http2::SendRequest<Body>)>>,
    next_gen: AtomicU64,
}

/// Reusable HTTP/1.1 keep-alive and h2c connection pool to peer service pods
/// over the mTLS/Yamux mesh, eliminating per-request Yamux stream + hyper handshakes
/// on cross-service path-routed hostnames.
#[derive(Default)]
pub(crate) struct PeerPool {
    slots: Mutex<HashMap<SocketAddr, Arc<PeerSlot>>>,
}

impl PeerPool {
    fn slot(&self, addr: SocketAddr) -> Option<Arc<PeerSlot>> {
        let mut map = self.slots.lock().ok()?;
        if map.len() > MAX_PEER_SLOTS {
            map.retain(|a, s| *a == addr || Arc::strong_count(s) > 1);
        }
        Some(map.entry(addr).or_default().clone())
    }

    fn take_http1(slot: &PeerSlot, tls_id: u64) -> Option<hyper::client::conn::http1::SendRequest<Body>> {
        let mut idle = slot.http1.lock().ok()?;
        while let Some(entry) = idle.pop() {
            if entry.tls_id == tls_id && entry.returned_at.elapsed() <= HTTP1_IDLE_TTL && !entry.sender.is_closed() {
                return Some(entry.sender);
            }
        }
        None
    }

    fn put_http1(&self, addr: SocketAddr, tls_id: u64, sender: hyper::client::conn::http1::SendRequest<Body>) {
        if sender.is_closed() {
            return;
        }
        let Some(slot) = self.slot(addr) else {
            return;
        };
        if let Ok(mut idle) = slot.http1.lock() {
            idle.retain(|e| e.tls_id == tls_id && e.returned_at.elapsed() <= HTTP1_IDLE_TTL && !e.sender.is_closed());
            if idle.len() < MAX_IDLE_PEER_HTTP1 {
                idle.push(IdlePeerHttp1 {
                    sender,
                    tls_id,
                    returned_at: Instant::now(),
                });
            }
        };
    }

    async fn get_http1(
        &self,
        addr: SocketAddr,
        live: &Arc<crate::mesh::Live>,
        server_name: &ServerName<'static>,
        tunnels: &crate::mesh::Tunnels,
        flow: &Arc<Flow>,
    ) -> Option<hyper::client::conn::http1::SendRequest<Body>> {
        let slot = self.slot(addr)?;
        let tls_id = live.tls_id();
        while let Some(mut sender) = Self::take_http1(&slot, tls_id) {
            if sender.ready().await.is_ok() && !sender.is_closed() {
                return Some(sender);
            }
        }
        let (stream, guard) = tunnels.open(addr, live, server_name).await.ok()?;
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(Counted::new(stream, flow)))
            .await
            .ok()?;
        tokio::spawn(async move {
            let _ = connection.with_upgrades().await;
            drop(guard);
        });
        Some(sender)
    }

    async fn get_h2c(
        &self,
        addr: SocketAddr,
        live: &Arc<crate::mesh::Live>,
        server_name: &ServerName<'static>,
        tunnels: &crate::mesh::Tunnels,
        flow: &Arc<Flow>,
    ) -> Option<hyper::client::conn::http2::SendRequest<Body>> {
        let slot = self.slot(addr)?;
        let tls_id = live.tls_id();
        let mut failed_gen: Option<u64> = None;
        {
            let guard = slot.h2c.lock().await;
            if let Some((gen, cached_id, existing)) = guard.as_ref() {
                if *cached_id == tls_id && !existing.is_closed() {
                    let gen = *gen;
                    let mut cloned = existing.clone();
                    drop(guard);
                    if timeout(HANDSHAKE_TIMEOUT, cloned.ready()).await.is_ok_and(|r| r.is_ok()) && !cloned.is_closed() {
                        return Some(cloned);
                    }
                    failed_gen = Some(gen);
                }
            }
        }
        let mut guard = slot.h2c.lock().await;
        if let Some((gen, cached_id, existing)) = guard.as_ref() {
            if *cached_id == tls_id && Some(*gen) != failed_gen && !existing.is_closed() {
                let gen = *gen;
                let mut cloned = existing.clone();
                drop(guard);
                if timeout(HANDSHAKE_TIMEOUT, cloned.ready()).await.is_ok_and(|r| r.is_ok()) && !cloned.is_closed() {
                    return Some(cloned);
                }
                guard = slot.h2c.lock().await;
                if guard.as_ref().is_some_and(|(cur, _, _)| *cur == gen) {
                    *guard = None;
                }
            } else {
                *guard = None;
            }
        }
        let (stream, stream_guard) = tunnels.open(addr, live, server_name).await.ok()?;
        let sender = handshake_h2c_stream(
            Counted::new(stream, flow),
            move || drop(stream_guard),
            HANDSHAKE_TIMEOUT,
        )
        .await?;
        let gen = slot.next_gen.fetch_add(1, Ordering::Relaxed) + 1;
        *guard = Some((gen, tls_id, sender.clone()));
        Some(sender)
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_peer(
    peer_pool: &Arc<PeerPool>,
    ordered: &[SocketAddr],
    live: &Arc<crate::mesh::Live>,
    server_name: &ServerName<'static>,
    tunnels: &crate::mesh::Tunnels,
    mut request: Request<Body>,
    sni: Option<&str>,
    h2c: bool,
    flow: &Arc<Flow>,
) -> Result<Response<Body>, Infallible> {
    if h2c {
        prepare_h2c(&mut request, sni);
        for &addr in ordered {
            if let Some(mut sender) = peer_pool.get_h2c(addr, live, server_name, tunnels, flow).await {
                let response = match timeout(UPSTREAM_TIMEOUT, sender.send_request(request)).await {
                    Ok(Ok(response)) => response,
                    Ok(Err(_)) | Err(_) => {
                        flow.fail();
                        return Ok(answer(StatusCode::BAD_GATEWAY, "The service did not answer.\n"));
                    }
                };
                return Ok(response.map(|body| body.map_err(BoxError::from).boxed()));
            }
        }
        flow.fail();
        return Ok(answer(StatusCode::BAD_GATEWAY, "The target service is not accepting connections.\n"));
    }

    // WebSocket / protocol upgrades take over the stream, so bypass the keep-alive pool.
    if request.version() == Version::HTTP_11 && request.headers().contains_key(UPGRADE) {
        for &addr in ordered {
            if let Ok((stream, guard)) = tunnels.open(addr, live, server_name).await {
                return send_over(stream, request, sni, false, flow, guard).await;
            }
        }
        flow.fail();
        return Ok(answer(StatusCode::BAD_GATEWAY, "The target service is not accepting connections.\n"));
    }

    prepare_http1(&mut request, sni);
    let tls_id = live.tls_id();
    for &addr in ordered {
        if let Some(mut sender) = peer_pool.get_http1(addr, live, server_name, tunnels, flow).await {
            let response = match timeout(UPSTREAM_TIMEOUT, sender.send_request(request)).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) | Err(_) => {
                    flow.fail();
                    return Ok(answer(StatusCode::BAD_GATEWAY, "The service did not answer.\n"));
                }
            };
            let pool_ret = peer_pool.clone();
            tokio::spawn(async move {
                if timeout(UPSTREAM_TIMEOUT, sender.ready()).await.is_ok_and(|r| r.is_ok()) && !sender.is_closed() {
                    pool_ret.put_http1(addr, tls_id, sender);
                }
            });
            return Ok(response.map(|body| body.map_err(BoxError::from).boxed()));
        }
    }
    flow.fail();
    Ok(answer(StatusCode::BAD_GATEWAY, "The target service is not accepting connections.\n"))
}

async fn send_over<IO>(
    io: IO,
    mut request: Request<Body>,
    sni: Option<&str>,
    h2c: bool,
    flow: &Arc<Flow>,
    guard: Option<crate::mesh::StreamGuard>,
) -> Result<Response<Body>, Infallible>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if h2c {
        prepare_h2c(&mut request, sni);
        let Ok((mut sender, connection)) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .handshake(TokioIo::new(Counted::new(io, flow)))
            .await
        else {
            flow.fail();
            return Ok(answer(StatusCode::BAD_GATEWAY, "The service did not answer.\n"));
        };
        tokio::spawn(async move {
            let _ = connection.await;
            drop(guard);
        });
        let response = match timeout(UPSTREAM_TIMEOUT, sender.send_request(request)).await {
            Ok(Ok(response)) => response,
            Ok(Err(_)) | Err(_) => {
                flow.fail();
                return Ok(answer(StatusCode::BAD_GATEWAY, "The service did not answer.\n"));
            }
        };
        return Ok(response.map(|body| body.map_err(BoxError::from).boxed()));
    }

    // A WebSocket and the like: once both sides agree, the connection stops being HTTP.
    let callers_side = (request.version() == Version::HTTP_11 && request.headers().contains_key(UPGRADE))
        .then(|| hyper::upgrade::on(&mut request));
    prepare_http1(&mut request, sni);
    let Ok((mut sender, connection)) = hyper::client::conn::http1::handshake(TokioIo::new(Counted::new(io, flow))).await else {
        flow.fail();
        return Ok(answer(StatusCode::BAD_GATEWAY, "The service did not answer.\n"));
    };
    tokio::spawn(async move {
        let _ = connection.with_upgrades().await;
        drop(guard);
    });
    let mut response = match timeout(UPSTREAM_TIMEOUT, sender.send_request(request)).await {
        Ok(Ok(response)) => response,
        Ok(Err(_)) | Err(_) => {
            flow.fail();
            return Ok(answer(StatusCode::BAD_GATEWAY, "The service did not answer.\n"));
        }
    };
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        if let Some(callers_side) = callers_side {
            let apps_side = hyper::upgrade::on(&mut response);
            tokio::spawn(async move {
                if let Ok((caller, app)) = tokio::try_join!(callers_side, apps_side) {
                    let _ = tokio::io::copy_bidirectional_with_sizes(
                        &mut TokioIo::new(caller),
                        &mut TokioIo::new(app),
                        crate::mesh::COPY_BUF_SIZE,
                        crate::mesh::COPY_BUF_SIZE,
                    )
                    .await;
                }
            });
        }
    }
    Ok(response.map(|body| body.map_err(BoxError::from).boxed()))
}

/// Passes one request to the local application or, for path-routed hostnames,
/// to another service of the same project over mutual TLS.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn forward(
    request: Request<Body>,
    caller: IpAddr,
    sni: Option<String>,
    app: SocketAddr,
    pool: Arc<LocalPool>,
    peer_pool: Arc<PeerPool>,
    router: Arc<RouterConfig>,
    flow: Arc<Flow>,
    advertise_h3: bool,
) -> Result<Response<Body>, Infallible> {
    if !host_matches_sni(&request, sni.as_deref()) {
        return Ok(answer(StatusCode::MISDIRECTED_REQUEST, "Host header does not match the TLS server name.\n"));
    }
    let started = std::time::Instant::now();
    let http = router.http.clone();
    let mut response = route(request, caller, sni, app, pool, peer_pool, router, flow).await;
    if let Ok(resp) = &mut response {
        if advertise_h3 && !resp.headers().contains_key("alt-svc") {
            resp.headers_mut()
                .insert(HeaderName::from_static("alt-svc"), HeaderValue::from_static("h3=\":443\"; ma=86400"));
        }
        // Time to the answer's head: what the caller waited before anything came back.
        http.record(resp.status().as_u16(), started.elapsed());
    }
    response
}

#[allow(clippy::too_many_arguments)]
async fn route(
    mut request: Request<Body>,
    caller: IpAddr,
    sni: Option<String>,
    app: SocketAddr,
    pool: Arc<LocalPool>,
    peer_pool: Arc<PeerPool>,
    router: Arc<RouterConfig>,
    flow: Arc<Flow>,
) -> Result<Response<Body>, Infallible> {
    name_the_caller(&mut request, caller);
    match select_target(&router, sni.as_deref(), request.uri().path()) {
        Target::NotFound => Ok(answer(StatusCode::NOT_FOUND, "No route matches this path.\n")),
        Target::Local { h2c } => send_local(&pool, app, request, sni.as_deref(), h2c, &flow).await,
        Target::Peer(route) => {
            let Some(live) = crate::mesh::current(&router.mesh) else {
                flow.fail();
                return Ok(answer(StatusCode::BAD_GATEWAY, "The project mesh is not ready.\n"));
            };
            let Some(addrs) = live.endpoint_addrs(&route.service) else {
                flow.fail();
                return Ok(answer(StatusCode::BAD_GATEWAY, "The target service has no running pods.\n"));
            };
            let Ok(server_name) = ServerName::try_from(route.identity.clone()) else {
                flow.fail();
                return Ok(answer(StatusCode::BAD_GATEWAY, "Invalid target service identity.\n"));
            };
            let start = router.rr.fetch_add(1, Ordering::Relaxed);
            let ordered = crate::mesh::order_endpoints(addrs, router.local_prefix, start);
            send_peer(
                &peer_pool,
                &ordered,
                &live,
                &server_name,
                &router.tunnels,
                request,
                sni.as_deref(),
                route.h2c,
                &flow,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_one(
    mut tcp: TcpStream,
    acceptor: TlsAcceptor,
    keys: Vec<Vec<u8>>,
    app: SocketAddr,
    pool: Arc<LocalPool>,
    peer_pool: Arc<PeerPool>,
    router: Arc<RouterConfig>,
    flow: &Arc<Flow>,
    advertise_h3: bool,
) -> Result<()> {
    let _ = tcp.set_nodelay(true);
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let caller = timeout(HANDSHAKE_TIMEOUT, read_proxy_header_any(&mut tcp, &keys, now))
        .await
        .map_err(|_| anyhow!("no header in time"))??
        .ip();
    let tls = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
        .await
        .map_err(|_| anyhow!("handshake timed out"))?
        .with_context(|| format!("handshake with {caller} failed"))?;
    let sni = tls.get_ref().1.server_name().map(str::to_string);
    let flow = flow.clone();
    let service = hyper::service::service_fn(move |request: Request<Incoming>| {
        forward(
            request.map(|b| b.map_err(BoxError::from).boxed()),
            caller,
            sni.clone(),
            app,
            pool.clone(),
            peer_pool.clone(),
            router.clone(),
            flow.clone(),
            advertise_h3,
        )
    });
    // Auto builder accepts both HTTP/2 and HTTP/1.1 (with WebSocket upgrades).
    let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(REQUEST_HEAD_TIMEOUT);
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(HTTP2_KEEPALIVE_INTERVAL)
        .keep_alive_timeout(HTTP2_KEEPALIVE_TIMEOUT);
    // Do not wrap the entire connection in a fixed wall-clock timeout: active
    // WebSockets, SSE, and long-lived HTTP/2 connections must not be cut off.
    let _ = builder.serve_connection_with_upgrades(TokioIo::new(tls), service).await;
    Ok(())
}

/// The edge's key(s) as the agent wrote them, one hexadecimal key per line
/// (line 1 = current key, optional line 2 = previous key during rotation overlap).
pub(crate) fn read_keys(path: &Path) -> Option<Vec<Vec<u8>>> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut keys = Vec::new();
    for line in text.lines() {
        let hex = line.trim();
        if hex.is_empty() {
            continue;
        }
        if let Some(decoded) = hex
            .len()
            .is_multiple_of(2)
            .then(|| (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok()).collect::<Option<Vec<u8>>>())
            .flatten()
        {
            keys.push(decoded);
        }
    }
    (!keys.is_empty()).then_some(keys)
}

/// Accepts public connections on `listener` until the task is aborted.
#[allow(dead_code)]
pub async fn serve(listener: TcpListener, certificates: PathBuf, app: SocketAddr, log: Log, flow: Arc<Flow>) {
    serve_with_router_and_udp(
        listener,
        None,
        certificates,
        app,
        RouterConfig::default(),
        log,
        flow,
        Arc::new(tokio::sync::Notify::new()),
    )
    .await;
}

/// Accepts public TCP connections with optional HTTP/2 h2c and cross-service path routing.
#[allow(dead_code)]
pub async fn serve_with_router(
    listener: TcpListener,
    certificates: PathBuf,
    app: SocketAddr,
    router: RouterConfig,
    log: Log,
    flow: Arc<Flow>,
    reload: Arc<tokio::sync::Notify>,
) {
    serve_with_router_and_udp(listener, None, certificates, app, router, log, flow, reload).await;
}

/// Accepts public TCP (HTTP/1.1 + HTTP/2) and optional UDP (QUIC + HTTP/3) connections.
#[allow(clippy::too_many_arguments)]
pub async fn serve_with_router_and_udp(
    listener: TcpListener,
    public_udp: Option<std::net::UdpSocket>,
    certificates: PathBuf,
    app: SocketAddr,
    router: RouterConfig,
    log: Log,
    flow: Arc<Flow>,
    reload: Arc<tokio::sync::Notify>,
) {
    let shared: Shared = Shared::default();
    let router = Arc::new(router);
    let pool = Arc::new(LocalPool::default());
    let peer_pool = Arc::new(PeerPool::default());
    let key_path = edge_key_path(&certificates);
    let mut keys: Vec<Vec<u8>> = Vec::new();
    let mut key_read: Option<tokio::time::Instant> = None;
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let advertise_h3 = public_udp.is_some();
    let mut tasks = JoinSet::new();
    tasks.spawn(reload_loop(certificates.clone(), shared.clone(), log.clone(), reload.clone()));
    if let Some(udp) = public_udp {
        tasks.spawn(crate::h3_server::serve(
            udp,
            certificates,
            key_path.clone(),
            app,
            pool.clone(),
            peer_pool.clone(),
            router.clone(),
            log.clone(),
            flow.clone(),
            reload,
        ));
    }
    loop {
        let tcp = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((tcp, _)) => tcp,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            Some(_) = tasks.join_next() => continue,
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        // Without a certificate there is nothing to answer with.
        let Some(acceptor) = shared.read().ok().and_then(|g| g.clone()) else {
            continue;
        };
        // The key is looked at again from time to time, not for every connection.
        if key_read.is_none_or(|t| t.elapsed() >= RELOAD_EVERY) {
            key_read = Some(tokio::time::Instant::now());
            if let Some(found) = read_keys(&key_path) {
                if keys.is_empty() {
                    note(&log, "public", "the edge's key is here; callers' addresses can be believed");
                }
                keys = found;
            }
        }
        // Without the edge's key nobody's word about the caller can be checked.
        if keys.is_empty() {
            continue;
        }
        let conn_keys = keys.clone();
        // Failed handshakes are not logged: this port faces the internet, and
        // anyone could fill the pod's log.
        let flow = flow.clone();
        let router = router.clone();
        let pool = pool.clone();
        let peer_pool = peer_pool.clone();
        tasks.spawn(async move {
            let _permit = permit;
            if serve_one(tcp, acceptor, conn_keys, app, pool, peer_pool, router, &flow, advertise_h3).await.is_err() {
                flow.fail();
            }
        });
    }
}

/// Where the agent stores the pod's public certificates.
pub fn certificates_path(pod_dir: &Path) -> PathBuf {
    pod_dir.join("public.json")
}

/// Where the agent stores the edge's key, next to the certificates.
fn edge_key_path(certificates: &Path) -> PathBuf {
    certificates.with_file_name("edge.key")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    const KEY: &[u8] = b"the installation's key";
    const NOW: u64 = 1_800_000_000;

    /// The header an edge sends, signed the way an edge signs it.
    fn header(src: SocketAddr, dst: SocketAddr, key: &[u8], at: u64) -> Vec<u8> {
        let mut h = PROXY_SIGNATURE.to_vec();
        match (src, dst) {
            (SocketAddr::V6(s), SocketAddr::V6(d)) => {
                h.extend([0x21, 0x21, 0, 36]);
                h.extend(s.ip().octets());
                h.extend(d.ip().octets());
                h.extend(s.port().to_be_bytes());
                h.extend(d.port().to_be_bytes());
            }
            (SocketAddr::V4(s), SocketAddr::V4(d)) => {
                h.extend([0x21, 0x11, 0, 12]);
                h.extend(s.ip().octets());
                h.extend(d.ip().octets());
                h.extend(s.port().to_be_bytes());
                h.extend(d.port().to_be_bytes());
            }
            _ => unreachable!(),
        }
        let time = at.to_be_bytes();
        let signed = [SIGNED_AS, &time[..], &[h[13]], &h[16..]].concat();
        let mac = ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key), &signed);
        h.push(SIGNATURE_TLV);
        h.extend(40u16.to_be_bytes());
        h.extend(time);
        h.extend(mac.as_ref());
        let length = (h.len() - 16) as u16;
        h[14..16].copy_from_slice(&length.to_be_bytes());
        h
    }

    #[tokio::test]
    async fn reads_the_callers_address_from_a_signed_header() {
        let v6: SocketAddr = "[2001:db8::7]:51000".parse().unwrap();
        let mut bytes = header(v6, "[2001:db8::1]:443".parse().unwrap(), KEY, NOW);
        bytes.extend(b"rest");
        let mut reader = &bytes[..];
        assert_eq!(read_proxy_header(&mut reader, KEY, NOW).await.unwrap(), v6);
        assert_eq!(reader, b"rest", "nothing after the header is consumed");

        let v4: SocketAddr = "203.0.113.9:4000".parse().unwrap();
        let bytes = header(v4, "198.51.100.1:443".parse().unwrap(), KEY, NOW);
        assert_eq!(read_proxy_header(&mut &bytes[..], KEY, NOW + 60).await.unwrap(), v4, "a minute's difference between clocks is fine");
    }

    #[tokio::test]
    async fn a_header_nobody_signed_or_someone_changed_is_refused() {
        let caller: SocketAddr = "203.0.113.9:4000".parse().unwrap();
        let edge: SocketAddr = "198.51.100.1:443".parse().unwrap();
        let good = header(caller, edge, KEY, NOW);
        let refused = |bytes: Vec<u8>, at: u64| async move { read_proxy_header(&mut &bytes[..], KEY, at).await.is_err() };

        // Signed with another key: someone who is not an edge of this installation.
        assert!(refused(header(caller, edge, b"another key", NOW), NOW).await);
        // The address changed after signing: 203.0.113.9 made into 203.0.113.10.
        let mut forged = good.clone();
        forged[19] = 10;
        assert!(refused(forged, NOW).await);
        // An overheard header used again later.
        assert!(refused(good.clone(), NOW + SIGNATURE_AGE + 1).await);
        // No signature at all: the length says the header ends after the addresses.
        let mut unsigned = good[..28].to_vec();
        unsigned[14..16].copy_from_slice(&12u16.to_be_bytes());
        assert!(refused(unsigned, NOW).await);
        // "No caller behind this" is not something the edge says.
        let mut local = good.clone();
        local[12] = 0x20;
        assert!(refused(local, NOW).await);
        assert!(!refused(good, NOW).await);
    }

    #[tokio::test]
    async fn a_connection_that_did_not_come_through_an_edge_is_refused() {
        // A TLS ClientHello sent straight at the port.
        let hello = [0x16, 3, 1, 0, 200, 1, 0, 0, 196, 3, 3, 0, 0, 0, 0, 0, 0, 0];
        assert!(read_proxy_header(&mut &hello[..], KEY, NOW).await.is_err());
        assert!(read_proxy_header(&mut &b"GET / HTTP/1.1\r\n\r\n"[..], KEY, NOW).await.is_err());
        assert!(read_proxy_header(&mut &PROXY_SIGNATURE[..6], KEY, NOW).await.is_err(), "cut short");
    }

    #[test]
    fn a_request_names_its_caller_and_only_the_real_one() {
        let mut request = Request::builder()
            .header("X-Forwarded-For", "10.0.0.1")
            .header("x-forwarded-for", "10.0.0.2")
            .header("X-Real-IP", "10.0.0.3")
            .header("Forwarded", "for=10.0.0.4")
            .header("X-Forwarded-Proto", "http")
            .header("Cookie", "kept=yes")
            .body(())
            .unwrap();
        name_the_caller(&mut request, "203.0.113.9".parse().unwrap());
        let all = |name: &str| request.headers().get_all(name).iter().map(|v| v.to_str().unwrap().to_string()).collect::<Vec<_>>();
        assert_eq!(all("x-forwarded-for"), ["203.0.113.9"]);
        assert_eq!(all("x-real-ip"), ["203.0.113.9"]);
        assert_eq!(all("x-forwarded-proto"), ["https"]);
        assert!(all("forwarded").is_empty());
        assert_eq!(all("cookie"), ["kept=yes"], "everything else is left alone");

        let mut mapped = Request::builder().body(()).unwrap();
        name_the_caller(&mut mapped, "::ffff:203.0.113.9".parse().unwrap());
        assert_eq!(mapped.headers()["x-forwarded-for"], "203.0.113.9");
        let mut v6 = Request::builder().body(()).unwrap();
        name_the_caller(&mut v6, "2001:db8::7".parse().unwrap());
        assert_eq!(v6.headers()["x-forwarded-for"], "2001:db8::7");
    }

    fn certificates(ca: &fyrtal_pki::Ca, names: &[&str]) -> Vec<u8> {
        let entries: Vec<serde_json::Value> = names
            .iter()
            .map(|n| {
                let leaf = fyrtal_pki::issue_server(ca, &[n.to_string()], Duration::from_secs(3600)).unwrap();
                serde_json::json!({ "hostname": n, "cert_pem": leaf.cert_pem, "key_pem": leaf.key_pem })
            })
            .collect();
        serde_json::to_vec(&entries).unwrap()
    }

    #[test]
    fn refuses_certificates_it_cannot_use() {
        let ca = fyrtal_pki::create_ca("public").unwrap();
        assert!(acceptor(&certificates(&ca, &["shop.example.com"])).is_ok());
        assert!(acceptor(b"[]").is_err());
        let a = fyrtal_pki::issue_server(&ca, &["a.example.com".to_string()], Duration::from_secs(60)).unwrap();
        let b = fyrtal_pki::issue_server(&ca, &["a.example.com".to_string()], Duration::from_secs(60)).unwrap();
        let mixed = serde_json::json!([{ "hostname": "a.example.com", "cert_pem": a.cert_pem, "key_pem": b.key_pem }]);
        assert!(acceptor(mixed.to_string().as_bytes()).is_err(), "a key that belongs to another certificate");
    }

    /// A browser's view: connects through the header an edge would send (signed
    /// with `key`, if any) and sends `requests` one after another over the same
    /// connection. Returns everything the pod answered, or `None` if the
    /// connection was not accepted.
    async fn browse(port: SocketAddr, ca: &fyrtal_pki::Ca, name: &str, key: Option<&[u8]>, requests: &[&str]) -> Option<String> {
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut ca.cert_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let provider = fyrtal_pki::tls::pqc_public_provider();
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut tcp = TcpStream::connect(port).await.unwrap();
        if let Some(key) = key {
            let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
            // The edge names a caller that is not this test's own address.
            tcp.write_all(&header("[2001:db8::7]:51000".parse().unwrap(), port, key, now)).await.unwrap();
        }
        let server_name = rustls::pki_types::ServerName::try_from(name.to_string()).unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config)).connect(server_name, tcp).await.ok()?;
        let mut answers = String::new();
        for request in requests {
            tls.write_all(request.as_bytes()).await.ok()?;
            // Each answer of the test application ends with this line.
            let mut buf = [0u8; 2048];
            while !answers.ends_with("--end--\n") {
                let n = timeout(Duration::from_secs(5), tls.read(&mut buf)).await.ok()?.ok()?;
                if n == 0 {
                    return (!answers.is_empty()).then_some(answers);
                }
                answers.push_str(&String::from_utf8_lossy(&buf[..n]));
            }
            answers.push('\n');
        }
        Some(answers)
    }

    /// An application that answers each request with the request's own first
    /// lines, so a test can see what reached it.
    async fn echo_application() -> SocketAddr {
        let app = TcpListener::bind("[::1]:0").await.unwrap();
        let addr = app.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut conn, _) = app.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut seen = Vec::new();
                    let mut buf = [0u8; 2048];
                    while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                        match conn.read(&mut buf).await {
                            Ok(n) if n > 0 => seen.extend_from_slice(&buf[..n]),
                            _ => return,
                        }
                    }
                    let body = format!("{}--end--\n", String::from_utf8_lossy(&seen).to_lowercase());
                    let _ = conn.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn a_browser_reaches_the_application_under_each_hostname_and_no_other() {
        let dir = std::env::temp_dir().join(format!("fyrtal-public-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = Log::open(&dir.join("logs"), 1 << 20, 1).unwrap();
        let ca = fyrtal_pki::create_ca("public").unwrap();
        let app_addr = echo_application().await;
        let get = ["GET /hello HTTP/1.1\r\nHost: shop.example.com\r\n\r\n"];

        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let port = listener.local_addr().unwrap();
        let path = certificates_path(&dir);
        let serving = tokio::spawn(serve(listener, path.clone(), app_addr, log, Arc::default()));
        let hex: String = KEY.iter().map(|b| format!("{b:02x}")).collect();

        // No certificate yet: nothing answers.
        assert_eq!(browse(port, &ca, "shop.example.com", Some(KEY), &get).await, None);
        std::fs::write(&path, certificates(&ca, &["shop.example.com", "www.example.com"])).unwrap();
        // A certificate but no key from the edge yet: still nothing, since no caller's address could be checked.
        tokio::time::sleep(RELOAD_EVERY + Duration::from_millis(500)).await;
        assert_eq!(browse(port, &ca, "shop.example.com", Some(KEY), &get).await, None);

        std::fs::write(edge_key_path(&path), &hex).unwrap();
        let mut answer = None;
        for _ in 0..40 {
            answer = browse(port, &ca, "shop.example.com", Some(KEY), &get).await;
            if answer.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let answer = answer.expect("the pod answers once it has a certificate and the key");
        assert!(answer.contains("get /hello http/1.1"), "{answer}");
        let get_www = ["GET /hello HTTP/1.1\r\nHost: www.example.com\r\n\r\n"];
        assert!(browse(port, &ca, "www.example.com", Some(KEY), &get_www).await.is_some());
        let misdirected = ["GET /hello HTTP/1.1\r\nHost: shop.example.com\r\nConnection: close\r\n\r\n"];
        let wrong_host = browse(port, &ca, "www.example.com", Some(KEY), &misdirected).await.unwrap_or_default();
        assert!(wrong_host.starts_with("HTTP/1.1 421 "), "mismatched Host must be rejected: {wrong_host}");
        assert_eq!(browse(port, &ca, "other.example.com", Some(KEY), &get).await, None, "a name the pod has no certificate for");
        assert_eq!(browse(port, &ca, "shop.example.com", None, &get).await, None, "straight at the port, without an edge");
        assert_eq!(browse(port, &ca, "shop.example.com", Some(b"a guess"), &get).await, None, "with a header an edge did not sign");
        let stranger = fyrtal_pki::create_ca("someone else").unwrap();
        assert_eq!(browse(port, &stranger, "shop.example.com", Some(KEY), &get).await, None, "the certificate chains to our authority only");

        serving.abort();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_connection_can_stop_being_http_when_both_sides_agree() {
        let dir = std::env::temp_dir().join(format!("fyrtal-public-upgrade-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = Log::open(&dir.join("logs"), 1 << 20, 1).unwrap();
        let ca = fyrtal_pki::create_ca("public").unwrap();
        // An application that agrees to switch protocols, as for a WebSocket,
        // and from then on sends back whatever it is sent, marked as its own.
        let app = TcpListener::bind("[::1]:0").await.unwrap();
        let app_addr = app.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut conn, _) = app.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut seen = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                        match conn.read(&mut buf).await {
                            Ok(n) if n > 0 => seen.extend_from_slice(&buf[..n]),
                            _ => return,
                        }
                    }
                    let named = String::from_utf8_lossy(&seen).to_lowercase().contains("x-forwarded-for: 2001:db8::7");
                    let _ = conn.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: shout\r\n\r\n").await;
                    let _ = conn.write_all(if named { b"named--end--\n" } else { b"unnamed--end--\n" }).await;
                    while let Ok(n) = conn.read(&mut buf).await {
                        if n == 0 || conn.write_all(&[b"echo:", &buf[..n]].concat()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let port = listener.local_addr().unwrap();
        let path = certificates_path(&dir);
        std::fs::write(&path, certificates(&ca, &["shop.example.com"])).unwrap();
        std::fs::write(edge_key_path(&path), KEY.iter().map(|b| format!("{b:02x}")).collect::<String>()).unwrap();
        let serving = tokio::spawn(serve(listener, path, app_addr, log, Arc::default()));

        // The request that asks to switch, then plain bytes that are no HTTP at all.
        let requests = ["GET /socket HTTP/1.1\r\nHost: shop.example.com\r\nConnection: Upgrade\r\nUpgrade: shout\r\n\r\n", "hello--end--\n"];
        let mut seen = None;
        for _ in 0..40 {
            seen = browse(port, &ca, "shop.example.com", Some(KEY), &requests).await;
            if seen.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let seen = seen.expect("the pod answers");
        assert!(seen.to_lowercase().contains("101 switching protocols"), "{seen}");
        assert!(seen.contains("named--end--") && !seen.contains("unnamed"), "the request that switches names the caller too: {seen}");
        assert!(seen.contains("echo:hello--end--"), "after the switch bytes pass both ways untouched: {seen}");

        serving.abort();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn the_application_is_told_who_calls_on_every_request() {
        let dir = std::env::temp_dir().join(format!("fyrtal-public-caller-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = Log::open(&dir.join("logs"), 1 << 20, 1).unwrap();
        let ca = fyrtal_pki::create_ca("public").unwrap();
        let app_addr = echo_application().await;
        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let port = listener.local_addr().unwrap();
        let path = certificates_path(&dir);
        std::fs::write(&path, certificates(&ca, &["shop.example.com"])).unwrap();
        std::fs::write(edge_key_path(&path), KEY.iter().map(|b| format!("{b:02x}")).collect::<String>()).unwrap();
        let serving = tokio::spawn(serve(listener, path, app_addr, log, Arc::default()));

        // Two requests over one connection. The second claims to come from somewhere else.
        let requests = [
            "GET /first HTTP/1.1\r\nHost: shop.example.com\r\n\r\n",
            "GET /second HTTP/1.1\r\nHost: shop.example.com\r\nX-Forwarded-For: 10.9.9.9\r\nX-Real-IP: 10.9.9.9\r\n\r\n",
        ];
        let mut seen = None;
        for _ in 0..40 {
            seen = browse(port, &ca, "shop.example.com", Some(KEY), &requests).await;
            if seen.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let seen = seen.expect("the pod answers");
        let (first, second) = seen.split_once("--end--").expect("two answers");
        for (path, request) in [("/first", first), ("/second", second)] {
            assert!(request.contains(&format!("get {path} http/1.1")), "{request}");
            assert!(request.contains("x-forwarded-for: 2001:db8::7\r\n"), "{path} must name the caller the edge named: {request}");
            assert!(request.contains("x-real-ip: 2001:db8::7\r\n"), "{request}");
            assert!(request.contains("x-forwarded-proto: https\r\n"), "{request}");
            assert!(request.contains("host: shop.example.com\r\n"), "{request}");
        }
        assert!(!second.contains("10.9.9.9"), "what the caller claimed about itself must not reach the application: {second}");

        serving.abort();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn path_prefix_matching_respects_segment_boundaries_and_longest_prefix() {
        assert!(path_matches("/", "/"));
        assert!(path_matches("/anything", "/"));
        assert!(path_matches("/api", "/api"));
        assert!(path_matches("/api/", "/api"));
        assert!(path_matches("/api/v1/users", "/api"));
        assert!(!path_matches("/apiv2", "/api"));
        assert!(!path_matches("/other", "/api"));

        let router = RouterConfig {
            self_identity: "web.prod.p1.fyrtal.internal".into(),
            self_h2c: false,
            routes: vec![
                PublicRoute {
                    hostname: "app.example.com".into(),
                    path: "/".into(),
                    service: "web".into(),
                    identity: "web.prod.p1.fyrtal.internal".into(),
                    h2c: false,
                },
                PublicRoute {
                    hostname: "app.example.com".into(),
                    path: "/api".into(),
                    service: "api".into(),
                    identity: "api.prod.p1.fyrtal.internal".into(),
                    h2c: false,
                },
                PublicRoute {
                    hostname: "app.example.com".into(),
                    path: "/api/grpc".into(),
                    service: "grpc".into(),
                    identity: "grpc.prod.p1.fyrtal.internal".into(),
                    h2c: true,
                },
            ],
            ..RouterConfig::default()
        };
        assert!(matches!(select_target(&router, Some("app.example.com"), "/index.html"), Target::Local { h2c: false }));
        assert!(matches!(select_target(&router, Some("app.example.com"), "/apiv2"), Target::Local { h2c: false }));
        match select_target(&router, Some("app.example.com"), "/api/users") {
            Target::Peer(r) => assert_eq!(r.service, "api"),
            _ => panic!("expected peer api"),
        }
        match select_target(&router, Some("app.example.com"), "/api/grpc/Hello") {
            Target::Peer(r) => {
                assert_eq!(r.service, "grpc");
                assert!(r.h2c);
            }
            _ => panic!("expected peer grpc"),
        }
    }

    #[tokio::test]
    async fn browser_can_speak_http2_over_tls_to_http1_application() {
        let dir = std::env::temp_dir().join(format!("fyrtal-public-h2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = Log::open(&dir.join("logs"), 1 << 20, 1).unwrap();
        let ca = fyrtal_pki::create_ca("public").unwrap();
        let app_addr = echo_application().await;
        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let port = listener.local_addr().unwrap();
        let path = certificates_path(&dir);
        std::fs::write(&path, certificates(&ca, &["h2.example.com"])).unwrap();
        std::fs::write(edge_key_path(&path), KEY.iter().map(|b| format!("{b:02x}")).collect::<String>()).unwrap();
        let serving = tokio::spawn(serve(listener, path, app_addr, log, Arc::default()));

        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut ca.cert_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let provider = fyrtal_pki::tls::pqc_public_provider();
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));

        let mut body_text = None;
        for _ in 0..40 {
            let mut tcp = TcpStream::connect(port).await.unwrap();
            let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
            tcp.write_all(&header("[2001:db8::7]:51000".parse().unwrap(), port, KEY, now)).await.unwrap();
            let sni = rustls::pki_types::ServerName::try_from("h2.example.com".to_string()).unwrap();
            if let Ok(tls) = connector.connect(sni, tcp).await {
                assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
                let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                    .handshake(TokioIo::new(tls))
                    .await
                    .unwrap();
                tokio::spawn(async move { let _ = conn.await; });
                let req = Request::builder()
                    .uri("https://h2.example.com/hello-h2")
                    .body(http_body_util::Empty::<Bytes>::new())
                    .unwrap();
                let resp = sender.send_request(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                let bytes = resp.into_body().collect().await.unwrap().to_bytes();
                body_text = Some(String::from_utf8_lossy(&bytes).into_owned());
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let text = body_text.expect("HTTP/2 request succeeded");
        assert!(text.contains("get /hello-h2 http/1.1"), "{text}");
        assert!(text.contains("host: h2.example.com\r\n"), "{text}");
        assert!(text.contains("x-forwarded-for: 2001:db8::7\r\n"), "{text}");

        serving.abort();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn local_pool_reuses_http1_and_h2c_upstream_connections() {
        let http1_accepts = Arc::new(AtomicUsize::new(0));
        let h1_listener = TcpListener::bind("[::1]:0").await.unwrap();
        let h1_addr = h1_listener.local_addr().unwrap();
        let accepts_bg = http1_accepts.clone();
        let h1_server = tokio::spawn(async move {
            while let Ok((tcp, _)) = h1_listener.accept().await {
                accepts_bg.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(|_req: Request<Incoming>| async {
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok-h1\n--end--\n"))))
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tcp), svc)
                        .await;
                });
            }
        });

        // Drive 5 sequential HTTP/1.1 requests through public::serve and verify
        // the supervisor opens only 1 upstream TCP connection to the local app.
        let dir = std::env::temp_dir().join(format!("fyrtal-pool-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ca = fyrtal_pki::create_ca("pool").unwrap();
        let certs_path = dir.join("public.json");
        std::fs::write(&certs_path, certificates(&ca, &["pool.example.com"])).unwrap();
        std::fs::write(edge_key_path(&certs_path), KEY.iter().map(|b| format!("{b:02x}")).collect::<String>()).unwrap();
        let log = Log::open(&dir.join("logs"), 1 << 20, 1).unwrap();
        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let port = listener.local_addr().unwrap();
        let serving = tokio::spawn(serve(listener, certs_path, h1_addr, log, Arc::default()));

        let mut got = None;
        for _ in 0..40 {
            if let Some(ans) = browse(
                port,
                &ca,
                "pool.example.com",
                Some(KEY),
                &[
                    "GET /1 HTTP/1.1\r\nHost: pool.example.com\r\n\r\n",
                    "GET /2 HTTP/1.1\r\nHost: pool.example.com\r\n\r\n",
                    "GET /3 HTTP/1.1\r\nHost: pool.example.com\r\n\r\n",
                    "GET /4 HTTP/1.1\r\nHost: pool.example.com\r\n\r\n",
                    "GET /5 HTTP/1.1\r\nHost: pool.example.com\r\nConnection: close\r\n\r\n",
                ],
            )
            .await
            {
                got = Some(ans);
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(got.expect("pooled HTTP/1.1 requests succeeded").contains("ok-h1"));
        assert_eq!(
            http1_accepts.load(Ordering::SeqCst),
            1,
            "5 sequential HTTP/1.1 requests must reuse 1 upstream TCP connection"
        );
        serving.abort();
        let _ = std::fs::remove_dir_all(&dir);

        // Drive 5 concurrent h2c checkouts and verify they multiplex over 1 TCP connection.
        let h2_accepts = Arc::new(AtomicUsize::new(0));
        let h2_listener = TcpListener::bind("[::1]:0").await.unwrap();
        let h2_addr = h2_listener.local_addr().unwrap();
        let h2_accepts_bg = h2_accepts.clone();
        let h2_server = tokio::spawn(async move {
            while let Ok((tcp, _)) = h2_listener.accept().await {
                h2_accepts_bg.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(|_req: Request<Incoming>| async {
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok-h2c"))))
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tcp), svc)
                        .await;
                });
            }
        });

        let pool = Arc::new(LocalPool::default());
        let flow = Arc::new(Flow::default());
        let mut h2_senders = Vec::new();
        for _ in 0..5 {
            h2_senders.push(pool.get_h2c(h2_addr, &flow).await.unwrap());
        }
        // Let the h2c server accept loop observe the single TCP connection.
        for _ in 0..20 {
            if h2_accepts.load(Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(h2_accepts.load(Ordering::SeqCst), 1, "h2c streams must multiplex over 1 TCP connection");

        h1_server.abort();
        h2_server.abort();
    }

    #[tokio::test]
    async fn peer_pool_reuses_http1_over_mtls_tunnel() {
        let peer_accepts = Arc::new(AtomicUsize::new(0));
        let peer_app_listener = TcpListener::bind("[::1]:0").await.unwrap();
        let peer_app_addr = peer_app_listener.local_addr().unwrap();
        let peer_accepts_bg = peer_accepts.clone();
        let peer_app = tokio::spawn(async move {
            while let Ok((tcp, _)) = peer_app_listener.accept().await {
                peer_accepts_bg.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(|_req: Request<Incoming>| async {
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok-peer\n--end--\n"))))
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tcp), svc)
                        .await;
                });
            }
        });

        let dir = std::env::temp_dir().join(format!("fyrtal-peer-pool-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("front/tls")).unwrap();
        std::fs::create_dir_all(dir.join("api/tls")).unwrap();

        let ca = fyrtal_pki::create_ca("peerpool").unwrap();
        let front_id = "front.production.p1.fyrtal.internal";
        let api_id = "api.production.p1.fyrtal.internal";
        let front_leaf = fyrtal_pki::issue_leaf(&ca, front_id, Duration::from_secs(3600)).unwrap();
        let api_leaf = fyrtal_pki::issue_leaf(&ca, api_id, Duration::from_secs(3600)).unwrap();

        std::fs::write(dir.join("front/tls/ca.pem"), &ca.cert_pem).unwrap();
        std::fs::write(dir.join("front/tls/cert.pem"), &front_leaf.cert_pem).unwrap();
        std::fs::write(dir.join("front/tls/key.pem"), &front_leaf.key_pem).unwrap();
        std::fs::write(dir.join("api/tls/ca.pem"), &ca.cert_pem).unwrap();
        std::fs::write(dir.join("api/tls/cert.pem"), &api_leaf.cert_pem).unwrap();
        std::fs::write(dir.join("api/tls/key.pem"), &api_leaf.key_pem).unwrap();
        std::fs::write(
            dir.join("api/access.json"),
            serde_json::json!({ "callers": [front_id] }).to_string(),
        )
        .unwrap();

        let api_mesh_listener = TcpListener::bind("[::1]:0").await.unwrap();
        let api_mesh_addr = api_mesh_listener.local_addr().unwrap();
        std::fs::write(
            dir.join("front/endpoints.json"),
            serde_json::json!({ "api": [api_mesh_addr.to_string()] }).to_string(),
        )
        .unwrap();

        let front_log = Log::open(&dir.join("front/logs"), 1 << 20, 1).unwrap();
        let api_log = Log::open(&dir.join("api/logs"), 1 << 20, 1).unwrap();

        // Start peer `api` inbound mTLS listener.
        let api_net = fyrtal_spec::pod::Network {
            address: Ipv6Addr::LOCALHOST,
            service_address: Some(Ipv6Addr::LOCALHOST),
        };
        let api_mesh = fyrtal_spec::pod::Mesh {
            identity: api_id.to_string(),
            app_port: Some(peer_app_addr.port()),
            public: false,
            h2c: false,
            routes: Vec::new(),
            uses: Vec::new(),
            metrics: None,
            scrapes: false,
        };
        let api_listeners = crate::mesh::BoundListeners {
            inbound: Some(api_mesh_listener.into_std().unwrap()),
            ..Default::default()
        };
        let api_task = tokio::spawn(crate::mesh::run_with_listeners(
            api_mesh,
            api_net,
            api_listeners,
            crate::mesh::Paths::in_pod_dir(&dir.join("api")),
            api_log,
            Arc::default(),
            Arc::default(),
            Arc::new(tokio::sync::Notify::new()),
        ));

        // Start `front` public listener with a path route `/api` -> `api`.
        let certs_path = dir.join("front/public.json");
        std::fs::write(&certs_path, certificates(&ca, &["app.example.com"])).unwrap();
        std::fs::write(edge_key_path(&certs_path), KEY.iter().map(|b| format!("{b:02x}")).collect::<String>()).unwrap();
        let front_public_listener = TcpListener::bind("[::1]:0").await.unwrap();
        let front_public_addr = front_public_listener.local_addr().unwrap();
        let front_net = fyrtal_spec::pod::Network {
            address: Ipv6Addr::LOCALHOST,
            service_address: Some(Ipv6Addr::LOCALHOST),
        };
        let front_mesh = fyrtal_spec::pod::Mesh {
            identity: front_id.to_string(),
            app_port: Some(1), // unused; all requests hit `/api`
            public: true,
            h2c: false,
            routes: vec![PublicRoute {
                hostname: "app.example.com".to_string(),
                path: "/api".to_string(),
                service: "api".to_string(),
                identity: api_id.to_string(),
                h2c: false,
            }],
            uses: Vec::new(),
            metrics: None,
            scrapes: false,
        };
        let front_listeners = crate::mesh::BoundListeners {
            public: Some(front_public_listener.into_std().unwrap()),
            ..Default::default()
        };
        let front_task = tokio::spawn(crate::mesh::run_with_listeners(
            front_mesh,
            front_net,
            front_listeners,
            crate::mesh::Paths::in_pod_dir(&dir.join("front")),
            front_log,
            Arc::default(),
            Arc::default(),
            Arc::new(tokio::sync::Notify::new()),
        ));

        let mut got = None;
        for _ in 0..50 {
            if let Some(ans) = browse(
                front_public_addr,
                &ca,
                "app.example.com",
                Some(KEY),
                &[
                    "GET /api/1 HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
                    "GET /api/2 HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
                    "GET /api/3 HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
                    "GET /api/4 HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
                    "GET /api/5 HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n",
                ],
            )
            .await
            {
                if ans.contains("ok-peer") {
                    got = Some(ans);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let body = got.expect("cross-service path-routed requests succeeded");
        assert_eq!(body.matches("ok-peer").count(), 5);
        assert_eq!(
            peer_accepts.load(Ordering::SeqCst),
            1,
            "5 sequential peer-routed requests must reuse 1 Yamux stream + HTTP/1.1 connection"
        );

        front_task.abort();
        api_task.abort();
        peer_app.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn dual_key_overlap_accepts_both_current_and_previous_edge_keys() {
        let current = b"new-edge-key-0123456789abcdef012";
        let previous = b"old-edge-key-fedcba9876543210fed";
        let unknown = b"wrong-edge-key-00000000000000000";
        let keys = vec![current.to_vec(), previous.to_vec()];
        let src: SocketAddr = "203.0.113.7:44444".parse().unwrap();
        let dst: SocketAddr = "198.51.100.1:443".parse().unwrap();

        let h_new = header(src, dst, current, NOW);
        let h_old = header(src, dst, previous, NOW);
        let h_bad = header(src, dst, unknown, NOW);

        assert_eq!(read_proxy_header_any(&mut &h_new[..], &keys, NOW).await.unwrap(), src);
        assert_eq!(read_proxy_header_any(&mut &h_old[..], &keys, NOW).await.unwrap(), src);
        assert!(read_proxy_header_any(&mut &h_bad[..], &keys, NOW).await.is_err());

        // Also verify two-line edge.key file parsing.
        let dir = std::env::temp_dir().join(format!("fyrtal-dual-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key_file = dir.join("edge.key");
        let cur_hex: String = current.iter().map(|b| format!("{b:02x}")).collect();
        let prev_hex: String = previous.iter().map(|b| format!("{b:02x}")).collect();
        std::fs::write(&key_file, format!("{cur_hex}\n{prev_hex}\n")).unwrap();
        let parsed = read_keys(&key_file).unwrap();
        assert_eq!(parsed, keys);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn h2c_handshake_times_out_promptly_on_stalled_peer() {
        // 1-byte buffer ensures flushing the 24-byte HTTP/2 client preface stalls when the peer never reads.
        let (client_io, _stalled_server_io) = tokio::io::duplex(1);
        let started = Instant::now();
        let got = handshake_h2c_stream(client_io, || {}, Duration::from_millis(80)).await;
        assert!(got.is_none(), "stalled peer must time out instead of hanging forever");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn h2c_ready_handles_concurrent_requests_above_max_streams() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let svc = hyper::service::service_fn(|_req: Request<Incoming>| async {
                tokio::time::sleep(Duration::from_millis(10)).await;
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .max_concurrent_streams(2)
                .serve_connection(TokioIo::new(server_io), svc)
                .await;
        });

        let sender = handshake_h2c_stream(client_io, || {}, Duration::from_secs(2))
            .await
            .expect("h2c handshake succeeds");

        let mut handles = Vec::new();
        for _ in 0..8 {
            let mut s = sender.clone();
            handles.push(tokio::spawn(async move {
                s.ready().await.unwrap();
                let req = Request::builder()
                    .uri("http://app.local/")
                    .version(Version::HTTP_2)
                    .body(Full::new(Bytes::new()).map_err(|n| match n {}).boxed())
                    .unwrap();
                let resp = s.send_request(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                let body = resp.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(&body[..], b"ok");
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        server_task.abort();
    }
}
