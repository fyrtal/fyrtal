//! Dual TLS listeners for `fyrtal-wasm`:
//! - `:8443` (`PUBLIC_PORT`): SNI public TLS (optional signed Fyrtal edge PROXY v2 header)
//! - `:7443` (`MESH_PORT`): per-project CA mutual TLS enforcing `allowed_callers`

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use fyrtal_spec::func::FunctionSpec;
use fyrtal_spec::pod::{PublicRoute, MESH_PORT, PUBLIC_PORT};
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::header::{HeaderName, HeaderValue, HOST};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use ring::hmac;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert, ResolvesServerCertUsingSni, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{RootCertStore, ServerConfig};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_rustls::{LazyConfigAcceptor, TlsAcceptor};
use wasmtime::component::Linker;

use crate::engine::WasmEngine;
use crate::runtime::{self, HostState, LoadedFunction, MAX_BODY_BYTES};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a client may take to send a request's headers.
const HEADER_TIMEOUT: Duration = Duration::from_secs(15);
/// Connections one listener holds open at a time; more are closed as they arrive.
const MAX_CONNECTIONS: usize = 8192;
/// Headers only the host may set: they tell a function what triggered it (`x-fyrtal-trigger`,
/// `x-fyrtal-schedule`), so a caller on either listener must not be able to send them.
const RESERVED_HEADER_PREFIX: &str = "x-fyrtal-";
const PROXY_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
const SIGNATURE_TLV: u8 = 0xE1;
const SIGNED_AS: &[u8] = b"fyrtal-edge-v1";
const SIGNATURE_AGE: u64 = 120;
const CALLERS_OWN: [&str; 5] = [
    "x-forwarded-for",
    "x-real-ip",
    "x-forwarded-proto",
    "x-forwarded-host",
    "forwarded",
];

#[derive(Clone, Deserialize)]
pub struct PublicCertEntry {
    pub hostname: String,
    pub cert_pem: String,
    pub key_pem: String,
}

#[derive(Clone, Deserialize)]
pub struct MeshCertEntry {
    pub identity: String,
    pub ca_pem: String,
    pub cert_pem: String,
    pub key_pem: String,
}

/// Atomic routing & TLS state swapped on every desired-state reload.
#[derive(Default)]
pub struct RouterTable {
    /// Lowercase public hostname -> function id.
    pub by_hostname: HashMap<String, String>,
    /// Function mTLS identity -> function id.
    pub by_identity: HashMap<String, String>,
    /// Function id -> loaded function.
    pub functions: HashMap<String, Arc<LoadedFunction>>,
    /// Ids of loaded functions that are not serving yet (see `DesiredFile::standby`).
    pub standby: std::collections::HashSet<String>,
    /// Dynamic SNI acceptor for public port 8443.
    pub public_acceptor: Option<TlsAcceptor>,
    /// Per-identity mTLS acceptors for mesh port 7443 (keyed by function identity / SNI).
    pub mesh_acceptors: HashMap<String, TlsAcceptor>,
    /// Optional edge HMAC key (from `edge.json`) for verifying signed PROXY v2 headers.
    pub edge_keys: Vec<Vec<u8>>,
}

pub type SharedRouter = Arc<RwLock<Arc<RouterTable>>>;

pub type PublicAcceptorBuild = (Option<TlsAcceptor>, Vec<(String, String)>);

/// Builds a `TlsAcceptor` for public HTTPS on `:8443` from all loaded functions' public certs.
///
/// A certificate that cannot be used is left out and reported by hostname, so one tenant's
/// bad certificate costs that hostname only, not every function on the host.
pub fn build_public_acceptor(entries: &[PublicCertEntry]) -> Result<PublicAcceptorBuild> {
    let provider = fyrtal_pki::tls::pqc_public_provider();
    let mut by_name = ResolvesServerCertUsingSni::new();
    let mut rejected = Vec::new();
    let mut usable = 0usize;
    for e in entries {
        let added = (|| -> Result<()> {
            let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut e.cert_pem.as_bytes())
                .collect::<std::result::Result<_, _>>()
                .context("reading the certificate")?;
            let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut e.key_pem.as_bytes())
                .context("reading the private key")?
                .ok_or_else(|| anyhow!("no private key"))?;
            let signing = provider.key_provider.load_private_key(key).context("loading the private key")?;
            by_name
                .add(&e.hostname.to_ascii_lowercase(), CertifiedKey::new(certs, signing))
                .context("the certificate does not match its hostname")?;
            Ok(())
        })();
        match added {
            Ok(()) => usable += 1,
            Err(err) => rejected.push((e.hostname.clone(), format!("{err:#}"))),
        }
    }
    if usable == 0 {
        return Ok((None, rejected));
    }
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(by_name));
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok((Some(TlsAcceptor::from(Arc::new(cfg))), rejected))
}

/// Builds a per-function mTLS `TlsAcceptor` trusting only that function's project CA.
pub fn build_mesh_acceptor(entry: &MeshCertEntry) -> Result<TlsAcceptor> {
    let mut roots = RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut entry.ca_pem.as_bytes()) {
        roots.add(c?)?;
    }
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut entry.cert_pem.as_bytes())
        .collect::<std::result::Result<_, _>>()?;
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut entry.key_pem.as_bytes())?
        .ok_or_else(|| anyhow!("missing mTLS key for {}", entry.identity))?;
    // The project mesh is post-quantum only, like every supervisor on it.
    let provider = fyrtal_pki::tls::pqc_mtls_provider();
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
        .build()?;
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

/// Runs the public HTTPS listener (`:8443`) compatible with `fyrtal-edge`.
pub async fn run_public_listener(
    bind: SocketAddr,
    router: SharedRouter,
    engine: WasmEngine,
    linker: Arc<Linker<HostState>>,
) -> Result<()> {
    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("binding public wasm listener on {bind}"))?;
    let open = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (stream, peer) = listener.accept().await?;
        let Ok(slot) = Arc::clone(&open).try_acquire_owned() else {
            continue;
        };
        let router = Arc::clone(&router);
        let engine = engine.clone();
        let linker = Arc::clone(&linker);
        tokio::spawn(async move {
            let _slot = slot;
            let _ = handle_public_conn(stream, peer, router, engine, linker).await;
        });
    }
}

async fn handle_public_conn(
    mut stream: TcpStream,
    peer: SocketAddr,
    router: SharedRouter,
    engine: WasmEngine,
    linker: Arc<Linker<HostState>>,
) -> Result<()> {
    let _ = stream.set_nodelay(true);
    let table = router.read().unwrap().clone();
    let Some(acceptor) = table.public_acceptor.clone() else {
        return Ok(());
    };

    // If `edge_keys` is configured, read & verify the signed PROXY v2 header from `fyrtal-edge`.
    let client_ip = if !table.edge_keys.is_empty() {
        read_signed_proxy_v2(&mut stream, &table.edge_keys).await?
    } else {
        peer.ip()
    };

    let tls = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await??;
    let sni = tls
        .get_ref()
        .1
        .server_name()
        .unwrap_or_default()
        .to_ascii_lowercase();

    let svc = service_fn(move |req: Request<Incoming>| {
        let router = Arc::clone(&router);
        let engine = engine.clone();
        let linker = Arc::clone(&linker);
        let sni = sni.clone();
        async move {
            let resp = dispatch_public_request(req, &sni, client_ip, &router, &engine, &linker).await;
            Ok::<_, Infallible>(resp)
        }
    });

    let _ = http_server()
        .serve_connection(TokioIo::new(tls), svc)
        .await;
    Ok(())
}

async fn dispatch_public_request(
    req: Request<Incoming>,
    sni: &str,
    client_ip: IpAddr,
    router: &SharedRouter,
    engine: &WasmEngine,
    linker: &Linker<HostState>,
) -> Response<Full<Bytes>> {
    let host_header = req
        .headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .map(|h| h.split(':').next().unwrap_or(h).to_ascii_lowercase())
        .unwrap_or_else(|| sni.to_string());

    let table = router.read().unwrap().clone();
    let lookup_host = if !sni.is_empty() { sni } else { host_header.as_str() };
    let Some(fn_id) = table.by_hostname.get(lookup_host) else {
        return text_response(StatusCode::NOT_FOUND, "unknown function hostname\n");
    };
    let Some(func) = table.functions.get(fn_id).cloned() else {
        return text_response(StatusCode::NOT_FOUND, "function not loaded\n");
    };

    // Strip untrusted forwarding headers and stamp verified client address.
    let (mut parts, body) = req.into_parts();
    for h in CALLERS_OWN {
        parts.headers.remove(h);
    }
    strip_reserved_headers(&mut parts.headers);
    if let Ok(v) = HeaderValue::from_str(&client_ip.to_string()) {
        parts.headers.insert(HeaderName::from_static("x-forwarded-for"), v.clone());
        parts.headers.insert(HeaderName::from_static("x-real-ip"), v);
    }
    parts
        .headers
        .insert(HeaderName::from_static("x-forwarded-proto"), HeaderValue::from_static("https"));
    if let Ok(v) = HeaderValue::from_str(lookup_host) {
        parts.headers.insert(HeaderName::from_static("x-forwarded-host"), v);
    }

    // A hostname with `routes:` splits its paths between this function and other services.
    let target = select_target(&func.spec, lookup_host, parts.uri.path());
    if matches!(target, Target::NotFound) {
        return text_response(StatusCode::NOT_FOUND, "No route matches this path.\n");
    }
    let bytes = match runtime::collect_limited(body, MAX_BODY_BYTES).await {
        Ok(Some(b)) => b,
        Ok(None) => return text_response(StatusCode::PAYLOAD_TOO_LARGE, "request body too large\n"),
        Err(_) => return text_response(StatusCode::BAD_REQUEST, "failed reading request body\n"),
    };
    let request = Request::from_parts(parts, bytes);
    let answer = match target {
        Target::Peer(route) => func
            .outbound
            .forward_route(&route.service, &route.identity, request)
            .await
            .inspect_err(|e| {
                if let Some(log) = &func.log {
                    log.write_line("wasm", &format!("route {} to {} failed: {e:#}", route.path, route.service));
                }
            }),
        _ => runtime::invoke(engine, linker, &func, request).await,
    };
    match answer {
        Ok(resp) => {
            let (mut rparts, rbytes) = resp.into_parts();
            // The body was read whole, so whatever framing the sender used no longer describes it.
            rparts.headers.remove(hyper::header::TRANSFER_ENCODING);
            rparts.headers.remove(hyper::header::CONNECTION);
            Response::from_parts(rparts, Full::new(rbytes))
        }
        Err(_) => text_response(StatusCode::BAD_GATEWAY, "function execution error\n"),
    }
}

/// Where a public request for `hostname` and `path` goes.
#[derive(Debug, PartialEq)]
pub enum Target<'a> {
    /// This function handles it.
    Local,
    /// Another service of the project owns the path.
    Peer(&'a PublicRoute),
    /// The hostname is path-routed and no route covers the path.
    NotFound,
}

/// `/` matches everything; `/api` matches `/api` and `/api/...` but not `/apiv2`.
fn path_matches(req_path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    let clean = prefix.trim_end_matches('/');
    req_path == clean || req_path.strip_prefix(clean).is_some_and(|rest| rest.starts_with('/'))
}

/// Picks the longest matching route of `hostname`, the way a public supervisor does. A
/// hostname without routes belongs to the function whole.
pub fn select_target<'a>(spec: &'a FunctionSpec, hostname: &str, path: &str) -> Target<'a> {
    let hostname = hostname.trim_end_matches('.');
    let mut of_host = spec
        .routes
        .iter()
        .filter(|r| r.hostname.trim_end_matches('.').eq_ignore_ascii_case(hostname))
        .peekable();
    if of_host.peek().is_none() {
        return Target::Local;
    }
    match of_host.filter(|r| path_matches(path, &r.path)).max_by_key(|r| r.path.len()) {
        Some(r) if r.identity.eq_ignore_ascii_case(&spec.identity) => Target::Local,
        Some(r) => Target::Peer(r),
        None => Target::NotFound,
    }
}

/// Removes the headers only the host may set.
pub fn strip_reserved_headers(headers: &mut http::HeaderMap) {
    let reserved: Vec<HeaderName> = headers
        .keys()
        .filter(|name| name.as_str().starts_with(RESERVED_HEADER_PREFIX))
        .cloned()
        .collect();
    for name in reserved {
        headers.remove(name);
    }
}

/// An HTTP/1.1 and HTTP/2 connection server that gives up on a client too slow to send headers.
fn http_server() -> auto::Builder<TokioExecutor> {
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder.http1().timer(TokioTimer::new()).header_read_timeout(HEADER_TIMEOUT);
    builder.http2().timer(TokioTimer::new()).max_concurrent_streams(256);
    builder
}

/// Runs the internal project-mTLS listener (`:7443`) for service/function `uses:` calls.
///
/// Reads the TLS ClientHello's SNI to pick the target function's project CA & `TlsAcceptor`,
/// verifies the peer client certificate against that project's CA, and checks the peer's
/// SAN identity against `func.allowed_callers`.
pub async fn run_mesh_listener(
    bind: SocketAddr,
    router: SharedRouter,
    engine: WasmEngine,
    linker: Arc<Linker<HostState>>,
) -> Result<()> {
    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("binding mesh wasm listener on {bind}"))?;
    let open = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (stream, _) = listener.accept().await?;
        let Ok(slot) = Arc::clone(&open).try_acquire_owned() else {
            continue;
        };
        let router = Arc::clone(&router);
        let engine = engine.clone();
        let linker = Arc::clone(&linker);
        tokio::spawn(async move {
            let _slot = slot;
            let _ = handle_mesh_conn(stream, router, engine, linker).await;
        });
    }
}

async fn handle_mesh_conn(
    stream: TcpStream,
    router: SharedRouter,
    engine: WasmEngine,
    linker: Arc<Linker<HostState>>,
) -> Result<()> {
    let _ = stream.set_nodelay(true);
    // Read the whole ClientHello before choosing a project CA. A post-quantum hello is
    // larger than one segment and its extensions come in random order, so the server
    // name cannot be picked out of a fixed-size peek.
    let start = timeout(
        HANDSHAKE_TIMEOUT,
        LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream),
    )
    .await??;
    let sni = start
        .client_hello()
        .server_name()
        .ok_or_else(|| anyhow!("mTLS mesh connection missing SNI"))?
        .to_ascii_lowercase();

    let table = router.read().unwrap().clone();
    let acceptor = table
        .mesh_acceptors
        .get(&sni)
        .cloned()
        .ok_or_else(|| anyhow!("unknown function identity {sni:?}"))?;
    let fn_id = table
        .by_identity
        .get(&sni)
        .cloned()
        .ok_or_else(|| anyhow!("no function bound to identity {sni:?}"))?;
    let func = table
        .functions
        .get(&fn_id)
        .cloned()
        .ok_or_else(|| anyhow!("function {fn_id} missing"))?;

    let tls = timeout(HANDSHAKE_TIMEOUT, start.into_stream(Arc::clone(acceptor.config()))).await??;
    let peer_identity = peer_san_dns(&tls).ok_or_else(|| anyhow!("peer certificate missing DNS SAN"))?;
    if !func.allowed_callers.iter().any(|c| c.eq_ignore_ascii_case(&peer_identity)) {
        if let Some(log) = &func.log {
            log.write_line("wasm", &format!("refused mTLS caller {peer_identity:?} (not in uses)"));
        }
        bail!("caller {peer_identity:?} not allowed to invoke {}", func.spec.name);
    }

    let svc = service_fn(move |req: Request<Incoming>| {
        let func = Arc::clone(&func);
        let engine = engine.clone();
        let linker = Arc::clone(&linker);
        async move {
            let (mut parts, body) = req.into_parts();
            strip_reserved_headers(&mut parts.headers);
            let bytes = match runtime::collect_limited(body, MAX_BODY_BYTES).await {
                Ok(Some(b)) => b,
                Ok(None) => {
                    return Ok::<_, Infallible>(text_response(StatusCode::PAYLOAD_TOO_LARGE, "request body too large\n"))
                }
                Err(_) => return Ok::<_, Infallible>(text_response(StatusCode::BAD_REQUEST, "bad body\n")),
            };
            let resp = match runtime::invoke(&engine, &linker, &func, Request::from_parts(parts, bytes)).await {
                Ok(r) => {
                    let (rp, rb) = r.into_parts();
                    Response::from_parts(rp, Full::new(rb))
                }
                Err(_) => text_response(StatusCode::BAD_GATEWAY, "function execution error\n"),
            };
            Ok::<_, Infallible>(resp)
        }
    });

    let _ = http_server()
        .serve_connection(TokioIo::new(tls), svc)
        .await;
    Ok(())
}

fn text_response(status: StatusCode, msg: &'static str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from_static(msg.as_bytes())))
        .unwrap()
}

/// Extracts the first DNS Subject Alternative Name from the verified peer mTLS certificate.
fn peer_san_dns(tls: &tokio_rustls::server::TlsStream<TcpStream>) -> Option<String> {
    let certs = tls.get_ref().1.peer_certificates()?;
    let leaf = certs.first()?;
    fyrtal_pki::dns_names(leaf.as_ref()).ok()?.into_iter().next()
}

/// Reads and verifies the Fyrtal signed PROXY protocol v2 preamble from `fyrtal-edge`.
async fn read_signed_proxy_v2<R: AsyncRead + Unpin>(stream: &mut R, keys: &[Vec<u8>]) -> Result<IpAddr> {
    let mut head = [0u8; 16];
    timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut head))
        .await
        .context("reading PROXY v2 header")??;
    if &head[..12] != PROXY_SIGNATURE {
        bail!("connection did not begin with a PROXY protocol v2 header");
    }
    if (head[12] & 0xf0) != 0x20 || (head[12] & 0x0f) != 0x01 {
        bail!("unsupported PROXY v2 version or command");
    }
    let body_len = u16::from_be_bytes([head[14], head[15]]) as usize;
    if body_len > 2048 {
        bail!("oversized PROXY v2 header");
    }
    let mut body = vec![0u8; body_len];
    timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut body))
        .await
        .context("reading PROXY v2 body")??;

    let (addr_len, client_ip) = match head[13] {
        0x11 if body.len() >= 12 => {
            let ip = IpAddr::V4(Ipv4Addr::new(body[0], body[1], body[2], body[3]));
            (12usize, ip)
        }
        0x21 if body.len() >= 36 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&body[..16]);
            let v6 = Ipv6Addr::from(octets);
            let ip = v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6));
            (36usize, ip)
        }
        _ => bail!("unsupported PROXY v2 address family"),
    };

    let mut pos = addr_len;
    let mut verified = false;
    while pos + 3 <= body.len() {
        let tlv_type = body[pos];
        let tlv_len = u16::from_be_bytes([body[pos + 1], body[pos + 2]]) as usize;
        pos += 3;
        let Some(val) = body.get(pos..pos + tlv_len) else { break };
        pos += tlv_len;
        if tlv_type == SIGNATURE_TLV && val.len() == 40 {
            let ts = u64::from_be_bytes(val[..8].try_into().unwrap());
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if now.abs_diff(ts) > SIGNATURE_AGE {
                bail!("expired edge PROXY v2 signature");
            }
            let mut msg = Vec::with_capacity(SIGNED_AS.len() + 8 + 1 + addr_len);
            msg.extend_from_slice(SIGNED_AS);
            msg.extend_from_slice(&val[..8]);
            msg.push(head[13]);
            msg.extend_from_slice(&body[..addr_len]);
            let ok = keys
                .iter()
                .any(|key| hmac::verify(&hmac::Key::new(hmac::HMAC_SHA256, key), &msg, &val[8..]).is_ok());
            if !ok {
                bail!("invalid edge PROXY v2 signature");
            }
            verified = true;
            break;
        }
    }
    if !verified {
        bail!("missing Fyrtal edge signature in PROXY v2 header");
    }
    Ok(client_ip)
}

/// Helper for unit/integration tests that bind ephemeral ports.
pub fn default_public_bind(ip: IpAddr) -> SocketAddr {
    SocketAddr::new(ip, PUBLIC_PORT)
}

pub fn default_mesh_bind(ip: IpAddr) -> SocketAddr {
    SocketAddr::new(ip, MESH_PORT)
}

#[allow(dead_code)]
fn _assert_resolver_send(_: &dyn ResolvesServerCert, _: &ClientHello<'_>) {}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    /// Builds a signed PROXY v2 header using the exact wire layout produced by `fyrtal-edge::proxy`.
    fn build_edge_proxy_v2(client: SocketAddr, dest: SocketAddr, key: &[u8], now_secs: u64) -> Vec<u8> {
        let (fam, addrs) = match (client, dest) {
            (SocketAddr::V4(s), SocketAddr::V4(d)) => {
                let mut a = Vec::with_capacity(12);
                a.extend_from_slice(&s.ip().octets());
                a.extend_from_slice(&d.ip().octets());
                a.extend_from_slice(&s.port().to_be_bytes());
                a.extend_from_slice(&d.port().to_be_bytes());
                (0x11u8, a)
            }
            (SocketAddr::V6(s), SocketAddr::V6(d)) => {
                let mut a = Vec::with_capacity(36);
                a.extend_from_slice(&s.ip().octets());
                a.extend_from_slice(&d.ip().octets());
                a.extend_from_slice(&s.port().to_be_bytes());
                a.extend_from_slice(&d.port().to_be_bytes());
                (0x21u8, a)
            }
            _ => panic!("mismatched address families"),
        };
        let ts = now_secs.to_be_bytes();
        let mut signed = Vec::with_capacity(SIGNED_AS.len() + 8 + 1 + addrs.len());
        signed.extend_from_slice(SIGNED_AS);
        signed.extend_from_slice(&ts);
        signed.push(fam);
        signed.extend_from_slice(&addrs);
        let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), &signed);

        let body_len = addrs.len() + 3 + 8 + 32;
        let mut out = Vec::with_capacity(16 + body_len);
        out.extend_from_slice(PROXY_SIGNATURE);
        out.push(0x21);
        out.push(fam);
        out.extend_from_slice(&(body_len as u16).to_be_bytes());
        out.extend_from_slice(&addrs);
        out.push(SIGNATURE_TLV);
        out.extend_from_slice(&40u16.to_be_bytes());
        out.extend_from_slice(&ts);
        out.extend_from_slice(tag.as_ref());
        out
    }

    async fn run_read(bytes: &[u8], keys: &[Vec<u8>]) -> Result<IpAddr> {
        let (mut writer, mut reader) = tokio::io::duplex(256);
        writer.write_all(bytes).await.unwrap();
        writer.shutdown().await.unwrap();
        read_signed_proxy_v2(&mut reader, keys).await
    }

    #[tokio::test]
    async fn verifies_edge_signed_proxy_v2_headers_and_rejects_tampering() {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let key_new = b"edge-key-new-32-bytes-0123456789".to_vec();
        let key_old = b"edge-key-old-32-bytes-9876543210".to_vec();
        let keys = vec![key_new.clone(), key_old.clone()];

        // IPv4 with current key.
        let v4 = build_edge_proxy_v2("203.0.113.9:51234".parse().unwrap(), "198.51.100.1:443".parse().unwrap(), &key_new, now);
        assert_eq!(run_read(&v4, &keys).await.unwrap(), "203.0.113.9".parse::<IpAddr>().unwrap());

        // IPv6 with previous key (overlap window).
        let v6 = build_edge_proxy_v2("[2001:db8::42]:51234".parse().unwrap(), "[2001:db8::1]:443".parse().unwrap(), &key_old, now);
        assert_eq!(run_read(&v6, &keys).await.unwrap(), "2001:db8::42".parse::<IpAddr>().unwrap());

        // IPv4-mapped IPv6 canonicalizes to IPv4.
        let mapped = build_edge_proxy_v2("[::ffff:203.0.113.77]:51234".parse().unwrap(), "[::ffff:198.51.100.1]:443".parse().unwrap(), &key_new, now);
        assert_eq!(run_read(&mapped, &keys).await.unwrap(), "203.0.113.77".parse::<IpAddr>().unwrap());

        // Non-TCP transport nibble (0x12 = IPv4 UDP) is rejected.
        let mut udp = v4.clone();
        udp[13] = 0x12;
        assert!(run_read(&udp, &keys).await.is_err());

        // Wrong key is rejected.
        let wrong = build_edge_proxy_v2("203.0.113.9:51234".parse().unwrap(), "198.51.100.1:443".parse().unwrap(), b"wrong-key", now);
        assert!(run_read(&wrong, &keys).await.is_err());

        // Expired timestamp is rejected.
        let expired = build_edge_proxy_v2("203.0.113.9:51234".parse().unwrap(), "198.51.100.1:443".parse().unwrap(), &key_new, now - SIGNATURE_AGE - 10);
        assert!(run_read(&expired, &keys).await.is_err());
    }
}
