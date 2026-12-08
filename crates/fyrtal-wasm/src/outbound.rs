//! Outbound HTTP policy & project mTLS dialer for Wasm functions.
//!
//! Two outbound paths exist for `wasi:http/outgoing-handler`:
//! 1. **Project `uses:` dependencies:** requests to `http://localhost:<port>/...` or
//!    `http://<dep-name>/...` are intercepted and sent directly over **project mTLS**
//!    to the dependency's `MESH_PORT` (`7443`) using this function's project certificate.
//! 2. **External `egress:` origins:** requests to public internet origins are refused
//!    by default unless explicitly listed in `spec.functions.<name>.egress`, and
//!    resolved IPs are checked against private/loopback/link-local ranges (SSRF protection).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use fyrtal_spec::pod::Upstream;
use http::{Request, Response, Uri};
use http_body_util::Full;
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

/// The request was refused by policy: its target is not in `uses:` or `egress:`, or resolves
/// only to addresses a function may not reach.
#[derive(Debug)]
pub struct Denied(String);

impl std::fmt::Display for Denied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Denied {}

/// The answer's body was larger than a function may be handed.
#[derive(Debug)]
pub struct ResponseTooLarge;

impl std::fmt::Display for ResponseTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "response body is larger than {} bytes", crate::runtime::MAX_OUTBOUND_BODY_BYTES)
    }
}
impl std::error::Error for ResponseTooLarge {}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Normalized allowed external origin (`scheme`, lowercase `host`, effective `port`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedOrigin {
    pub scheme: String,
    pub host: String,
    pub port: u16,
}

impl AllowedOrigin {
    pub fn parse(origin: &str) -> Result<Self> {
        let uri: Uri = origin.parse().with_context(|| format!("parsing egress origin {origin:?}"))?;
        let scheme = uri
            .scheme_str()
            .ok_or_else(|| anyhow!("egress origin {origin:?} missing scheme"))?
            .to_ascii_lowercase();
        if scheme != "https" && scheme != "http" {
            bail!("egress origin {origin:?} must use http or https");
        }
        let host = uri
            .host()
            .ok_or_else(|| anyhow!("egress origin {origin:?} missing host"))?
            .to_ascii_lowercase();
        let port = uri.port_u16().unwrap_or(if scheme == "https" { 443 } else { 80 });
        Ok(Self { scheme, host, port })
    }

    pub fn matches(&self, scheme: &str, host: &str, port: u16) -> bool {
        self.scheme == scheme.to_ascii_lowercase()
            && self.host == host.to_ascii_lowercase()
            && self.port == port
    }
}

/// Per-function outbound networking context (project mTLS + egress allowlist).
#[derive(Clone)]
pub struct OutboundPolicy {
    pub uses: Vec<Upstream>,
    /// Dependency name -> target `[ipv6]:7443` mesh endpoints.
    pub endpoints: HashMap<String, Vec<String>>,
    /// Project mTLS client config (signed by the project's CA).
    pub mesh_tls: Option<Arc<ClientConfig>>,
    /// Explicitly allowed external origins.
    pub allowed_egress: Vec<AllowedOrigin>,
    /// External HTTPS/HTTP client using system/webpki roots (configured per pinned socket).
    pub external_tls: Arc<ClientConfig>,
    /// The `/64` this host's pods (and this daemon) live in. It is a provider-routed global
    /// prefix, so the reserved-range check does not cover it, and the daemon reaches local pods
    /// from the host's own network namespace, where the pod firewall's forward rules do not apply.
    pub host_pod_prefix: Option<[u8; 8]>,
    /// Allows connecting to private/loopback IPs for tests only.
    pub allow_private_egress_for_tests: bool,
}

impl OutboundPolicy {
    pub fn new(
        uses: Vec<Upstream>,
        endpoints: HashMap<String, Vec<String>>,
        mesh_tls: Option<Arc<ClientConfig>>,
        egress_origins: &[String],
    ) -> Result<Self> {
        let mut allowed_egress = Vec::with_capacity(egress_origins.len());
        for o in egress_origins {
            allowed_egress.push(AllowedOrigin::parse(o)?);
        }
        Ok(Self {
            uses,
            endpoints,
            mesh_tls,
            allowed_egress,
            external_tls: default_external_tls()?,
            host_pod_prefix: None,
            allow_private_egress_for_tests: false,
        })
    }

    /// Closes external egress to the `/64` that `listen_ip` sits in (the host's pod prefix).
    pub fn with_host_address(mut self, listen_ip: IpAddr) -> Self {
        self.host_pod_prefix = pod_prefix_of(listen_ip);
        self
    }

    fn egress_target_allowed(&self, ip: IpAddr) -> bool {
        self.allow_private_egress_for_tests
            || !(is_disallowed_external_ip(ip) || in_prefix(self.host_pod_prefix, ip) || is_local_address(ip))
    }

    /// Executes an outbound HTTP request from a Wasm guest, enforcing `uses:` and `egress:`.
    pub async fn send(&self, req: Request<Bytes>) -> Result<Response<Bytes>> {
        let uri = req.uri();
        let scheme = uri.scheme_str().unwrap_or("http").to_ascii_lowercase();
        let host = uri
            .host()
            .ok_or_else(|| anyhow!("outbound request missing host"))?
            .to_ascii_lowercase();
        let port = uri.port_u16().unwrap_or(if scheme == "https" { 443 } else { 80 });

        // 1. Check if this targets a declared `uses:` dependency (`localhost:<port>` or `<dep-name>`).
        if let Some(upstream) = self.match_upstream(&host, port) {
            return self.send_mesh(&upstream.name, &upstream.identity, req).await;
        }

        // 2. Otherwise require an explicit `egress:` allowlist match.
        if !self.allowed_egress.iter().any(|o| o.matches(&scheme, &host, port)) {
            return Err(Denied(format!(
                "outbound request to {scheme}://{host}:{port} denied: not listed in uses or egress"
            ))
            .into());
        }

        self.send_external(&scheme, &host, port, req).await
    }

    fn match_upstream(&self, host: &str, port: u16) -> Option<&Upstream> {
        if host == "localhost" || host == "127.0.0.1" || host == "::1" {
            self.uses.iter().find(|u| u.local_port == port)
        } else {
            self.uses.iter().find(|u| u.name.eq_ignore_ascii_case(host))
        }
    }

    /// Sends a public request on to the service that owns its path (a `routes:` entry of a
    /// hostname this function is the primary owner of), over project mTLS as this function.
    pub async fn forward_route(&self, service: &str, identity: &str, req: Request<Bytes>) -> Result<Response<Bytes>> {
        self.send_mesh(service, identity, req).await
    }

    async fn send_mesh(&self, name: &str, identity: &str, mut req: Request<Bytes>) -> Result<Response<Bytes>> {
        let tls = self
            .mesh_tls
            .as_ref()
            .ok_or_else(|| anyhow!("no project mTLS certificate loaded for dependency {name}"))?;
        let addrs = self
            .endpoints
            .get(name)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| anyhow!("no active endpoints for dependency {name}"))?;

        let server_name = ServerName::try_from(identity.to_string())
            .map_err(|_| anyhow!("invalid peer identity {identity}"))?;
        let connector = TlsConnector::from(Arc::clone(tls));

        let mut last_err = None;
        for addr_str in addrs {
            let addr: SocketAddr = match addr_str.parse() {
                Ok(a) => a,
                Err(e) => {
                    last_err = Some(anyhow!("invalid endpoint {addr_str:?}: {e}"));
                    continue;
                }
            };
            match timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
                Ok(Ok(tcp)) => {
                    let _ = tcp.set_nodelay(true);
                    match timeout(CONNECT_TIMEOUT, connector.connect(server_name.clone(), tcp)).await {
                        Ok(Ok(tls_stream)) => {
                            // Normalize request URI to origin-form path+query for HTTP/1.1 over mTLS.
                            let pq = req
                                .uri()
                                .path_and_query()
                                .map(|p| p.as_str())
                                .unwrap_or("/")
                                .to_string();
                            *req.uri_mut() = pq.parse()?;
                            if !req.headers().contains_key(http::header::HOST) {
                                req.headers_mut()
                                    .insert(http::header::HOST, name.parse()?);
                            }
                            return send_http1(TokioIo::new(tls_stream), req).await;
                        }
                        Ok(Err(e)) => last_err = Some(anyhow!("mTLS handshake with {}: {e}", name)),
                        Err(_) => last_err = Some(anyhow!("mTLS handshake with {} timed out", name)),
                    }
                }
                Ok(Err(e)) => last_err = Some(anyhow!("connect to {} ({addr}): {e}", name)),
                Err(_) => last_err = Some(anyhow!("connect to {} ({addr}) timed out", name)),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("could not reach {}", name)))
    }

    async fn send_external(
        &self,
        scheme: &str,
        host: &str,
        port: u16,
        mut req: Request<Bytes>,
    ) -> Result<Response<Bytes>> {
        let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
            .await
            .with_context(|| format!("resolving {host}:{port}"))?
            .collect();
        if resolved.is_empty() {
            bail!("DNS returned no addresses for {host}");
        }
        let target = resolved
            .into_iter()
            .find(|sa| self.egress_target_allowed(sa.ip()))
            .ok_or_else(|| Denied(format!("egress to {host} blocked: resolved only to private, reserved or this host's own addresses")))?;

        let pq = req
            .uri()
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/")
            .to_string();
        *req.uri_mut() = pq.parse()?;
        if !req.headers().contains_key(http::header::HOST) {
            let host_hdr = if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
                host.to_string()
            } else {
                format!("{host}:{port}")
            };
            req.headers_mut().insert(http::header::HOST, host_hdr.parse()?);
        }

        let tcp = timeout(CONNECT_TIMEOUT, TcpStream::connect(target))
            .await
            .context("egress connect timed out")??;
        let _ = tcp.set_nodelay(true);

        if scheme == "https" {
            let server_name = ServerName::try_from(host.to_string())
                .map_err(|_| anyhow!("invalid TLS server name {host:?}"))?;
            let connector = TlsConnector::from(Arc::clone(&self.external_tls));
            let tls = timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp))
                .await
                .context("egress TLS handshake timed out")??;
            send_http1(TokioIo::new(tls), req).await
        } else {
            send_http1(TokioIo::new(tcp), req).await
        }
    }
}

async fn send_http1<IO>(io: TokioIo<IO>, req: Request<Bytes>) -> Result<Response<Bytes>>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let (mut parts, body) = req.into_parts();
    // A request that arrived over HTTP/2 is sent on as HTTP/1.1.
    parts.version = http::Version::HTTP_11;
    let hyper_req = Request::from_parts(parts, Full::new(body));
    let resp = timeout(REQUEST_TIMEOUT, sender.send_request(hyper_req))
        .await
        .context("outbound HTTP request timed out")??;
    let (rparts, rbody) = resp.into_parts();
    let bytes = crate::runtime::collect_limited(rbody, crate::runtime::MAX_OUTBOUND_BODY_BYTES)
        .await?
        .ok_or(ResponseTooLarge)?;
    Ok(Response::from_parts(rparts, bytes))
}

/// Builds a project mTLS `ClientConfig` from PEM CA, cert, and key.
pub fn build_mesh_client_config(ca_pem: &str, cert_pem: &str, key_pem: &str) -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut ca_pem.as_bytes()) {
        roots.add(c?)?;
    }
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_pem.as_bytes())
        .collect::<std::result::Result<_, _>>()?;
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_pem.as_bytes())?
        .ok_or_else(|| anyhow!("no private key in function PEM"))?;
    // The project mesh is post-quantum only, like every supervisor on it.
    let cfg = ClientConfig::builder_with_provider(fyrtal_pki::tls::pqc_mtls_provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)?;
    Ok(Arc::new(cfg))
}

fn default_external_tls() -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    let certs = rustls_native_certs_or_empty();
    for c in certs {
        let _ = roots.add(c);
    }
    let cfg = ClientConfig::builder_with_provider(fyrtal_pki::tls::pqc_public_provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn rustls_native_certs_or_empty() -> Vec<CertificateDer<'static>> {
    // Load standard system CA bundle paths on Linux/macOS without extra crate deps.
    for path in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
    ] {
        if let Ok(bytes) = std::fs::read(path) {
            let parsed: Vec<_> = rustls_pemfile::certs(&mut bytes.as_slice())
                .filter_map(std::result::Result::ok)
                .collect();
            if !parsed.is_empty() {
                return parsed;
            }
        }
    }
    Vec::new()
}

/// Returns `true` if `ip` is loopback, private, link-local, metadata, ULA, CGNAT, or multicast.
pub fn is_disallowed_external_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_disallowed_v4(mapped);
            }
            is_disallowed_v6(v6)
        }
    }
}

/// The `/64` of a global IPv6 listen address; `None` for IPv4, loopback and other reserved addresses.
pub fn pod_prefix_of(ip: IpAddr) -> Option<[u8; 8]> {
    match ip {
        IpAddr::V6(v6) if !is_disallowed_external_ip(ip) => v6.octets()[..8].try_into().ok(),
        _ => None,
    }
}

fn in_prefix(prefix: Option<[u8; 8]>, ip: IpAddr) -> bool {
    match (prefix, ip) {
        (Some(prefix), IpAddr::V6(v6)) => v6.octets()[..8] == prefix,
        _ => false,
    }
}

/// Whether `ip` is assigned to this host, found by asking the kernel to bind to it. The daemon
/// shares the host's network namespace, so the host's public addresses lead to the host's own
/// services (SSH, the agent, other tenants' listeners), not to the internet. Any failure other
/// than "not a local address" counts as local, so the check fails closed.
pub(crate) fn is_local_address(ip: IpAddr) -> bool {
    match std::net::UdpSocket::bind(SocketAddr::new(ip, 0)) {
        Ok(_) => true,
        Err(e) => e.kind() != std::io::ErrorKind::AddrNotAvailable,
    }
}

fn is_disallowed_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)     // 192.0.0.0/24
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // benchmark
}

fn is_disallowed_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA (includes Fyrtal pod prefix fd00::/8)
        || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_private_and_metadata_ips() {
        assert!(is_disallowed_external_ip("127.0.0.1".parse().unwrap()));
        assert!(is_disallowed_external_ip("10.0.0.1".parse().unwrap()));
        assert!(is_disallowed_external_ip("169.254.169.254".parse().unwrap()));
        assert!(is_disallowed_external_ip("192.168.1.5".parse().unwrap()));
        assert!(is_disallowed_external_ip("100.64.0.1".parse().unwrap()));
        assert!(is_disallowed_external_ip("::1".parse().unwrap()));
        assert!(is_disallowed_external_ip("fd00:f::1".parse().unwrap()));
        assert!(is_disallowed_external_ip("fe80::1".parse().unwrap()));
        assert!(is_disallowed_external_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_disallowed_external_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_disallowed_external_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn blocks_the_hosts_own_pod_prefix_and_addresses() {
        let policy = OutboundPolicy::new(vec![], HashMap::new(), None, &[])
            .unwrap()
            .with_host_address("2a01:4f8:1:2::f000:1".parse().unwrap());
        // A pod on this host, in the provider-routed global prefix.
        assert!(!policy.egress_target_allowed("2a01:4f8:1:2::a1".parse().unwrap()));
        assert!(!policy.egress_target_allowed("2a01:4f8:1:2::f000:1".parse().unwrap()));
        // Another host's prefix is the internet as far as this host can tell.
        assert!(policy.egress_target_allowed("2a01:4f8:1:3::a1".parse().unwrap()));
        assert!(policy.egress_target_allowed("1.1.1.1".parse().unwrap()));
        // A loopback listen address (the default) names no pod prefix.
        assert_eq!(pod_prefix_of("::1".parse().unwrap()), None);
        assert_eq!(pod_prefix_of("127.0.0.1".parse().unwrap()), None);
        // Addresses assigned to this machine are local whatever range they are in.
        assert!(is_local_address("127.0.0.1".parse().unwrap()));
        assert!(!is_local_address("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn matches_egress_origins_strictly() {
        let a = AllowedOrigin::parse("https://api.stripe.com").unwrap();
        assert!(a.matches("https", "api.stripe.com", 443));
        assert!(!a.matches("http", "api.stripe.com", 80));
        assert!(!a.matches("https", "evil.stripe.com", 443));
    }
}
