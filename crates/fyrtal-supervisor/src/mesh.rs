//! Encrypted connections between services.
//!
//! The application never sees TLS. The supervisor stands between it and every
//! other service, on the host's side of the pod's link:
//!
//! ```text
//!  other service ──mTLS──▶ [service address]:7443 ──plain──▶ application port
//!  application ──plain──▶ [service address]:10000 ──mTLS──▶ the service it uses
//! ```
//!
//! Inbound, a peer must present a certificate from this project's CA whose
//! identity has the same scope (same project, same environment), and be one of
//! the callers the control plane lists for this pod: the services that declare
//! it in `uses` or route to it. Outbound, the other side must present exactly
//! the identity the spec names.
//!
//! # Tunnels
//!
//! Two supervisors keep one TLS connection open between them, a *tunnel*, and
//! carry every connection of the application inside it as a separate stream.
//! The TLS handshake, with its certificate checks, happens once per tunnel and
//! not once per connection, so an application that opens a connection for every
//! request pays no handshake for it.
//!
//! Whether a tunnel is used is agreed in the handshake itself. A peer that does
//! not offer it, such as a supervisor started before tunnels existed, is served
//! the old way: one TLS connection per application connection.
//!
//! # Metrics
//!
//! A pod whose spec names a metrics port has a second listener next to the
//! first, on [`METRICS_PORT`]. It works the same way, with two differences: it
//! leads to the metrics port, and it lets in only the project's scrapers. What
//! a scraper does with it is in `scrape.rs`.
//!
//! Certificates and the list of endpoints are files written by the agent. They
//! change while the pod runs, so they are re-read whenever they change. A tunnel
//! made with an older certificate takes no new streams; it stays open only until
//! the streams it already carries have ended.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{anyhow, bail, Context, Result};
use futures_util::StreamExt;
use fyrtal_spec::pod::{Mesh, Network, Upstream, MESH_PORT, METRICS_PORT, SCRAPE_PORT};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_yamux::Session;

use crate::logs::{note, Log};
use crate::stats::{Counted, Flow, Traffic};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const RELOAD_EVERY: Duration = Duration::from_secs(2);
const MAX_INBOUND_CONNECTIONS: usize = 512;
const MAX_OUTBOUND_CONNECTIONS: usize = 2048;

static NEXT_TLS_ID: AtomicU64 = AtomicU64::new(1);

fn next_tls_id() -> u64 {
    NEXT_TLS_ID.fetch_add(1, Ordering::Relaxed)
}

type FileStamp = (SystemTime, u64, u64);

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let m = std::fs::metadata(path).ok()?;
    Some((m.modified().ok()?, m.len(), m.ino()))
}

/// What two supervisors offer each other in the TLS handshake when both can
/// carry many connections over one tunnel.
const MUX_PROTOCOL: &[u8] = b"fyrtal-mux/1";
/// A tunnel takes new streams for this long, then a fresh one replaces it.
const TUNNEL_MAX_AGE: Duration = Duration::from_secs(3600);
/// How often a tunnel that takes no new streams checks whether it can close.
const RETIRED_CHECK_EVERY: Duration = Duration::from_secs(5);
/// How often an idle tunnel is probed. A peer that vanished without closing its
/// connection, such as a host that lost power, is noticed within about this long.
const TUNNEL_KEEPALIVE: Duration = Duration::from_secs(10);
/// Maximum Yamux receive window per stream (1 MiB, up from 256 KiB default)
/// so high-bandwidth DB/RPC streams do not stall on window updates.
const TUNNEL_MAX_STREAM_WINDOW: u32 = 1024 * 1024;
/// Stream accept backlog per Yamux tunnel.
const TUNNEL_ACCEPT_BACKLOG: usize = 512;
/// Userspace bidirectional copy buffer size (64 KiB vs Tokio's 8 KiB default)
/// to cut syscall/wake overhead on bulk mesh traffic.
pub(crate) const COPY_BUF_SIZE: usize = 64 * 1024;
/// A pair of pods starts with one tunnel. Another is opened when every tunnel
/// between them already carries this many connections...
const STREAMS_BEFORE_ANOTHER_TUNNEL: usize = 64;
/// ...up to this many tunnels. Each tunnel is its own TLS session, so several
/// of them let a busy pair use several cores, and a lost packet holds up only
/// the connections in one of them.
const MAX_TUNNELS_PER_POD: usize = 4;
const LOG_AT_MOST_EVERY: Duration = Duration::from_secs(10);

/// Returns the `/64` host prefix bytes of an IPv6 address.
pub(crate) fn prefix64(ip: std::net::Ipv6Addr) -> [u8; 8] {
    let o = ip.octets();
    [o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7]]
}

/// Orders `endpoints` round-robin starting at `turn`, preferring endpoints
/// sharing `local_prefix` (co-located on the same host `/64`) before remote
/// endpoints as automatic failover.
pub(crate) fn order_endpoints(
    endpoints: &[SocketAddr],
    local_prefix: Option<[u8; 8]>,
    turn: usize,
) -> Vec<SocketAddr> {
    let count = endpoints.len();
    if count == 0 {
        return Vec::new();
    }
    let Some(prefix) = local_prefix else {
        let first = turn % count;
        return (0..count).map(|i| endpoints[(first + i) % count]).collect();
    };
    let (local, remote): (Vec<SocketAddr>, Vec<SocketAddr>) = endpoints.iter().copied().partition(|a| match a.ip() {
        std::net::IpAddr::V6(v6) => prefix64(v6) == prefix,
        std::net::IpAddr::V4(_) => false,
    });
    if local.is_empty() || remote.is_empty() {
        let first = turn % count;
        return (0..count).map(|i| endpoints[(first + i) % count]).collect();
    }
    let mut ordered = Vec::with_capacity(count);
    let lfirst = turn % local.len();
    for i in 0..local.len() {
        ordered.push(local[(lfirst + i) % local.len()]);
    }
    let rfirst = turn % remote.len();
    for i in 0..remote.len() {
        ordered.push(remote[(rfirst + i) % remote.len()]);
    }
    ordered
}

/// The files the agent keeps up to date for this pod.
#[derive(Clone)]
pub struct Paths {
    pub cert: PathBuf,
    pub key: PathBuf,
    pub ca: PathBuf,
    pub endpoints: PathBuf,
    /// Who may open connections to this pod.
    pub access: PathBuf,
    /// Who scrapes this pod and whom it scrapes.
    pub scrape: PathBuf,
    /// Where this pod's logs are sent.
    pub logs: PathBuf,
    /// The pod's log files.
    pub log_dir: PathBuf,
    /// How far the pod's logs have been sent.
    pub logs_sent: PathBuf,
    /// Certificates for the pod's public hostnames, if it has any.
    pub public: PathBuf,
}

impl Paths {
    pub fn in_pod_dir(pod_dir: &Path) -> Self {
        Self {
            cert: pod_dir.join("tls/cert.pem"),
            key: pod_dir.join("tls/key.pem"),
            ca: pod_dir.join("tls/ca.pem"),
            endpoints: pod_dir.join("endpoints.json"),
            access: pod_dir.join("access.json"),
            scrape: pod_dir.join("scrape.json"),
            logs: pod_dir.join("logs.json"),
            log_dir: pod_dir.join("logs"),
            logs_sent: pod_dir.join("logs-sent.json"),
            public: crate::public::certificates_path(pod_dir),
        }
    }

    /// Changes whenever any of the files is replaced (mtime, size, inode).
    fn stamp(&self) -> [Option<FileStamp>; 7] {
        [&self.cert, &self.key, &self.ca, &self.endpoints, &self.scrape, &self.logs, &self.access].map(|p| file_stamp(p))
    }
}

/// TLS settings and endpoints as of the last successful load.
pub struct Live {
    /// Changes only when the pod's TLS certificate/key/CA actually changes,
    /// so reloading endpoints/scrape/logs does not retire unrelated tunnels.
    tls_id: u64,
    acceptor: TlsAcceptor,
    connector: TlsConnector,
    /// Dependency name to the addresses of the pods that serve it.
    endpoints: HashMap<String, Vec<SocketAddr>>,
    /// The identities that may connect to this pod's application. `None` when the
    /// agent has written no list, as an agent from before the lists does not: then
    /// any service of the same project and environment may.
    callers: Option<Vec<String>>,
    /// Where the list of callers is, to read again before refusing someone.
    access_path: Option<PathBuf>,
    scrape: Scrape,
    logs: LogsTo,
}

impl Live {
    pub(crate) fn logs(&self) -> &LogsTo {
        &self.logs
    }

    pub(crate) fn scrape(&self) -> &Scrape {
        &self.scrape
    }

    /// Whether a peer presenting `names` is one of this pod's callers.
    pub(crate) fn admits(&self, names: &[String]) -> bool {
        match &self.callers {
            None => true,
            Some(callers) => names.iter().any(|n| callers.contains(n)),
        }
    }

    /// As [`Live::admits`], but a peer not on the list as last read is checked against the
    /// file once more. A job that starts now is put on the list just before it starts, and
    /// the list is otherwise re-read only every few seconds: it must not be turned away for that.
    fn admits_now(&self, names: &[String]) -> bool {
        if self.admits(names) {
            return true;
        }
        let Some(path) = &self.access_path else { return false };
        match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice::<Access>(&bytes).is_ok_and(|a| names.iter().any(|n| a.callers.contains(n))),
            Err(_) => false,
        }
    }

    pub(crate) fn tls_id(&self) -> u64 {
        self.tls_id
    }

    pub(crate) fn endpoint_addrs(&self, service: &str) -> Option<&[SocketAddr]> {
        self.endpoints.get(service).map(Vec::as_slice).filter(|e| !e.is_empty())
    }
}

/// Who may open connections to a pod, as the control plane sees the project now.
#[derive(Debug, Default, Clone, serde::Deserialize)]
struct Access {
    #[serde(default)]
    callers: Vec<String>,
}

/// The metrics side of a pod, as the control plane sees the project now.
#[derive(Debug, Default, Clone, serde::Deserialize)]
pub struct Scrape {
    /// For a scraper: the pods of the project that serve metrics.
    #[serde(default)]
    pub targets: Vec<ScrapeTarget>,
    /// For a pod that serves metrics: the identities that may read them.
    #[serde(default)]
    pub scrapers: Vec<String>,
}

/// Where a pod's logs go, as the project's spec says now.
#[derive(Debug, Default, Clone, PartialEq, serde::Deserialize)]
pub struct LogsTo {
    /// A service of the project that takes logs the way Loki does. Without it nothing is sent.
    #[serde(default)]
    pub loki: Option<Loki>,
    /// A service of the project that takes logs the way VictoriaLogs does.
    #[serde(default)]
    pub victoria_logs: Option<Loki>,
    /// An external HTTP/HTTPS log sink (Loki, VictoriaLogs, OTLP/HTTP JSON, or generic JSON webhook).
    #[serde(default)]
    pub external: Option<ExternalLogs>,
}

impl LogsTo {
    pub fn is_configured(&self) -> bool {
        self.loki.is_some() || self.victoria_logs.is_some() || self.external.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, serde::Deserialize)]
pub struct ExternalLogs {
    pub url: String,
    #[serde(default = "default_log_format")]
    pub format: String,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub token_header: Option<String>,
    #[serde(default)]
    pub labels: std::collections::BTreeMap<String, String>,
}

fn default_log_format() -> String {
    "loki".to_string()
}

#[derive(Debug, Clone, PartialEq, serde::Deserialize)]
pub struct Loki {
    pub service: String,
    /// The identity that service's supervisors must present.
    pub identity: String,
    /// Its pods.
    #[serde(default)]
    pub addresses: Vec<SocketAddr>,
    /// What every line of this pod is labelled with.
    #[serde(default)]
    pub labels: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct ScrapeTarget {
    pub pod: String,
    pub service: String,
    /// Where that pod's supervisor hands out its metrics.
    pub address: SocketAddr,
    /// The identity that supervisor must present.
    pub identity: String,
    /// The path the application serves them under.
    pub path: String,
}

/// `None` until certificates have been loaded for the first time.
pub type Shared = Arc<RwLock<Option<Arc<Live>>>>;

pub(crate) fn current(shared: &Shared) -> Option<Arc<Live>> {
    shared.read().ok().and_then(|guard| guard.clone())
}

/// Builds both directions from one certificate: the pod accepts with it and connects with it.
pub fn build_tls(cert_pem: &[u8], key_pem: &[u8], ca_pem: &[u8]) -> Result<(TlsAcceptor, TlsConnector)> {
    build_tls_offering(cert_pem, key_pem, ca_pem, true)
}

/// As [`build_tls`]; without `tunnels` it behaves like a supervisor from before tunnels existed.
fn build_tls_offering(cert_pem: &[u8], key_pem: &[u8], ca_pem: &[u8], tunnels: bool) -> Result<(TlsAcceptor, TlsConnector)> {
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut &cert_pem[..])
        .collect::<Result<_, _>>()
        .context("reading the certificate")?;
    if certs.is_empty() {
        bail!("the certificate file holds no certificate");
    }
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut &key_pem[..])
        .context("reading the private key")?
        .ok_or_else(|| anyhow!("the key file holds no private key"))?;

    // The project CA is the only trust root: nothing signed by anyone else is accepted.
    let mut roots = RootCertStore::empty();
    for ca in rustls_pemfile::certs(&mut &ca_pem[..]) {
        roots.add(ca.context("reading the CA certificate")?)?;
    }
    if roots.is_empty() {
        bail!("the CA file holds no certificate");
    }
    let roots = Arc::new(roots);
    let provider = fyrtal_pki::tls::pqc_mtls_provider();
    let tls13 = &[&rustls::version::TLS13];

    let verifier = WebPkiClientVerifier::builder_with_provider(roots.clone(), provider.clone())
        .build()
        .context("building the client certificate verifier")?;
    let mut server = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(tls13)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs.clone(), key.clone_key())
        .context("the certificate and key do not match")?;
    let mut client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(tls13)?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .context("the certificate and key do not match")?;
    if tunnels {
        server.alpn_protocols = vec![MUX_PROTOCOL.to_vec()];
        client.alpn_protocols = vec![MUX_PROTOCOL.to_vec()];
    }
    Ok((TlsAcceptor::from(Arc::new(server)), TlsConnector::from(Arc::new(client))))
}

fn parse_endpoints(json: &[u8]) -> Result<HashMap<String, Vec<SocketAddr>>> {
    let raw: HashMap<String, Vec<String>> = serde_json::from_slice(json).context("reading endpoints")?;
    raw.into_iter()
        .map(|(name, addrs)| {
            let parsed = addrs
                .iter()
                .map(|a| a.parse().with_context(|| format!("endpoint {a:?} of {name}")))
                .collect::<Result<Vec<SocketAddr>>>()?;
            Ok((name, parsed))
        })
        .collect()
}

fn load(paths: &Paths, prev: Option<&Arc<Live>>, tls_changed: bool) -> Result<Live> {
    let read = |p: &Path| std::fs::read(p).with_context(|| format!("reading {}", p.display()));
    let (tls_id, acceptor, connector) = match (prev, tls_changed) {
        (Some(p), false) => (p.tls_id, p.acceptor.clone(), p.connector.clone()),
        _ => {
            let (a, c) = build_tls(&read(&paths.cert)?, &read(&paths.key)?, &read(&paths.ca)?)?;
            (next_tls_id(), a, c)
        }
    };
    // No endpoints file yet means no dependency is reachable yet, which is not an error.
    let endpoints = match std::fs::read(&paths.endpoints) {
        Ok(bytes) => parse_endpoints(&bytes)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => HashMap::new(),
        Err(e) => return Err(e).context("reading endpoints"),
    };
    // No file means an agent that sends no lists; a malformed one keeps the previous list,
    // and with none before it lets nobody in: refusing is the safe side of a doubt.
    let callers = match std::fs::read(&paths.access) {
        Ok(bytes) => match serde_json::from_slice::<Access>(&bytes) {
            Ok(access) => Some(access.callers),
            Err(_) => Some(prev.and_then(|p| p.callers.clone()).unwrap_or_default()),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).context("reading the list of callers"),
    };
    // Preserve previous scrape/logs on malformed JSON instead of wiping valid settings.
    let scrape = match std::fs::read(&paths.scrape) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|_| prev.map(|p| p.scrape.clone()).unwrap_or_default()),
        Err(_) => Scrape::default(),
    };
    let logs = match std::fs::read(&paths.logs) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|_| prev.map(|p| p.logs.clone()).unwrap_or_default()),
        Err(_) => LogsTo::default(),
    };
    Ok(Live {
        tls_id,
        acceptor,
        connector,
        endpoints,
        callers,
        access_path: Some(paths.access.clone()),
        scrape,
        logs,
    })
}

/// Keeps `shared` equal to what the files say.
async fn reload_loop(paths: Paths, shared: Shared, log: Log, reload: Arc<tokio::sync::Notify>) {
    let mut loaded_stamp: Option<[Option<FileStamp>; 7]> = None;
    let mut complained = false;
    loop {
        let stamp = paths.stamp();
        if loaded_stamp != Some(stamp) {
            let tls_changed = loaded_stamp.is_none_or(|prev| prev[..3] != stamp[..3]);
            let prev = current(&shared);
            match load(&paths, prev.as_ref(), tls_changed) {
                Ok(live) => {
                    let first = prev.is_none();
                    if let Ok(mut guard) = shared.write() {
                        *guard = Some(Arc::new(live));
                    }
                    loaded_stamp = Some(stamp);
                    complained = false;
                    note(&log, "mesh", if first { "certificate loaded; connections are open" } else { "certificate or endpoints reloaded" });
                }
                Err(e) => {
                    // The previous settings stay in force. Said once, then retried quietly.
                    if !complained {
                        note(&log, "mesh", &format!("waiting for a usable certificate: {e:#}"));
                        complained = true;
                    }
                }
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(RELOAD_EVERY) => {}
            _ = reload.notified() => {}
        }
    }
}

/// Listens on `addr`, an address on the host's side of the pod's link.
fn listen(addr: SocketAddr) -> Result<TcpListener> {
    let socket = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    socket.set_only_v6(true)?;
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    Ok(TcpListener::from_std(socket.into())?)
}

/// Listens on `port` of the pod's own `localhost`, over IPv4 and IPv6.
///
/// The sockets are created inside the pod's network namespace and served from
/// outside it: a socket belongs to the namespace it was made in, whichever
/// process holds it. So the application reaches its dependencies on
/// `localhost`, the same address in every pod, and nothing but the pod itself
/// can connect, because nothing else shares its loopback.
#[cfg(target_os = "linux")]
fn listen_in_pod(netns_path: &str, port: u16) -> Result<Vec<TcpListener>> {
    use std::os::fd::AsRawFd;
    let path = netns_path.to_string();
    // Entering a namespace affects the calling thread only, so it is done on a
    // thread of its own that ends right after.
    let made = std::thread::spawn(move || -> Result<Vec<std::net::TcpListener>> {
        let namespace = std::fs::File::open(&path).with_context(|| format!("opening {path}"))?;
        // SAFETY: `setns` is called with a valid descriptor and affects only this thread.
        if unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
            return Err(std::io::Error::last_os_error()).context("entering the pod's network namespace");
        }
        let mut listeners = Vec::new();
        for addr in [SocketAddr::from(([127, 0, 0, 1], port)), SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port))] {
            let socket = socket2::Socket::new(socket2::Domain::for_address(addr), socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
            if addr.is_ipv6() {
                socket.set_only_v6(true)?;
            }
            socket.set_reuse_address(true)?;
            socket.bind(&addr.into()).with_context(|| format!("binding {addr} in the pod"))?;
            socket.listen(256)?;
            socket.set_nonblocking(true)?;
            listeners.push(socket.into());
        }
        Ok(listeners)
    })
    .join()
    .map_err(|_| anyhow!("the thread that entered the pod's namespace failed"))??;
    made.into_iter().map(|l| Ok(TcpListener::from_std(l)?)).collect()
}

#[cfg(not(target_os = "linux"))]
fn listen_in_pod(_netns_path: &str, _port: u16) -> Result<Vec<TcpListener>> {
    bail!("pods run on Linux only")
}

/// The address was added a moment ago; give the kernel a few tries to accept a bind.
pub(crate) async fn listen_with_retry(addr: SocketAddr) -> Result<TcpListener> {
    let mut last = None;
    for _ in 0..20 {
        match listen(addr) {
            Ok(l) => return Ok(l),
            Err(e) => last = Some(e),
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    Err(last.expect("at least one attempt")).with_context(|| format!("listening on {addr}"))
}

/// Pre-bound TCP listeners created by the privileged supervisor before handing
/// them off to the data plane (either in-process or in an unprivileged `proxy` child).
#[derive(Default)]
pub struct BoundListeners {
    pub inbound: Option<std::net::TcpListener>,
    pub metrics: Option<std::net::TcpListener>,
    pub public: Option<std::net::TcpListener>,
    pub public_udp: Option<std::net::UdpSocket>,
    pub scrape: Vec<std::net::TcpListener>,
    pub upstreams: Vec<(Upstream, Vec<std::net::TcpListener>)>,
}

/// Binds every host-side and pod-netns listener for `mesh`.
pub async fn bind_listeners(mesh: &Mesh, network: &Network, netns_path: &str, log: &Log) -> BoundListeners {
    let mut bound = BoundListeners::default();
    let Some(service) = network.service_address else {
        return bound;
    };
    if mesh.app_port.is_some() {
        let addr = SocketAddr::new(service.into(), MESH_PORT);
        match listen_with_retry(addr).await.and_then(|l| Ok(l.into_std()?)) {
            Ok(l) => bound.inbound = Some(l),
            Err(e) => note(log, "mesh", &format!("cannot accept connections: {e:#}")),
        }
    }
    if mesh.metrics.is_some() {
        let addr = SocketAddr::new(service.into(), METRICS_PORT);
        match listen_with_retry(addr).await.and_then(|l| Ok(l.into_std()?)) {
            Ok(l) => bound.metrics = Some(l),
            Err(e) => note(log, "mesh", &format!("cannot hand out metrics: {e:#}")),
        }
    }
    if mesh.scrapes {
        match listen_in_pod(netns_path, SCRAPE_PORT) {
            Ok(listeners) => {
                for l in listeners {
                    if let Ok(std_l) = l.into_std() {
                        bound.scrape.push(std_l);
                    }
                }
            }
            Err(e) => note(log, "mesh", &format!("cannot open port {SCRAPE_PORT} for the project's metrics: {e:#}")),
        }
    }
    if mesh.public && mesh.app_port.is_some() {
        let addr = SocketAddr::new(service.into(), fyrtal_spec::pod::PUBLIC_PORT);
        match listen_with_retry(addr).await.and_then(|l| Ok(l.into_std()?)) {
            Ok(l) => bound.public = Some(l),
            Err(e) => note(log, "public", &format!("cannot accept public connections: {e:#}")),
        }
        match std::net::UdpSocket::bind(addr) {
            Ok(u) => {
                let _ = u.set_nonblocking(true);
                bound.public_udp = Some(u);
            }
            Err(e) => note(log, "public", &format!("cannot open HTTP/3 UDP port: {e:#}")),
        }
    }
    for upstream in &mesh.uses {
        match listen_in_pod(netns_path, upstream.local_port) {
            Ok(listeners) => {
                let mut std_listeners = Vec::new();
                for l in listeners {
                    if let Ok(std_l) = l.into_std() {
                        std_listeners.push(std_l);
                    }
                }
                bound.upstreams.push((upstream.clone(), std_listeners));
            }
            Err(e) => note(log, "mesh", &format!("cannot open port {} for {}: {e:#}", upstream.local_port, upstream.name)),
        }
    }
    bound
}

/// Runs the pod's listeners until the task is aborted.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    mesh: Mesh,
    network: Network,
    netns_path: String,
    paths: Paths,
    log: Log,
    traffic: Arc<Traffic>,
    drain: Arc<crate::forward::Drain>,
    reload: Arc<tokio::sync::Notify>,
) {
    let listeners = bind_listeners(&mesh, &network, &netns_path, &log).await;
    run_with_listeners(mesh, network, listeners, paths, log, traffic, drain, reload).await;
}

/// Serves pre-bound listeners until aborted; requires no elevated privileges.
#[allow(clippy::too_many_arguments)]
pub async fn run_with_listeners(
    mesh: Mesh,
    network: Network,
    listeners: BoundListeners,
    paths: Paths,
    log: Log,
    traffic: Arc<Traffic>,
    drain: Arc<crate::forward::Drain>,
    reload: Arc<tokio::sync::Notify>,
) {
    let Some(service_addr) = network.service_address else {
        return;
    };
    let local_prefix = Some(prefix64(service_addr));
    let shared: Shared = Shared::default();
    let mut tasks = JoinSet::new();
    tasks.spawn(reload_loop(paths.clone(), shared.clone(), log.clone(), reload.clone()));
    tasks.spawn(crate::forward::run(paths.log_dir.clone(), paths.logs_sent.clone(), shared.clone(), log.clone(), drain, local_prefix));

    if let (Some(port), Some(std_l)) = (mesh.app_port, listeners.inbound) {
        if let Ok(listener) = TcpListener::from_std(std_l) {
            let app = SocketAddr::new(network.address.into(), port);
            tasks.spawn(serve_inbound(listener, shared.clone(), app, mesh.identity.clone(), log.clone(), traffic.inbound.clone()));
        }
    }
    if let (Some(metrics), Some(std_l)) = (&mesh.metrics, listeners.metrics) {
        if let Ok(listener) = TcpListener::from_std(std_l) {
            let app = SocketAddr::new(network.address.into(), metrics.port);
            tasks.spawn(serve_inbound_from(listener, shared.clone(), app, mesh.identity.clone(), log.clone(), Arc::default(), Callers::Scrapers));
        }
    }
    if !listeners.scrape.is_empty() {
        let tunnels = Arc::new(Tunnels::default());
        for std_l in listeners.scrape {
            if let Ok(listener) = TcpListener::from_std(std_l) {
                tasks.spawn(crate::scrape::serve(listener, shared.clone(), tunnels.clone()));
            }
        }
    }
    if let (true, Some(port), Some(std_l)) = (mesh.public, mesh.app_port, listeners.public) {
        if let Ok(listener) = TcpListener::from_std(std_l) {
            let app = SocketAddr::new(network.address.into(), port);
            let router = crate::public::RouterConfig {
                self_identity: mesh.identity.clone(),
                self_h2c: mesh.h2c,
                routes: mesh.routes.clone(),
                mesh: shared.clone(),
                tunnels: Arc::new(Tunnels::default()),
                rr: Arc::new(AtomicUsize::new(0)),
                http: traffic.http.clone(),
                local_prefix,
            };
            tasks.spawn(crate::public::serve_with_router_and_udp(
                listener,
                listeners.public_udp,
                paths.public.clone(),
                app,
                router,
                log.clone(),
                traffic.public.clone(),
                reload.clone(),
            ));
        }
    }
    for (upstream, std_listeners) in listeners.upstreams {
        // One set of tunnels per dependency, whichever address family the application used.
        let tunnels = Arc::new(Tunnels::default());
        let flow = traffic.uses.get(&upstream.name).cloned().unwrap_or_default();
        for std_l in std_listeners {
            if let Ok(listener) = TcpListener::from_std(std_l) {
                tasks.spawn(serve_outbound_through(listener, shared.clone(), upstream.clone(), log.clone(), tunnels.clone(), flow.clone(), local_prefix));
            }
        }
    }
    // The listeners never finish on their own; dropping `tasks` on abort stops them.
    while tasks.join_next().await.is_some() {}
}

/// Lets a repeated message through once per [`LOG_AT_MOST_EVERY`].
#[derive(Default)]
struct Throttle(AtomicU64);

impl Throttle {
    fn allows(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let last = self.0.load(Ordering::Relaxed);
        now >= last + LOG_AT_MOST_EVERY.as_secs()
            && self.0.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok()
    }
}

fn tunnel_config() -> tokio_yamux::Config {
    tokio_yamux::Config {
        accept_backlog: TUNNEL_ACCEPT_BACKLOG,
        keepalive_interval: TUNNEL_KEEPALIVE,
        max_stream_window_size: TUNNEL_MAX_STREAM_WINDOW,
        ..Default::default()
    }
}

/// Either side of a connection being carried: a TLS connection of its own, or a stream in a tunnel.
pub(crate) trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// Small writes must not wait for more data: most traffic here is request and response.
fn no_delay(tcp: &TcpStream) {
    let _ = tcp.set_nodelay(true);
}

pub(crate) async fn connect_app(app: SocketAddr) -> Result<TcpStream> {
    let plain = timeout(CONNECT_TIMEOUT, TcpStream::connect(app))
        .await
        .map_err(|_| anyhow!("the application did not accept the connection in time"))?
        .with_context(|| format!("the application is not listening on {app}"))?;
    no_delay(&plain);
    Ok(plain)
}

// ---------- inbound ----------

/// Accepts mutual TLS and forwards the decrypted streams to the application.
///
/// Every connection belongs to this task. When the task is stopped, they are
/// closed with it, so the other side learns at once that the pod is going away.
pub async fn serve_inbound(listener: TcpListener, shared: Shared, app: SocketAddr, identity: String, log: Log, flow: Arc<Flow>) {
    serve_inbound_from(listener, shared, app, identity, log, flow, Callers::Project).await
}

/// Who a listener lets in, besides the check that the certificate is the project's.
#[derive(Clone, Copy, PartialEq)]
pub enum Callers {
    /// Any service of the same project and environment.
    Project,
    /// Only the services the project lets read metrics.
    Scrapers,
}

/// As [`serve_inbound`], for the callers named.
pub async fn serve_inbound_from(listener: TcpListener, shared: Shared, app: SocketAddr, identity: String, log: Log, flow: Arc<Flow>, callers: Callers) {
    let throttle = Arc::new(Throttle::default());
    let slots = Arc::new(Semaphore::new(MAX_INBOUND_CONNECTIONS));
    let mut connections = JoinSet::new();
    loop {
        let (tcp, peer) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(connection) => connection,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            // Finished connections are cleared away as they end.
            Some(_) = connections.join_next(), if !connections.is_empty() => continue,
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let Some(live) = current(&shared) else {
            continue; // no certificate yet: the connection is dropped
        };
        let (shared, identity, log, throttle, flow) = (shared.clone(), identity.clone(), log.clone(), throttle.clone(), flow.clone());
        connections.spawn(async move {
            let _permit = permit;
            if let Err(e) = inbound(tcp, &live, &shared, app, &identity, &log, &throttle, &flow, callers).await {
                flow.fail();
                if throttle.allows() {
                    note(&log, "mesh", &format!("refused connection from {}: {e:#}", peer.ip()));
                }
            }
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn inbound(
    tcp: TcpStream,
    live: &Live,
    shared: &Shared,
    app: SocketAddr,
    identity: &str,
    log: &Log,
    throttle: &Arc<Throttle>,
    flow: &Arc<Flow>,
    callers: Callers,
) -> Result<()> {
    no_delay(&tcp);
    // The handshake verifies that the peer's certificate chains to the project CA.
    let mut tls = timeout(HANDSHAKE_TIMEOUT, live.acceptor.accept(tcp))
        .await
        .map_err(|_| anyhow!("handshake timed out"))?
        .context("handshake failed")?;

    let peer_cert = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .ok_or_else(|| anyhow!("peer presented no certificate"))?;
    let names = fyrtal_pki::dns_names(peer_cert.as_ref())?;
    if !names.iter().any(|n| fyrtal_pki::same_scope(identity, n)) {
        bail!("{names:?} is outside this pod's project and environment");
    }
    if callers == Callers::Scrapers && !names.iter().any(|n| live.scrape.scrapers.contains(n)) {
        bail!("{names:?} is not a service that may read this project's metrics");
    }
    if callers == Callers::Project && !live.admits_now(&names) {
        bail!("{names:?} does not list this service in its `uses`");
    }

    if tls.get_ref().1.alpn_protocol() != Some(MUX_PROTOCOL) {
        // A peer from before tunnels: this TLS connection is one application connection.
        let mut plain = Counted::new(connect_app(app).await?, flow);
        // Errors after this point are ordinary disconnects.
        let _ = tokio::io::copy_bidirectional_with_sizes(&mut tls, &mut plain, COPY_BUF_SIZE, COPY_BUF_SIZE).await;
        return Ok(());
    }

    // A tunnel: the peer was verified once, above, and every stream it opens is
    // one connection to the application. Reading the session is also what moves
    // the data of the streams already open.
    let mut session = Session::new_server(tls, tunnel_config());
    let mut streams = JoinSet::new();
    loop {
        let mut stream = tokio::select! {
            next = session.next() => match next {
                Some(Ok(stream)) => stream,
                _ => break,
            },
            Some(_) = streams.join_next(), if !streams.is_empty() => continue,
        };
        // Re-check scraper authorization against current settings so revoking a
        // scraper takes effect immediately on existing long-lived tunnels.
        // The same for callers: a caller that took the service out of its `uses` loses it.
        let allowed = current(shared).is_some_and(|now| match callers {
            Callers::Scrapers => names.iter().any(|n| now.scrape.scrapers.contains(n)),
            Callers::Project => now.admits_now(&names),
        });
        if !allowed {
            break;
        }
        let (log, throttle, flow) = (log.clone(), throttle.clone(), flow.clone());
        streams.spawn(async move {
            match connect_app(app).await {
                Ok(plain) => {
                    let mut plain = Counted::new(plain, &flow);
                    let _ = tokio::io::copy_bidirectional_with_sizes(&mut stream, &mut plain, COPY_BUF_SIZE, COPY_BUF_SIZE).await;
                }
                // The stream is dropped, so the caller sees its connection closed.
                Err(e) => {
                    flow.fail();
                    if throttle.allows() {
                        note(&log, "mesh", &format!("cannot pass a connection on: {e:#}"));
                    }
                }
            }
        });
    }
    Ok(())
}

// ---------- outbound ----------

#[derive(Default)]
struct TunnelState {
    /// The connection is gone.
    dead: AtomicBool,
    /// It takes no new streams and closes once those it carries have ended.
    retired: AtomicBool,
}

struct Tunnel {
    control: tokio_yamux::Control,
    /// The TLS generation this tunnel was made with. A renewed certificate
    /// raises `tls_id` and retires the tunnel; endpoint-only reloads do not.
    tls_id: u64,
    born: Instant,
    streams: Arc<AtomicUsize>,
    state: Arc<TunnelState>,
}

/// Counts a stream out of its tunnel when the stream ends.
pub(crate) struct StreamGuard(Arc<AtomicUsize>);

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The tunnels from this pod to the pods of one dependency: a small pool per pod.
///
/// Each pod has its own lock: a pod that is slow to answer delays only the
/// connections meant for it, not those to its siblings.
#[derive(Default)]
pub struct Tunnels {
    open: std::sync::Mutex<HashMap<SocketAddr, Arc<tokio::sync::Mutex<Vec<Tunnel>>>>>,
    /// Held by whoever is opening a new tunnel to a pod, so a burst of connections
    /// opens one tunnel at a time and not one each.
    dialing: std::sync::Mutex<HashMap<SocketAddr, Arc<tokio::sync::Mutex<()>>>>,
    /// The tasks that keep tunnels moving. They end with this value, which
    /// closes the tunnels' connections.
    drivers: std::sync::Mutex<JoinSet<()>>,
    /// TLS handshakes made so far.
    handshakes: AtomicUsize,
}

impl Tunnels {
    /// A connection to `addr` for one connection of the application: a new
    /// stream in the tunnel to that pod, opening the tunnel if there is none.
    pub(crate) async fn open(&self, addr: SocketAddr, live: &Arc<Live>, server_name: &ServerName<'static>) -> Result<(Box<dyn Io>, Option<StreamGuard>)> {
        let slot = {
            let mut table = self.open.lock().map_err(|_| anyhow!("tunnel table is poisoned"))?;
            // Periodically prune stale pod slots whose tunnels have all died.
            if table.len() > 64 {
                table.retain(|a, entry| {
                    *a == addr
                        || entry.try_lock().map_or(true, |pool| {
                            pool.iter().any(|t| !t.state.dead.load(Ordering::SeqCst) && t.born.elapsed() < TUNNEL_MAX_AGE)
                        })
                });
            }
            table.entry(addr).or_default().clone()
        };

        let dial = {
            let mut dialing = self.dialing.lock().map_err(|_| anyhow!("tunnel table is poisoned"))?;
            if dialing.len() > 64 {
                dialing.retain(|a, lock| *a == addr || Arc::strong_count(lock) > 1);
            }
            dialing.entry(addr).or_default().clone()
        };
        // A tunnel with room, if there is one.
        if let Some(taken) = Self::take(&slot, live, false).await {
            return Ok(taken);
        }
        // Another is wanted. Only one caller at a time opens it: the rest of a burst use
        // the tunnels there are, full or not, and wait only when there is none at all.
        // So a slow handshake holds up nobody who has a tunnel to use.
        let _dialing = match dial.try_lock() {
            Ok(guard) => guard,
            Err(_) => {
                if let Some(taken) = Self::take(&slot, live, true).await {
                    return Ok(taken);
                }
                let guard = dial.lock().await;
                // Whoever held it has just opened one.
                if let Some(taken) = Self::take(&slot, live, false).await {
                    return Ok(taken);
                }
                guard
            }
        };

        let tcp = timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| anyhow!("connect timed out"))??;
        no_delay(&tcp);
        // Verifies that the other side holds exactly the identity the spec names.
        let tls = timeout(HANDSHAKE_TIMEOUT, live.connector.connect(server_name.clone(), tcp))
            .await
            .map_err(|_| anyhow!("handshake timed out"))?
            .map_err(|e| anyhow!("handshake failed: {e}"))?;
        self.handshakes.fetch_add(1, Ordering::SeqCst);

        if tls.get_ref().1.alpn_protocol() != Some(MUX_PROTOCOL) {
            // A peer from before tunnels: this TLS connection carries one connection and is not kept.
            return Ok((Box::new(tls), None));
        }

        let session = Session::new_client(tls, tunnel_config());
        let mut control = session.control();
        let state = Arc::new(TunnelState::default());
        let streams = Arc::new(AtomicUsize::new(0));
        if let Ok(mut drivers) = self.drivers.lock() {
            while drivers.try_join_next().is_some() {}
            drivers.spawn(drive(session, state.clone(), streams.clone()));
        }

        let stream = timeout(CONNECT_TIMEOUT, control.open_stream())
            .await
            .map_err(|_| anyhow!("opening stream timed out"))?
            .map_err(|e| anyhow!("the tunnel closed as it opened: {e}"))?;
        streams.fetch_add(1, Ordering::SeqCst);
        let guard = StreamGuard(streams.clone());
        let mut pool = slot.lock().await;
        if pool.len() < MAX_TUNNELS_PER_POD {
            pool.push(Tunnel {
                control,
                tls_id: live.tls_id,
                born: Instant::now(),
                streams,
                state,
            });
        } else {
            // Concurrent caller already filled the pool; retire this extra tunnel once its stream ends.
            state.retired.store(true, Ordering::SeqCst);
        }
        Ok((Box::new(stream), Some(guard)))
    }
}

impl Tunnels {
    /// A stream in the least loaded tunnel to a pod. Without `whatever_its_load`, only
    /// while that tunnel has room or the pod already has as many tunnels as it may.
    async fn take(slot: &Arc<tokio::sync::Mutex<Vec<Tunnel>>>, live: &Arc<Live>, whatever_its_load: bool) -> Option<(Box<dyn Io>, Option<StreamGuard>)> {
        let mut pool = slot.lock().await;
        pool.retain(|tunnel| {
            let usable = !tunnel.state.dead.load(Ordering::SeqCst) && tunnel.tls_id == live.tls_id && tunnel.born.elapsed() < TUNNEL_MAX_AGE;
            if !usable {
                tunnel.state.retired.store(true, Ordering::SeqCst);
            }
            usable
        });
        while let Some(at) = (0..pool.len()).min_by_key(|i| pool[*i].streams.load(Ordering::SeqCst)) {
            let load = pool[at].streams.load(Ordering::SeqCst);
            if !whatever_its_load && load >= STREAMS_BEFORE_ANOTHER_TUNNEL && pool.len() < MAX_TUNNELS_PER_POD {
                return None;
            }
            match timeout(CONNECT_TIMEOUT, pool[at].control.open_stream()).await {
                Ok(Ok(stream)) => {
                    pool[at].streams.fetch_add(1, Ordering::SeqCst);
                    return Some((Box::new(stream), Some(StreamGuard(pool[at].streams.clone()))));
                }
                _ => {
                    let broken = pool.remove(at);
                    broken.state.retired.store(true, Ordering::SeqCst);
                }
            }
        }
        None
    }
}

/// Keeps a tunnel's data moving until its connection ends, or until it is
/// retired and the last of its streams has ended.
async fn drive<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(mut session: Session<T>, state: Arc<TunnelState>, streams: Arc<AtomicUsize>) {
    let mut check = tokio::time::interval(RETIRED_CHECK_EVERY);
    loop {
        tokio::select! {
            next = session.next() => match next {
                // The other side does not open streams towards a caller; one that does is ignored.
                Some(Ok(_)) => {}
                _ => break,
            },
            _ = check.tick() => {
                if state.retired.load(Ordering::SeqCst) && streams.load(Ordering::SeqCst) == 0 {
                    break;
                }
            }
        }
    }
    state.dead.store(true, Ordering::SeqCst);
}

/// Accepts plain connections from the application and carries them to a dependency over mutual TLS.
async fn serve_outbound_through(
    listener: TcpListener,
    shared: Shared,
    upstream: Upstream,
    log: Log,
    tunnels: Arc<Tunnels>,
    flow: Arc<Flow>,
    local_prefix: Option<[u8; 8]>,
) {
    let next = Arc::new(AtomicUsize::new(0));
    let throttle = Arc::new(Throttle::default());
    let slots = Arc::new(Semaphore::new(MAX_OUTBOUND_CONNECTIONS));
    let mut connections = JoinSet::new();
    loop {
        let plain = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((plain, _)) => plain,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            Some(_) = connections.join_next(), if !connections.is_empty() => continue,
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let Some(live) = current(&shared) else {
            continue;
        };
        no_delay(&plain);
        let (upstream, log, next, tunnels, throttle, flow) = (upstream.clone(), log.clone(), next.clone(), tunnels.clone(), throttle.clone(), flow.clone());
        connections.spawn(async move {
            let _permit = permit;
            // Counted from here, so a connection that waits for a tunnel shows as open.
            let plain = Counted::new(plain, &flow);
            if let Err(e) = outbound(plain, &live, &upstream, &next, &tunnels, local_prefix).await {
                flow.fail();
                if throttle.allows() {
                    note(&log, "mesh", &format!("cannot reach {}: {e:#}", upstream.name));
                }
            }
        });
    }
}

async fn outbound(
    mut plain: Counted<TcpStream>,
    live: &Arc<Live>,
    upstream: &Upstream,
    next: &AtomicUsize,
    tunnels: &Tunnels,
    local_prefix: Option<[u8; 8]>,
) -> Result<()> {
    let endpoints = live
        .endpoints
        .get(&upstream.name)
        .filter(|e| !e.is_empty())
        .ok_or_else(|| anyhow!("it has no running pods"))?;
    let server_name = ServerName::try_from(upstream.identity.clone()).context("its identity is not a valid name")?;

    // Spread connections over the pods (preferring pods on the same host /64);
    // when one does not answer, try the next.
    let start = next.fetch_add(1, Ordering::Relaxed);
    let ordered = order_endpoints(endpoints, local_prefix, start);
    let mut last_error = anyhow!("no endpoints");
    for addr in ordered {
        match tunnels.open(addr, live, &server_name).await {
            Ok((mut stream, _counted)) => {
                // Errors after this point are ordinary disconnects.
                let _ = tokio::io::copy_bidirectional_with_sizes(&mut plain, &mut stream, COPY_BUF_SIZE, COPY_BUF_SIZE).await;
                return Ok(());
            }
            Err(e) => last_error = anyhow!("{addr}: {e:#}"),
        }
    }
    Err(last_error)
}

/// Loopback listener on a free port, for tests.
#[cfg(test)]
fn test_listener() -> (TcpListener, SocketAddr) {
    let l = listen(SocketAddr::new(std::net::Ipv6Addr::LOCALHOST.into(), 0)).unwrap();
    let addr = l.local_addr().unwrap();
    (l, addr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const WEEK: Duration = Duration::from_secs(7 * 24 * 3600);
    const API: &str = "api.production.p1.fyrtal.internal";
    const WORKER: &str = "worker.production.p1.fyrtal.internal";

    fn test_log(name: &str) -> (Log, PathBuf) {
        let dir = std::env::temp_dir().join(format!("fyrtal-mesh-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let log = Log::open(&dir, 1 << 20, 1).unwrap();
        (log, dir)
    }

    fn settings(signer: &fyrtal_pki::Ca, trusted: &fyrtal_pki::Ca, identity: &str, tunnels: bool) -> Live {
        let leaf = fyrtal_pki::issue_leaf(signer, identity, WEEK).unwrap();
        let (acceptor, connector) =
            build_tls_offering(leaf.cert_pem.as_bytes(), leaf.key_pem.as_bytes(), trusted.cert_pem.as_bytes(), tunnels).unwrap();
        Live {
            tls_id: next_tls_id(),
            acceptor,
            connector,
            endpoints: HashMap::new(),
            callers: None,
            access_path: None,
            scrape: Scrape::default(),
            logs: LogsTo::default(),
        }
    }

    /// TLS settings for `identity`, signed by `signer`, trusting `trusted`.
    fn live(signer: &fyrtal_pki::Ca, trusted: &fyrtal_pki::Ca, identity: &str) -> Shared {
        Arc::new(RwLock::new(Some(Arc::new(settings(signer, trusted, identity, true)))))
    }

    /// An application that answers every connection with its input in upper case.
    async fn start_app() -> (SocketAddr, Arc<AtomicUsize>) {
        let (listener, addr) = test_listener();
        let connections = Arc::new(AtomicUsize::new(0));
        let counter = connections.clone();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf).await {
                        let _ = s.write_all(&buf[..n].to_ascii_uppercase()).await;
                    }
                });
            }
        });
        (addr, connections)
    }

    const COLLECTOR: &str = "collector.production.p1.fyrtal.internal";

    /// An application's metrics port: answers every request with one sample and
    /// remembers the request lines it was asked.
    async fn start_metrics() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
        let (listener, addr) = test_listener();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = asked.clone();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                let seen = seen.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..n]).to_string();
                    seen.lock().unwrap().push(head.lines().next().unwrap_or_default().to_string());
                    let body = "requests_total 42\n";
                    let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).await;
                });
            }
        });
        (addr, asked)
    }

    /// What a collector gets for `path` from the port its supervisor serves.
    async fn scrape(port: SocketAddr, path: &str) -> String {
        let mut s = TcpStream::connect(port).await.unwrap();
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nAccept: text/plain\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
        let mut answer = String::new();
        timeout(Duration::from_secs(5), s.read_to_string(&mut answer)).await.expect("an answer in time").unwrap();
        answer
    }

    /// A collector pod wired to one pod that serves metrics. Returns the port the collector asks.
    async fn wire_scrape(ca: &fyrtal_pki::Ca, collector_identity: &str, name: &str) -> (SocketAddr, Arc<Mutex<Vec<String>>>, PathBuf) {
        let (log, log_dir) = test_log(name);
        let (app, asked) = start_metrics().await;

        let mut serving = settings(ca, ca, API, true);
        serving.scrape.scrapers = vec![COLLECTOR.to_string()];
        let (metrics_listener, metrics_addr) = test_listener();
        let serving: Shared = Arc::new(RwLock::new(Some(Arc::new(serving))));
        tokio::spawn(serve_inbound_from(metrics_listener, serving, app, API.to_string(), log, Arc::default(), Callers::Scrapers));

        let mut collecting = settings(ca, ca, collector_identity, true);
        collecting.scrape.targets = vec![ScrapeTarget {
            pod: "api-1a2b".to_string(),
            service: "api".to_string(),
            address: metrics_addr,
            identity: API.to_string(),
            path: "/internal/metrics".to_string(),
        }];
        let (scrape_listener, port) = test_listener();
        let collecting: Shared = Arc::new(RwLock::new(Some(Arc::new(collecting))));
        tokio::spawn(crate::scrape::serve(scrape_listener, collecting, Arc::new(Tunnels::default())));
        (port, asked, log_dir)
    }

    #[tokio::test]
    async fn a_scraper_reads_a_pods_metrics_through_both_supervisors() {
        let ca = fyrtal_pki::create_ca("p1").unwrap();
        let (port, asked, log_dir) = wire_scrape(&ca, COLLECTOR, "scrape").await;

        let targets = scrape(port, "/targets").await;
        assert!(targets.starts_with("HTTP/1.1 200"), "{targets}");
        assert!(targets.contains(r#""__metrics_path__":"/pods/api-1a2b/metrics""#), "{targets}");

        for _ in 0..3 {
            let answer = scrape(port, "/pods/api-1a2b/metrics").await;
            assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
            assert!(answer.contains("version=0.0.4"), "the application's own content type: {answer}");
            assert!(answer.ends_with("requests_total 42\n"), "{answer}");
        }
        // The application is asked for its own path, not the collector's.
        assert_eq!(*asked.lock().unwrap(), vec!["GET /internal/metrics HTTP/1.1"; 3]);

        let missing = scrape(port, "/pods/nobody/metrics").await;
        assert!(missing.starts_with("HTTP/1.1 404"), "{missing}");
        let _ = std::fs::remove_dir_all(log_dir);
    }

    #[tokio::test]
    async fn metrics_are_refused_to_a_service_that_is_no_scraper() {
        let ca = fyrtal_pki::create_ca("p1").unwrap();
        // The same project and environment, with a certificate from the same CA, but not named as a scraper.
        let (port, asked, log_dir) = wire_scrape(&ca, WORKER, "scrape-refused").await;
        let answer = scrape(port, "/pods/api-1a2b/metrics").await;
        assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
        assert!(!answer.contains("requests_total"), "{answer}");
        assert!(asked.lock().unwrap().is_empty(), "the application was never asked");
        let log = std::fs::read_to_string(log_dir.join("current.log")).unwrap_or_default();
        assert!(log.contains("may read this project's metrics") || log.is_empty(), "{log}");
        let _ = std::fs::remove_dir_all(log_dir);
    }

    /// A client pod wired to a server pod through both supervisors.
    struct Wired {
        /// Where the client application connects, in plain text.
        port: SocketAddr,
        tunnels: Arc<Tunnels>,
        app_connections: Arc<AtomicUsize>,
        client: Shared,
        log_dir: PathBuf,
    }

    impl Wired {
        async fn new(client: Shared, server: Shared, server_identity: &str, name: &str) -> Self {
            let (log, log_dir) = test_log(name);
            let (app, app_connections) = start_app().await;
            let (inbound_listener, inbound_addr) = test_listener();
            tokio::spawn(serve_inbound(inbound_listener, server, app, server_identity.to_string(), log.clone(), Arc::default()));

            // Point the client's endpoint list at the server's mesh listener.
            let before = current(&client).unwrap();
            *client.write().unwrap() = Some(Arc::new(Live {
                tls_id: before.tls_id,
                acceptor: before.acceptor.clone(),
                connector: before.connector.clone(),
                endpoints: [("api".to_string(), vec![inbound_addr])].into(),
                callers: None,
                access_path: None,
                scrape: Scrape::default(),
                logs: LogsTo::default(),
            }));
            let (outbound_listener, port) = test_listener();
            let upstream = Upstream {
                name: "api".to_string(),
                identity: API.to_string(),
                local_port: 10000,
            };
            let tunnels = Arc::new(Tunnels::default());
            tokio::spawn(serve_outbound_through(outbound_listener, client.clone(), upstream, log, tunnels.clone(), Arc::default(), None));
            Self { port, tunnels, app_connections, client, log_dir }
        }

        /// One connection of the client application: sends `text`, returns the answer.
        async fn call(&self, text: &str) -> Vec<u8> {
            let mut conn = TcpStream::connect(self.port).await.unwrap();
            conn.write_all(text.as_bytes()).await.unwrap();
            let mut reply = Vec::new();
            let _ = timeout(Duration::from_secs(5), conn.read_to_end(&mut reply)).await;
            reply
        }

        fn handshakes(&self) -> usize {
            self.tunnels.handshakes.load(Ordering::SeqCst)
        }

        fn app_connections(&self) -> usize {
            self.app_connections.load(Ordering::SeqCst)
        }

        async fn log(&self) -> String {
            tokio::time::sleep(Duration::from_millis(100)).await;
            std::fs::read_to_string(self.log_dir.join("log.jsonl")).unwrap_or_default()
        }
    }

    impl Drop for Wired {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.log_dir);
        }
    }

    #[tokio::test]
    async fn services_of_one_project_and_environment_talk() {
        let ca = fyrtal_pki::create_ca("p1").unwrap();
        let w = Wired::new(live(&ca, &ca, WORKER), live(&ca, &ca, API), API, "ok").await;
        assert_eq!(w.call("hello").await, b"HELLO");
        assert_eq!(w.app_connections(), 1);
        assert!(!w.log().await.contains("refused"));
    }

    #[tokio::test]
    async fn many_connections_share_one_handshake() {
        let ca = fyrtal_pki::create_ca("p1").unwrap();
        let w = Wired::new(live(&ca, &ca, WORKER), live(&ca, &ca, API), API, "reuse").await;
        for i in 0..8 {
            assert_eq!(w.call(&format!("call {i}")).await, format!("CALL {i}").as_bytes());
        }
        assert_eq!(w.app_connections(), 8, "every connection reaches the application as its own");
        assert_eq!(w.handshakes(), 1, "but the TLS handshake happens once");
    }

    /// Opens a connection through the pair and holds it until dropped.
    async fn hold(w: &Wired) -> TcpStream {
        let mut conn = TcpStream::connect(w.port).await.unwrap();
        // The first bytes make sure the stream exists on both sides before the next one is opened.
        conn.write_all(b"x").await.unwrap();
        let mut reply = [0u8; 1];
        timeout(Duration::from_secs(5), conn.read_exact(&mut reply)).await.unwrap().unwrap();
        conn
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_busy_pair_gets_more_tunnels_up_to_a_limit() {
        let ca = fyrtal_pki::create_ca("p1").unwrap();
        let w = Wired::new(live(&ca, &ca, WORKER), live(&ca, &ca, API), API, "pool").await;
        let mut held = Vec::new();
        for _ in 0..STREAMS_BEFORE_ANOTHER_TUNNEL {
            held.push(hold(&w).await);
        }
        assert_eq!(w.handshakes(), 1, "one tunnel is enough until it is busy");
        held.push(hold(&w).await);
        assert_eq!(w.handshakes(), 2, "then a second one is opened");
        for _ in 0..STREAMS_BEFORE_ANOTHER_TUNNEL * MAX_TUNNELS_PER_POD {
            held.push(hold(&w).await);
        }
        assert_eq!(w.handshakes(), MAX_TUNNELS_PER_POD, "and no more than the limit, however many connections");
        assert_eq!(w.app_connections(), held.len(), "every connection reached the application");

        // When the connections end, the tunnels are free again and no new one is needed.
        drop(held);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(w.call("after").await, b"AFTER");
        assert_eq!(w.handshakes(), MAX_TUNNELS_PER_POD);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_burst_of_connections_opens_few_tunnels_not_one_each() {
        let ca = fyrtal_pki::create_ca("p1").unwrap();
        let w = Arc::new(Wired::new(live(&ca, &ca, WORKER), live(&ca, &ca, API), API, "burst").await);
        // Far more at once than one tunnel is meant to carry, with no tunnel open yet.
        let held: Vec<_> = (0..(STREAMS_BEFORE_ANOTHER_TUNNEL * 3)).map(|_| { let w = w.clone(); tokio::spawn(async move { hold(&w).await }) }).collect();
        let mut conns = Vec::new();
        for h in held {
            conns.push(h.await.unwrap());
        }
        assert_eq!(w.app_connections(), conns.len(), "every connection reached the application");
        assert!(w.handshakes() <= MAX_TUNNELS_PER_POD, "{} handshakes for one pod", w.handshakes());
    }

    #[tokio::test]
    async fn connections_at_the_same_time_share_the_tunnel_and_do_not_mix() {
        let ca = fyrtal_pki::create_ca("p1").unwrap();
        let w = Arc::new(Wired::new(live(&ca, &ca, WORKER), live(&ca, &ca, API), API, "parallel").await);
        // Open the tunnel first, so the calls below race for streams, not for the handshake.
        assert_eq!(w.call("warm").await, b"WARM");
        let calls: Vec<_> = (0..20)
            .map(|i| {
                let w = w.clone();
                tokio::spawn(async move { (i, w.call(&format!("call {i}")).await) })
            })
            .collect();
        for call in calls {
            let (i, reply) = call.await.unwrap();
            assert_eq!(reply, format!("CALL {i}").as_bytes(), "each caller gets its own answer");
        }
        assert_eq!(w.app_connections(), 21);
        assert_eq!(w.handshakes(), 1);
    }

    #[tokio::test]
    async fn a_new_certificate_means_a_new_tunnel() {
        let ca = fyrtal_pki::create_ca("p1").unwrap();
        let w = Wired::new(live(&ca, &ca, WORKER), live(&ca, &ca, API), API, "rotate").await;
        assert_eq!(w.call("one").await, b"ONE");
        assert_eq!(w.handshakes(), 1);

        // The agent delivered a renewed certificate: the settings are replaced.
        let endpoints = current(&w.client).unwrap().endpoints.clone();
        let mut renewed = settings(&ca, &ca, WORKER, true);
        renewed.endpoints = endpoints;
        *w.client.write().unwrap() = Some(Arc::new(renewed));

        assert_eq!(w.call("two").await, b"TWO");
        assert_eq!(w.handshakes(), 2, "the old tunnel takes no new streams");
        assert_eq!(w.call("three").await, b"THREE");
        assert_eq!(w.handshakes(), 2, "and the new one is reused");
    }

    #[tokio::test]
    async fn after_a_pod_is_removed_the_remaining_one_serves_everything() {
        let ca = fyrtal_pki::create_ca("p1").unwrap();
        let w = Wired::new(live(&ca, &ca, WORKER), live(&ca, &ca, API), API, "scale-down").await;
        // A second pod of the same service, with its own application.
        let (log, _dir) = test_log("scale-down-b");
        let (app_b, _) = start_app().await;
        let (listener_b, addr_b) = test_listener();
        tokio::spawn(serve_inbound(listener_b, live(&ca, &ca, API), app_b, API.to_string(), log, Arc::default()));

        let one = current(&w.client).unwrap();
        let addr_a = one.endpoints["api"][0];
        let with = |endpoints: Vec<SocketAddr>| {
            Some(Arc::new(Live {
                tls_id: one.tls_id,
                acceptor: one.acceptor.clone(),
                connector: one.connector.clone(),
                endpoints: [("api".to_string(), endpoints)].into(),
                callers: None,
                access_path: None,
                scrape: Scrape::default(),
                logs: LogsTo::default(),
            }))
        };
        *w.client.write().unwrap() = with(vec![addr_a, addr_b]);
        for i in 0..4 {
            assert_eq!(w.call(&format!("both {i}")).await, format!("BOTH {i}").as_bytes());
        }
        assert_eq!(w.handshakes(), 2, "one tunnel to each pod");

        // The deploy removed pod B: the agent rewrote the endpoints.
        *w.client.write().unwrap() = with(vec![addr_a]);
        for i in 0..4 {
            assert_eq!(w.call(&format!("one {i}")).await, format!("ONE {i}").as_bytes());
        }
    }

    #[tokio::test]
    async fn a_supervisor_from_before_tunnels_is_still_served() {
        let ca = fyrtal_pki::create_ca("p1").unwrap();
        // The server does not offer tunnels, the client does.
        let old_server: Shared = Arc::new(RwLock::new(Some(Arc::new(settings(&ca, &ca, API, false)))));
        let w = Wired::new(live(&ca, &ca, WORKER), old_server, API, "old-server").await;
        assert_eq!(w.call("one").await, b"ONE");
        assert_eq!(w.call("two").await, b"TWO");
        assert_eq!(w.handshakes(), 2, "one handshake per connection, as before");

        // And the other way round: an old client reaching a new server.
        let old_client: Shared = Arc::new(RwLock::new(Some(Arc::new(settings(&ca, &ca, WORKER, false)))));
        let w = Wired::new(old_client, live(&ca, &ca, API), API, "old-client").await;
        assert_eq!(w.call("three").await, b"THREE");
        assert_eq!(w.app_connections(), 1);
    }

    #[tokio::test]
    async fn another_project_is_refused_at_the_handshake() {
        let ca = fyrtal_pki::create_ca("p1").unwrap();
        let foreign = fyrtal_pki::create_ca("p2").unwrap();
        // The intruder trusts the victim's CA (it is public) but holds a certificate from its own.
        let w = Wired::new(live(&foreign, &ca, "worker.production.p2.fyrtal.internal"), live(&ca, &ca, API), API, "foreign").await;
        assert!(w.call("hello").await.is_empty(), "nothing may come back");
        assert_eq!(w.app_connections(), 0, "the application must never see the connection");
        let log = w.log().await;
        assert!(log.contains("refused connection") && log.contains("handshake failed"), "{log}");
    }

    #[tokio::test]
    async fn another_environment_of_the_same_project_is_refused() {
        let ca = fyrtal_pki::create_ca("p1").unwrap();
        let w = Wired::new(live(&ca, &ca, "worker.preview-7.p1.fyrtal.internal"), live(&ca, &ca, API), API, "env").await;
        assert!(w.call("hello").await.is_empty());
        assert_eq!(w.app_connections(), 0);
        assert!(w.log().await.contains("outside this pod's project and environment"));
    }

    #[tokio::test]
    async fn a_server_with_the_wrong_identity_is_not_trusted() {
        let ca = fyrtal_pki::create_ca("p1").unwrap();
        // Same project and environment, but it is not the `api` the client asked for.
        let impostor = "billing.production.p1.fyrtal.internal";
        let w = Wired::new(live(&ca, &ca, WORKER), live(&ca, &ca, impostor), impostor, "impostor").await;
        assert!(w.call("hello").await.is_empty());
        assert_eq!(w.app_connections(), 0);
        assert!(w.log().await.contains("cannot reach api"));
    }

    /// Server settings for `API` that let in only `callers`.
    fn admitting(ca: &fyrtal_pki::Ca, callers: &[&str]) -> Shared {
        let mut server = settings(ca, ca, API, true);
        server.callers = Some(callers.iter().map(|c| c.to_string()).collect());
        Arc::new(RwLock::new(Some(Arc::new(server))))
    }

    #[tokio::test]
    async fn a_service_that_lists_the_callee_in_uses_gets_through() {
        let ca = fyrtal_pki::create_ca("p1").unwrap();
        let w = Wired::new(live(&ca, &ca, WORKER), admitting(&ca, &[WORKER]), API, "uses-ok").await;
        assert_eq!(w.call("hello").await, b"HELLO");
        assert_eq!(w.app_connections(), 1);
    }

    #[tokio::test]
    async fn a_service_of_the_same_project_that_does_not_use_the_callee_is_refused() {
        let ca = fyrtal_pki::create_ca("p1").unwrap();
        let w = Wired::new(live(&ca, &ca, WORKER), admitting(&ca, &["web.production.p1.fyrtal.internal"]), API, "uses-refused").await;
        assert!(w.call("hello").await.is_empty());
        assert_eq!(w.app_connections(), 0, "the application must never see the connection");
        assert!(w.log().await.contains("does not list this service"));
    }

    #[tokio::test]
    async fn taking_the_callee_out_of_uses_closes_the_open_tunnel_to_new_streams() {
        let ca = fyrtal_pki::create_ca("p1").unwrap();
        let server = admitting(&ca, &[WORKER]);
        let w = Wired::new(live(&ca, &ca, WORKER), server.clone(), API, "uses-revoked").await;
        assert_eq!(w.call("one").await, b"ONE");
        // The agent wrote a new list without the worker.
        let mut now = settings(&ca, &ca, API, true);
        now.callers = Some(Vec::new());
        *server.write().unwrap() = Some(Arc::new(now));
        assert!(w.call("two").await.is_empty());
        assert_eq!(w.app_connections(), 1);
    }

    #[test]
    fn the_list_of_callers_is_read_from_its_file() {
        let dir = std::env::temp_dir().join(format!("fyrtal-access-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("tls")).unwrap();
        let ca = fyrtal_pki::create_ca("p1").unwrap();
        let leaf = fyrtal_pki::issue_leaf(&ca, API, WEEK).unwrap();
        let paths = Paths::in_pod_dir(&dir);
        std::fs::write(&paths.cert, &leaf.cert_pem).unwrap();
        std::fs::write(&paths.key, &leaf.key_pem).unwrap();
        std::fs::write(&paths.ca, &ca.cert_pem).unwrap();
        let none = load(&paths, None, true).unwrap();
        assert!(none.callers.is_none() && none.admits(&[WORKER.to_string()]), "no file: the project's scope decides");
        std::fs::write(&paths.access, format!(r#"{{"callers":["{WORKER}"]}}"#)).unwrap();
        let listed = Arc::new(load(&paths, Some(&Arc::new(none)), false).unwrap());
        assert!(listed.admits(&[WORKER.to_string()]));
        assert!(!listed.admits(&["web.production.p1.fyrtal.internal".to_string()]));
        // A caller added to the file a moment ago is let in before the next reload.
        std::fs::write(&paths.access, format!(r#"{{"callers":["{WORKER}","web.production.p1.fyrtal.internal"]}}"#)).unwrap();
        assert!(!listed.admits(&["web.production.p1.fyrtal.internal".to_string()]), "not on the list as last read");
        assert!(listed.admits_now(&["web.production.p1.fyrtal.internal".to_string()]), "but on the file now");
        assert!(!listed.admits_now(&["intruder.production.p1.fyrtal.internal".to_string()]));
        std::fs::write(&paths.access, "not json").unwrap();
        let kept = load(&paths, Some(&listed), false).unwrap();
        assert!(kept.admits(&[WORKER.to_string()]), "a broken file keeps the list there was");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_plain_connection_to_the_mesh_port_gets_nothing() {
        let ca = fyrtal_pki::create_ca("p1").unwrap();
        let (log, dir) = test_log("plain");
        let (app, app_connections) = start_app().await;
        let (listener, addr) = test_listener();
        tokio::spawn(serve_inbound(listener, live(&ca, &ca, API), app, API.to_string(), log, Arc::default()));

        let mut conn = TcpStream::connect(addr).await.unwrap();
        conn.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
        let mut reply = Vec::new();
        let _ = timeout(Duration::from_secs(5), conn.read_to_end(&mut reply)).await;
        assert!(!reply.windows(5).any(|w| w == b"HTTP/"), "no application answer may leak");
        assert_eq!(app_connections.load(Ordering::SeqCst), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_a_key_that_does_not_match_the_certificate() {
        let ca = fyrtal_pki::create_ca("p1").unwrap();
        let a = fyrtal_pki::issue_leaf(&ca, API, WEEK).unwrap();
        let b = fyrtal_pki::issue_leaf(&ca, API, WEEK).unwrap();
        assert!(build_tls(a.cert_pem.as_bytes(), b.key_pem.as_bytes(), ca.cert_pem.as_bytes()).is_err());
        assert!(build_tls(a.cert_pem.as_bytes(), a.key_pem.as_bytes(), b"").is_err());
    }

    #[test]
    fn parses_endpoints() {
        let e = parse_endpoints(br#"{ "api": ["[fd00::1]:7443", "[fd00::2]:7443"], "none": [] }"#).unwrap();
        assert_eq!(e["api"].len(), 2);
        assert_eq!(e["api"][0], "[fd00::1]:7443".parse().unwrap());
        assert!(e["none"].is_empty());
        assert!(parse_endpoints(br#"{ "api": ["not an address"] }"#).is_err());
    }

    #[test]
    fn a_repeated_message_is_let_through_once() {
        let throttle = Throttle::default();
        assert!(throttle.allows());
        assert!(!throttle.allows());
        assert!(!throttle.allows());
    }

    #[test]
    fn order_endpoints_prefers_local_prefix_with_remote_failover() {
        let local_a: SocketAddr = "[2001:db8:1:2::10]:7443".parse().unwrap();
        let local_b: SocketAddr = "[2001:db8:1:2::20]:7443".parse().unwrap();
        let remote_a: SocketAddr = "[2001:db8:1:9::10]:7443".parse().unwrap();
        let remote_b: SocketAddr = "[2001:db8:1:9::20]:7443".parse().unwrap();
        let endpoints = [remote_a, local_a, remote_b, local_b];
        let local_prefix = Some(prefix64("2001:db8:1:2::1".parse().unwrap()));

        let turn0 = order_endpoints(&endpoints, local_prefix, 0);
        assert_eq!(turn0, vec![local_a, local_b, remote_a, remote_b]);

        let turn1 = order_endpoints(&endpoints, local_prefix, 1);
        assert_eq!(turn1, vec![local_b, local_a, remote_b, remote_a]);

        let no_local = Some(prefix64("2001:db8:9:9::1".parse().unwrap()));
        assert_eq!(order_endpoints(&endpoints, no_local, 1), vec![local_a, remote_b, local_b, remote_a]);
    }

    #[tokio::test]
    async fn mtls_negotiates_x25519mlkem768_and_aes256_and_rejects_classical_only_client() {
        let ca = fyrtal_pki::create_ca("pq-test").unwrap();
        let server_leaf = fyrtal_pki::issue_leaf(&ca, API, WEEK).unwrap();
        let client_leaf = fyrtal_pki::issue_leaf(&ca, "web.production.p1.fyrtal.internal", WEEK).unwrap();
        let (acceptor, _) = build_tls(
            server_leaf.cert_pem.as_bytes(),
            server_leaf.key_pem.as_bytes(),
            ca.cert_pem.as_bytes(),
        )
        .unwrap();
        let (_, connector) = build_tls(
            client_leaf.cert_pem.as_bytes(),
            client_leaf.key_pem.as_bytes(),
            ca.cert_pem.as_bytes(),
        )
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // 1. Standard Fyrtal mTLS peer negotiates X25519MLKEM768 + TLS13_AES_256_GCM_SHA384.
        let acc1 = acceptor.clone();
        let srv1 = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acc1.accept(tcp).await.unwrap();
            let (_, conn) = tls.get_ref();
            let kex = conn.negotiated_key_exchange_group().unwrap().name();
            let suite = conn.negotiated_cipher_suite().unwrap().suite();
            (listener, kex, suite)
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let server_name = ServerName::try_from(API.to_string()).unwrap();
        let client_tls = connector.connect(server_name.clone(), tcp).await.unwrap();
        assert_eq!(
            client_tls.get_ref().1.negotiated_key_exchange_group().unwrap().name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            client_tls.get_ref().1.negotiated_cipher_suite().unwrap().suite(),
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
        );
        drop(client_tls);
        let (listener, srv_kex, srv_suite) = srv1.await.unwrap();
        assert_eq!(srv_kex, rustls::NamedGroup::X25519MLKEM768);
        assert_eq!(srv_suite, rustls::CipherSuite::TLS13_AES_256_GCM_SHA384);

        // 2. A classical-only X25519 client must be refused (zero classical downgrade).
        let mut classical = rustls::crypto::aws_lc_rs::default_provider();
        classical.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        let mut roots = RootCertStore::empty();
        for c in rustls_pemfile::certs(&mut ca.cert_pem.as_bytes()) {
            roots.add(c.unwrap()).unwrap();
        }
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut client_leaf.cert_pem.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
        let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut client_leaf.key_pem.as_bytes())
            .unwrap()
            .unwrap();
        let classical_cfg = ClientConfig::builder_with_provider(Arc::new(classical))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(certs, key)
            .unwrap();
        let classical_conn = TlsConnector::from(Arc::new(classical_cfg));

        let srv2 = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            acceptor.accept(tcp).await.is_err()
        });
        let tcp2 = TcpStream::connect(addr).await.unwrap();
        assert!(classical_conn.connect(server_name, tcp2).await.is_err());
        assert!(srv2.await.unwrap(), "server must reject classical-only KEX on internal mTLS");
    }
}
