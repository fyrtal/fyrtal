//! Pod-side HTTP/3 over QUIC termination (`[service_addr]:8443/udp`).
//!
//! Works hand-in-hand with `fyrtal-edge`'s zero-key QUIC pass-through:
//! - Receives UDP datagrams wrapped in the 48-byte signed `"FQ"` envelope from
//!   any edge host, verifies HMAC-SHA256 + timestamp against live `edge.key`,
//!   and exposes the real client `SocketAddr` to `quinn`.
//! - Issues 20-byte `QUIC-LB` Server Connection IDs embedding this pod's IPv6
//!   address masked under `edge.key`, so edges route Handshake & 1-RTT packets
//!   statelessly across NAT rebinding and mobile IP migration.
//! - Terminates QUIC/TLS 1.3 + HTTP/3 inside the unprivileged proxy subprocess
//!   using the pod's own `public.json` certificates, and feeds every request
//!   into [`crate::public::forward`] (sharing `LocalPool`, `PeerPool`,
//!   `X-Forwarded-For`, SNI-Host verification, and path routing).

use std::collections::HashMap;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result};
use bytes::{Buf, Bytes};
use http_body_util::BodyExt;
use hyper::body::{Body as HttpBody, Frame};
use hyper::{Request, Response};
use quinn::crypto::rustls::QuicServerConfig;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, ConnectionId, ConnectionIdGenerator, Endpoint, EndpointConfig, IdleTimeout, ServerConfig, TransportConfig, UdpPoller};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::net::UdpSocket;
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinSet;

use crate::logs::{note, Log};
use crate::public::{self, LocalPool, PeerPool, RouterConfig};
use crate::stats::Flow;

/// Wire constants shared with `fyrtal-edge/src/quic.rs`.
pub const ENVELOPE_MAGIC: [u8; 2] = [0x46, 0x51]; // "FQ"
pub const ENVELOPE_LEN: usize = 48;
const ENVELOPE_SIGN_TAG: &[u8] = b"fyrtal-quic-env-v1";
const SCID_MASK_TAG: &[u8] = b"fyrtal-quic-cid-v1";
pub const SCID_VERSION: u8 = 0x51;
pub const SCID_LEN: usize = 20;
const SIGNATURE_AGE: u64 = 120;

const RELOAD_EVERY: Duration = Duration::from_secs(2);
const MAX_H3_CONNECTIONS: usize = 4096;
const RETURN_ROUTE_MAX: usize = 16384;
const RETURN_ROUTE_TTL: Duration = Duration::from_secs(180);
/// Keep QUIC UDP payloads <= 1200 bytes so `1200 + 48 = 1248 <= 1280` IPv6 min MTU.
const QUIC_MTU: u16 = 1200;

type SharedKey = Arc<RwLock<Vec<Vec<u8>>>>;

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn envelope_tag(key: &[u8], header_prefix: &[u8]) -> [u8; 16] {
    let signing = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut ctx = hmac::Context::with_key(&signing);
    ctx.update(ENVELOPE_SIGN_TAG);
    ctx.update(header_prefix);
    let digest = ctx.sign();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_ref()[..16]);
    out
}

pub fn wrap_envelope(client: SocketAddr, key: &[u8], now: u64, payload: &[u8]) -> Vec<u8> {
    let ip_v6 = match client.ip() {
        IpAddr::V6(v6) => v6,
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
    };
    let mut out = Vec::with_capacity(ENVELOPE_LEN + payload.len());
    out.extend_from_slice(&ENVELOPE_MAGIC);
    out.extend_from_slice(&ip_v6.octets());
    out.extend_from_slice(&client.port().to_be_bytes());
    out.extend_from_slice(&now.to_be_bytes());
    out.extend_from_slice(&[0u8; 4]);
    let tag = envelope_tag(key, &out[..32]);
    out.extend_from_slice(&tag);
    out.extend_from_slice(payload);
    out
}

pub fn unwrap_envelope<'a>(datagram: &'a [u8], key: &[u8], now: u64) -> Option<(SocketAddr, &'a [u8])> {
    if datagram.len() <= ENVELOPE_LEN || datagram[0..2] != ENVELOPE_MAGIC {
        return None;
    }
    let ts = u64::from_be_bytes(datagram[20..28].try_into().ok()?);
    if now.abs_diff(ts) > SIGNATURE_AGE {
        return None;
    }
    let expected = envelope_tag(key, &datagram[..32]);
    let mut diff = 0u8;
    for (a, b) in expected.iter().zip(&datagram[32..48]) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return None;
    }
    let mut ip_octets = [0u8; 16];
    ip_octets.copy_from_slice(&datagram[2..18]);
    let v6 = Ipv6Addr::from(ip_octets);
    let ip = v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6));
    let port = u16::from_be_bytes([datagram[18], datagram[19]]);
    Some((SocketAddr::new(ip, port), &datagram[ENVELOPE_LEN..]))
}

// ---------- Stateless 20-byte QUIC-LB ConnectionIdGenerator ----------

struct FyrtalCidGenerator {
    pod_ip: Ipv6Addr,
    key: SharedKey,
    rng: SystemRandom,
}

impl FyrtalCidGenerator {
    fn new(pod_ip: Ipv6Addr, key: SharedKey) -> Self {
        Self {
            pod_ip,
            key,
            rng: SystemRandom::new(),
        }
    }
}

impl ConnectionIdGenerator for FyrtalCidGenerator {
    fn generate_cid(&mut self) -> ConnectionId {
        let mut nonce = [0u8; 3];
        let _ = self.rng.fill(&mut nonce);
        let key_opt = self.key.read().ok().and_then(|g| g.first().cloned());
        let Some(key) = key_opt else {
            let mut fallback = [0u8; SCID_LEN];
            let _ = self.rng.fill(&mut fallback);
            return ConnectionId::new(&fallback);
        };
        let header = [SCID_VERSION, nonce[0], nonce[1], nonce[2]];
        let signing = hmac::Key::new(hmac::HMAC_SHA256, &key);
        let mut ctx = hmac::Context::with_key(&signing);
        ctx.update(SCID_MASK_TAG);
        ctx.update(&header);
        let digest = ctx.sign();
        let mask = &digest.as_ref()[..16];
        let octets = self.pod_ip.octets();
        let mut cid = [0u8; SCID_LEN];
        cid[0..4].copy_from_slice(&header);
        for i in 0..16 {
            cid[4 + i] = octets[i] ^ mask[i];
        }
        ConnectionId::new(&cid)
    }

    fn cid_len(&self) -> usize {
        SCID_LEN
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        Some(Duration::from_secs(3600))
    }
}

// ---------- Signed-Envelope AsyncUdpSocket for Quinn ----------

struct EnvelopeUdpSocket {
    inner: Arc<UdpSocket>,
    key: SharedKey,
    /// Maps real client SocketAddr → originating edge backend SocketAddr for return packets.
    routes: Mutex<HashMap<SocketAddr, (SocketAddr, Instant)>>,
}

impl fmt::Debug for EnvelopeUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvelopeUdpSocket")
            .field("local_addr", &self.inner.local_addr())
            .finish()
    }
}

struct EnvelopeUdpPoller {
    inner: Arc<UdpSocket>,
}

impl fmt::Debug for EnvelopeUdpPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvelopeUdpPoller").finish()
    }
}

impl UdpPoller for EnvelopeUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.inner.poll_send_ready(cx)
    }
}

impl EnvelopeUdpSocket {
    fn new(inner: UdpSocket, key: SharedKey) -> Self {
        Self {
            inner: Arc::new(inner),
            key,
            routes: Mutex::new(HashMap::new()),
        }
    }

    fn record_edge(&self, client: SocketAddr, edge: SocketAddr) {
        let Ok(mut map) = self.routes.lock() else {
            return;
        };
        if map.len() >= RETURN_ROUTE_MAX {
            let now = Instant::now();
            map.retain(|_, (_, at)| now.duration_since(*at) <= RETURN_ROUTE_TTL);
            if map.len() >= RETURN_ROUTE_MAX {
                map.clear();
            }
        }
        map.insert(client, (edge, Instant::now()));
    }

    fn lookup_edge(&self, client: SocketAddr) -> Option<SocketAddr> {
        let map = self.routes.lock().ok()?;
        map.get(&client).map(|(edge, _)| *edge)
    }
}

impl AsyncUdpSocket for EnvelopeUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(EnvelopeUdpPoller {
            inner: self.inner.clone(),
        })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let Some(edge_addr) = self.lookup_edge(transmit.destination) else {
            return Ok(());
        };
        let Some(key) = self.key.read().ok().and_then(|g| g.first().cloned()) else {
            return Ok(());
        };
        let wrapped = wrap_envelope(transmit.destination, &key, now_secs(), transmit.contents);
        match self.inner.try_send_to(&wrapped, edge_addr) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(e),
            // Drop transient unreachable errors rather than tearing down the endpoint.
            Err(_) => Ok(()),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut scratch = [0u8; 2048 + ENVELOPE_LEN];
        loop {
            let mut rbuf = tokio::io::ReadBuf::new(&mut scratch);
            match self.inner.poll_recv_from(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(edge_addr)) => {
                    let received = rbuf.filled();
                    let keys = self.key.read().ok().map(|g| g.clone()).unwrap_or_default();
                    if keys.is_empty() {
                        continue;
                    }
                    let now = now_secs();
                    let Some((client, payload)) = keys
                        .iter()
                        .find_map(|k| unwrap_envelope(received, k, now))
                    else {
                        continue;
                    };
                    if payload.len() > bufs[0].len() {
                        continue;
                    }
                    self.record_edge(client, edge_addr);
                    bufs[0][..payload.len()].copy_from_slice(payload);
                    meta[0] = RecvMeta {
                        addr: client,
                        len: payload.len(),
                        stride: payload.len(),
                        ecn: None,
                        dst_ip: None,
                    };
                    return Poll::Ready(Ok(1));
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

// ---------- Quinn ServerConfig & Hot Reload ----------

fn build_quinn_server_config(cert_json: &[u8]) -> Result<ServerConfig> {
    let tls = public::quic_tls_config(cert_json)?;
    let quic_crypto = QuicServerConfig::try_from(tls).context("building QUIC TLS server config")?;
    let mut cfg = ServerConfig::with_crypto(Arc::new(quic_crypto));
    let mut transport = TransportConfig::default();
    transport.initial_mtu(QUIC_MTU);
    transport.min_mtu(QUIC_MTU);
    transport.mtu_discovery_config(None);
    transport.max_idle_timeout(IdleTimeout::try_from(Duration::from_secs(60)).ok());
    transport.keep_alive_interval(Some(Duration::from_secs(20)));
    cfg.transport_config(Arc::new(transport));
    Ok(cfg)
}

type FileStamp = (SystemTime, u64, u64);

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let m = std::fs::metadata(path).ok()?;
    Some((m.modified().ok()?, m.len(), m.ino()))
}

async fn reload_h3_loop(
    endpoint: Endpoint,
    cert_path: PathBuf,
    key_path: PathBuf,
    shared_key: SharedKey,
    log: Log,
    reload: Arc<Notify>,
) {
    let mut cert_loaded: Option<Option<FileStamp>> = None;
    let mut key_loaded: Option<Option<FileStamp>> = None;
    loop {
        let kstamp = file_stamp(&key_path);
        if key_loaded != Some(kstamp) {
            key_loaded = Some(kstamp);
            if let Some(k) = public::read_keys(&key_path) {
                if let Ok(mut guard) = shared_key.write() {
                    *guard = k;
                }
            }
        }
        let cstamp = file_stamp(&cert_path);
        if cert_loaded != Some(cstamp) {
            cert_loaded = Some(cstamp);
            if cstamp.is_none() {
                endpoint.set_server_config(None);
            } else {
                let built = std::fs::read(&cert_path)
                    .map_err(anyhow::Error::from)
                    .and_then(|bytes| build_quinn_server_config(&bytes));
                match built {
                    Ok(cfg) => {
                        endpoint.set_server_config(Some(cfg));
                        note(&log, "public", "HTTP/3 (QUIC) certificates loaded");
                    }
                    Err(e) => note(&log, "public", &format!("cannot load HTTP/3 certificates: {e:#}")),
                }
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(RELOAD_EVERY) => {}
            _ = reload.notified() => {}
        }
    }
}

// ---------- Streaming HTTP/3 Request Body Adapter ----------

/// Streams HTTP/3 request data frames and trailing headers directly into
/// `public::forward` with O(1) memory overhead (no full-body buffering,
/// arbitrary upload sizes, and full gRPC / trailer compatibility).
struct H3RequestBody {
    recv: h3::server::RequestStream<h3_quinn::RecvStream, Bytes>,
    data_done: bool,
    done: bool,
}

impl H3RequestBody {
    fn new(recv: h3::server::RequestStream<h3_quinn::RecvStream, Bytes>) -> Self {
        Self {
            recv,
            data_done: false,
            done: false,
        }
    }
}

impl HttpBody for H3RequestBody {
    type Data = Bytes;
    type Error = public::BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.done {
            return Poll::Ready(None);
        }
        if !self.data_done {
            match self.recv.poll_recv_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(Some(mut chunk))) => {
                    let data = chunk.copy_to_bytes(chunk.remaining());
                    return Poll::Ready(Some(Ok(Frame::data(data))));
                }
                Poll::Ready(Ok(None)) => {
                    self.data_done = true;
                }
                Poll::Ready(Err(e)) => {
                    self.done = true;
                    return Poll::Ready(Some(Err(Box::new(e))));
                }
            }
        }
        match self.recv.poll_recv_trailers(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(Some(trailers))) => {
                self.done = true;
                Poll::Ready(Some(Ok(Frame::trailers(trailers))))
            }
            Poll::Ready(Ok(None)) => {
                self.done = true;
                Poll::Ready(None)
            }
            Poll::Ready(Err(e)) => {
                self.done = true;
                Poll::Ready(Some(Err(Box::new(e))))
            }
        }
    }
}

// ---------- Connection & Request Handling ----------

/// Strips HTTP/1.1 connection-specific headers that RFC 9114 §4.2 forbids in HTTP/3.
fn strip_h3_forbidden_headers(headers: &mut hyper::HeaderMap) {
    let mut nominated: Vec<hyper::header::HeaderName> = Vec::new();
    for val in headers.get_all(hyper::header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let name = token.trim();
                if !name.is_empty() {
                    if let Ok(hn) = hyper::header::HeaderName::from_bytes(name.as_bytes()) {
                        nominated.push(hn);
                    }
                }
            }
        }
    }
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
        "te",
    ] {
        headers.remove(name);
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_h3_connection(
    incoming: quinn::Incoming,
    app: SocketAddr,
    pool: Arc<LocalPool>,
    peer_pool: Arc<PeerPool>,
    router: Arc<RouterConfig>,
    flow: Arc<Flow>,
) {
    let Ok(conn) = incoming.await else {
        flow.fail();
        return;
    };
    let caller = conn.remote_address().ip();
    let sni = conn
        .handshake_data()
        .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|d| d.server_name);

    let Ok(mut h3_conn) = h3::server::Connection::new(h3_quinn::Connection::new(conn)).await else {
        flow.fail();
        return;
    };

    loop {
        match h3_conn.accept().await {
            Ok(Some(resolver)) => {
                let sni = sni.clone();
                let pool = pool.clone();
                let peer_pool = peer_pool.clone();
                let router = router.clone();
                let flow = flow.clone();
                tokio::spawn(async move {
                    let Ok((req_head, stream)) = resolver.resolve_request().await else {
                        return;
                    };
                    let (mut send_stream, recv_stream) = stream.split();
                    let (parts, ()) = req_head.into_parts();
                    let req = Request::from_parts(parts, H3RequestBody::new(recv_stream).boxed());

                    let Ok(resp) = public::forward(
                        req,
                        caller,
                        sni,
                        app,
                        pool,
                        peer_pool,
                        router,
                        flow.clone(),
                        false,
                    )
                    .await;
                    let (mut resp_parts, mut resp_body) = resp.into_parts();
                    strip_h3_forbidden_headers(&mut resp_parts.headers);
                    resp_parts.version = hyper::Version::HTTP_3;
                    let resp_head = Response::from_parts(resp_parts, ());
                    if send_stream.send_response(resp_head).await.is_err() {
                        return;
                    }
                    let mut sent_trailers = false;
                    while let Some(frame_res) = resp_body.frame().await {
                        match frame_res {
                            Ok(frame) => match frame.into_data() {
                                Ok(data) => {
                                    if !data.is_empty() && send_stream.send_data(data).await.is_err() {
                                        return;
                                    }
                                }
                                Err(frame) => {
                                    if let Ok(trailers) = frame.into_trailers() {
                                        if send_stream.send_trailers(trailers).await.is_err() {
                                            return;
                                        }
                                        sent_trailers = true;
                                    }
                                }
                            },
                            Err(_) => return,
                        }
                    }
                    if !sent_trailers {
                        let _ = send_stream.finish().await;
                    }
                });
            }
            Ok(None) => break,
            Err(_) => break,
        }
    }
}

/// Runs the pod's HTTP/3 (QUIC) server on `std_udp` until the task is aborted.
#[allow(clippy::too_many_arguments)]
pub async fn serve(
    std_udp: std::net::UdpSocket,
    certificates: PathBuf,
    key_path: PathBuf,
    app: SocketAddr,
    pool: Arc<LocalPool>,
    peer_pool: Arc<PeerPool>,
    router: Arc<RouterConfig>,
    log: Log,
    flow: Arc<Flow>,
    reload: Arc<Notify>,
) {
    let _ = std_udp.set_nonblocking(true);
    let pod_ip = match std_udp.local_addr().map(|a| a.ip()) {
        Ok(IpAddr::V6(v6)) => v6,
        Ok(IpAddr::V4(v4)) => v4.to_ipv6_mapped(),
        Err(e) => {
            note(&log, "public", &format!("HTTP/3 socket has no local address: {e:#}"));
            return;
        }
    };
    let udp = match UdpSocket::from_std(std_udp) {
        Ok(s) => s,
        Err(e) => {
            note(&log, "public", &format!("cannot adopt HTTP/3 UDP socket: {e:#}"));
            return;
        }
    };

    let shared_key: SharedKey = Arc::new(RwLock::new(public::read_keys(&key_path).unwrap_or_default()));
    let initial_server_cfg = std::fs::read(&certificates)
        .ok()
        .and_then(|bytes| build_quinn_server_config(&bytes).ok());

    let mut ep_cfg = EndpointConfig::default();
    let cid_key = shared_key.clone();
    ep_cfg.cid_generator(move || Box::new(FyrtalCidGenerator::new(pod_ip, cid_key.clone())));

    let runtime = Arc::new(quinn::TokioRuntime);
    let sock = Arc::new(EnvelopeUdpSocket::new(udp, shared_key.clone()));
    let endpoint = match Endpoint::new_with_abstract_socket(ep_cfg, initial_server_cfg, sock, runtime) {
        Ok(ep) => ep,
        Err(e) => {
            note(&log, "public", &format!("cannot start HTTP/3 endpoint: {e:#}"));
            return;
        }
    };

    let mut tasks = JoinSet::new();
    tasks.spawn(reload_h3_loop(
        endpoint.clone(),
        certificates,
        key_path,
        shared_key,
        log,
        reload,
    ));

    let slots = Arc::new(Semaphore::new(MAX_H3_CONNECTIONS));
    loop {
        let incoming = tokio::select! {
            inc = endpoint.accept() => match inc {
                Some(inc) => inc,
                None => break,
            },
            Some(_) = tasks.join_next() => continue,
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let pool = pool.clone();
        let peer_pool = peer_pool.clone();
        let router = router.clone();
        let flow = flow.clone();
        tasks.spawn(async move {
            let _permit = permit;
            handle_h3_connection(incoming, app, pool, peer_pool, router, flow).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Verifies full HTTP/3 over QUIC end-to-end:
    /// real `quinn` + `h3` client → signed UDP envelope forwarder (simulating
    /// `fyrtal-edge`, checking stateless SCID decode & mid-connection port
    /// migration) → `h3_server::serve` → local HTTP/1.1 echo app.
    #[tokio::test]
    async fn end_to_end_http3_with_signed_envelope_and_connection_migration() {
        // 1. Start a local HTTP/1.1 echo application that prints the request headers.
        let app_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app_addr = app_listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut conn, _)) = app_listener.accept().await else { break };
                tokio::spawn(async move {
                    let mut acc = Vec::new();
                    let mut buf = [0u8; 4096];
                    loop {
                        let header_end = loop {
                            if let Some(pos) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                            let Ok(n) = conn.read(&mut buf).await else { return };
                            if n == 0 {
                                return;
                            }
                            acc.extend_from_slice(&buf[..n]);
                        };
                        let head_str = String::from_utf8_lossy(&acc[..header_end]).to_string();
                        let content_len: usize = head_str
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse().ok()).flatten()
                            })
                            .unwrap_or(0);
                        while acc.len() < header_end + content_len {
                            let Ok(n) = conn.read(&mut buf).await else { return };
                            if n == 0 {
                                return;
                            }
                            acc.extend_from_slice(&buf[..n]);
                        }
                        let req_bytes: Vec<u8> = acc.drain(..header_end + content_len).collect();
                        let req_text = String::from_utf8_lossy(&req_bytes);
                        let body = format!("echo:\n{req_text}");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        if conn.write_all(resp.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });

        // 2. Write temp public.json and edge.key.
        let dir = std::env::temp_dir().join(format!("fyrtal-h3-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ca = fyrtal_pki::create_ca("public").unwrap();
        let leaf = fyrtal_pki::issue_server(&ca, &["h3.example.test".to_string()], Duration::from_secs(3600)).unwrap();
        let certs_json = serde_json::json!([{
            "hostname": "h3.example.test",
            "cert_pem": leaf.cert_pem,
            "key_pem": leaf.key_pem,
        }]);
        let certs_path = dir.join("public.json");
        std::fs::write(&certs_path, certs_json.to_string()).unwrap();
        let edge_key = b"0123456789abcdef0123456789abcdef";
        let key_hex: String = edge_key.iter().map(|b| format!("{b:02x}")).collect();
        let key_path = dir.join("edge.key");
        std::fs::write(&key_path, &key_hex).unwrap();

        // 3. Start pod HTTP/3 server on 127.0.0.1:0/udp.
        let pod_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let pod_addr = pod_udp.local_addr().unwrap();
        let pod_ip_v6 = match pod_addr.ip() {
            IpAddr::V6(v6) => v6,
            IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        };
        let log = Log::open(&dir.join("logs"), 1024 * 1024, 2).unwrap();
        let server_task = tokio::spawn(serve(
            pod_udp,
            certs_path,
            key_path,
            app_addr,
            Arc::new(LocalPool::default()),
            Arc::new(PeerPool::default()),
            Arc::new(RouterConfig::default()),
            log,
            Arc::new(Flow::default()),
            Arc::new(Notify::new()),
        ));

        // 4. Start a minimal edge UDP relay that wraps client packets with a
        //    simulated public client IP (2001:db8::99) and verifies the pod's
        //    20-byte SCID decodes back to `pod_ip_v6`.
        let edge_pub = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge_pub.local_addr().unwrap();
        let edge_back = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let scid_verified = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let scid_verified_clone = scid_verified.clone();
        let migrated_port = Arc::new(std::sync::atomic::AtomicU16::new(50001));
        let migrated_port_clone = migrated_port.clone();

        let relay_task = tokio::spawn(async move {
            let mut pbuf = [0u8; 2048];
            let mut bbuf = [0u8; 2048 + ENVELOPE_LEN];
            let mut real_client_local: Option<SocketAddr> = None;
            loop {
                tokio::select! {
                    Ok((n, from_local)) = edge_pub.recv_from(&mut pbuf) => {
                        real_client_local = Some(from_local);
                        let pkt = &pbuf[..n];
                        // For short-header (1-RTT) packets, verify the 20-byte Fyrtal SCID decodes to pod_ip_v6.
                        if (pkt[0] & 0x80) == 0 && pkt.len() > SCID_LEN && pkt[1] == SCID_VERSION {
                            let header: [u8; 4] = pkt[1..5].try_into().unwrap();
                            let signing = hmac::Key::new(hmac::HMAC_SHA256, edge_key);
                            let mut ctx = hmac::Context::with_key(&signing);
                            ctx.update(SCID_MASK_TAG);
                            ctx.update(&header);
                            let digest = ctx.sign();
                            let mut octets = [0u8; 16];
                            for i in 0..16 {
                                octets[i] = pkt[5 + i] ^ digest.as_ref()[i];
                            }
                            if Ipv6Addr::from(octets) == pod_ip_v6 {
                                scid_verified_clone.store(true, std::sync::atomic::Ordering::SeqCst);
                            }
                        }
                        let virt_port = migrated_port_clone.load(std::sync::atomic::Ordering::SeqCst);
                        let virt_client: SocketAddr = format!("[2001:db8::99]:{virt_port}").parse().unwrap();
                        let wrapped = wrap_envelope(virt_client, edge_key, now_secs(), pkt);
                        let _ = edge_back.send_to(&wrapped, pod_addr).await;
                    }
                    Ok((n, _)) = edge_back.recv_from(&mut bbuf) => {
                        if let Some((_virt_client, payload)) = unwrap_envelope(&bbuf[..n], edge_key, now_secs()) {
                            if let Some(target) = real_client_local {
                                let _ = edge_pub.send_to(payload, target).await;
                            }
                        }
                    }
                }
            }
        });

        // 5. Connect real quinn + h3 client to edge_addr.
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut ca.cert_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let provider = fyrtal_pki::tls::pqc_public_provider();
        let mut tls_client = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls_client.alpn_protocols = vec![b"h3".to_vec()];
        let quic_client = quinn::crypto::rustls::QuicClientConfig::try_from(tls_client).unwrap();
        let mut client_ep = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client_ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_client)));

        let conn = client_ep.connect(edge_addr, "h3.example.test").unwrap().await.unwrap();
        let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn)).await.unwrap();
        let driver_task = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        // Request 1
        let req1 = Request::builder()
            .method("GET")
            .uri("https://h3.example.test/hello")
            .body(())
            .unwrap();
        let mut stream1 = send_req.send_request(req1).await.unwrap();
        stream1.finish().await.unwrap();
        let resp1 = stream1.recv_response().await.unwrap();
        assert_eq!(resp1.status(), hyper::StatusCode::OK);
        assert!(!resp1.headers().contains_key("connection"), "RFC 9114 forbids Connection in HTTP/3");
        assert!(!resp1.headers().contains_key("transfer-encoding"), "RFC 9114 forbids Transfer-Encoding in HTTP/3");
        let mut body1 = Vec::new();
        while let Some(mut chunk) = stream1.recv_data().await.unwrap() {
            while chunk.has_remaining() {
                body1.extend_from_slice(chunk.chunk());
                let n = chunk.chunk().len();
                chunk.advance(n);
            }
        }
        let text1 = String::from_utf8(body1).unwrap();
        assert!(text1.contains("GET /hello"), "{text1}");
        assert!(text1.to_lowercase().contains("x-forwarded-for: 2001:db8::99"), "{text1}");
        assert!(scid_verified.load(std::sync::atomic::Ordering::SeqCst), "pod SCID must decode back to pod_ip_v6");

        // Request 2 after simulated NAT rebinding / client port migration!
        migrated_port.store(59999, std::sync::atomic::Ordering::SeqCst);
        let req2 = Request::builder()
            .method("GET")
            .uri("https://h3.example.test/after-migration")
            .body(())
            .unwrap();
        let mut stream2 = send_req.send_request(req2).await.unwrap();
        stream2.finish().await.unwrap();
        let resp2 = stream2.recv_response().await.unwrap();
        assert_eq!(resp2.status(), hyper::StatusCode::OK);
        let mut body2 = Vec::new();
        while let Some(mut chunk) = stream2.recv_data().await.unwrap() {
            while chunk.has_remaining() {
                body2.extend_from_slice(chunk.chunk());
                let n = chunk.chunk().len();
                chunk.advance(n);
            }
        }
        let text2 = String::from_utf8(body2).unwrap();
        assert!(text2.contains("GET /after-migration"), "{text2}");

        // Request 3: multi-chunk streaming POST body (exercises H3RequestBody streaming).
        let req3 = Request::builder()
            .method("POST")
            .uri("https://h3.example.test/upload")
            .header("content-length", "21")
            .body(())
            .unwrap();
        let mut stream3 = send_req.send_request(req3).await.unwrap();
        stream3.send_data(Bytes::from_static(b"chunk-one-")).await.unwrap();
        stream3.send_data(Bytes::from_static(b"chunk-two!!")).await.unwrap();
        stream3.finish().await.unwrap();
        let resp3 = stream3.recv_response().await.unwrap();
        assert_eq!(resp3.status(), hyper::StatusCode::OK);
        let mut body3 = Vec::new();
        while let Some(mut chunk) = stream3.recv_data().await.unwrap() {
            while chunk.has_remaining() {
                body3.extend_from_slice(chunk.chunk());
                let n = chunk.chunk().len();
                chunk.advance(n);
            }
        }
        let text3 = String::from_utf8(body3).unwrap();
        assert!(text3.contains("POST /upload"), "{text3}");
        assert!(text3.contains("chunk-one-chunk-two!!"), "{text3}");

        driver_task.abort();
        relay_task.abort();
        server_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn strips_rfc9114_forbidden_connection_headers() {
        let mut headers = hyper::HeaderMap::new();
        headers.insert("connection", "keep-alive, x-custom-hop".parse().unwrap());
        headers.insert("keep-alive", "timeout=5".parse().unwrap());
        headers.insert("proxy-connection", "keep-alive".parse().unwrap());
        headers.insert("transfer-encoding", "chunked".parse().unwrap());
        headers.insert("upgrade", "h2c".parse().unwrap());
        headers.insert("te", "trailers".parse().unwrap());
        headers.insert("x-custom-hop", "secret".parse().unwrap());
        headers.insert("content-type", "application/json".parse().unwrap());
        headers.insert("x-app", "ok".parse().unwrap());

        strip_h3_forbidden_headers(&mut headers);

        assert!(!headers.contains_key("connection"));
        assert!(!headers.contains_key("keep-alive"));
        assert!(!headers.contains_key("proxy-connection"));
        assert!(!headers.contains_key("transfer-encoding"));
        assert!(!headers.contains_key("upgrade"));
        assert!(!headers.contains_key("te"));
        assert!(!headers.contains_key("x-custom-hop"));
        assert_eq!(headers.get("content-type").unwrap(), "application/json");
        assert_eq!(headers.get("x-app").unwrap(), "ok");
    }
}
