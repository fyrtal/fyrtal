//! The two listeners and what happens to each connection.
//!
//! Every connection runs in its own task and is bounded in what it may cost
//! before it has proved useful: a fixed number of bytes and seconds to say
//! which host it wants. A client that sends nothing, or sends slowly, holds
//! one slot until its time is up and blocks nobody else.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;

use crate::http;
use crate::proxy::proxy_v2_header;
use crate::sni::{Sni, SniReader, MAX_HELLO};
use crate::stats::{self, Open, STATS};
use crate::table::{LocalPrefix, Routes};

/// The TLS alert `unrecognized_name` as a complete record: fatal, code 112.
/// It needs no keys, so the edge can send it without being a TLS endpoint.
pub const UNRECOGNIZED_NAME: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x70];

/// Connections waiting to be accepted before the kernel turns new ones away.
const BACKLOG: i32 = 4096;
/// How long to wait after `accept` fails, typically for want of file descriptors.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);
/// Maximum simultaneous connections from any single client IP address.
const MAX_PER_IP: usize = 256;
/// Idle timeout for proxied TLS connections.
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// Number of independent lock shards for per-IP connection tracking.
const IP_SHARDS: usize = 64;

fn ip_shard(ip: IpAddr) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let bytes: &[u8] = match &ip {
        IpAddr::V4(v4) => &v4.octets()[..],
        IpAddr::V6(v6) => &v6.octets()[..],
    };
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    (h as usize) & (IP_SHARDS - 1)
}

/// Sharded per-client-IP concurrent connection limiter (avoids global mutex
/// contention across multi-threaded `SO_REUSEPORT` workers).
pub struct PerIp {
    shards: [Mutex<HashMap<IpAddr, usize>>; IP_SHARDS],
}

impl Default for PerIp {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
        }
    }
}

struct IpPermit {
    tracker: Arc<PerIp>,
    ip: IpAddr,
    shard: usize,
}

impl PerIp {
    fn acquire(self: &Arc<Self>, ip: IpAddr) -> Option<IpPermit> {
        let ip = ip.to_canonical();
        let shard = ip_shard(ip);
        let mut counts = self.shards[shard].lock().unwrap_or_else(|e| e.into_inner());
        let entry = counts.entry(ip).or_default();
        if *entry >= MAX_PER_IP {
            return None;
        }
        *entry += 1;
        Some(IpPermit { tracker: self.clone(), ip, shard })
    }
}

impl Drop for IpPermit {
    fn drop(&mut self) {
        let mut counts = self.tracker.shards[self.shard].lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = counts.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.ip);
            }
        }
    }
}

/// How long each step of a connection may take.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// For the whole ClientHello to arrive.
    pub hello: Duration,
    /// For one backend to accept the connection.
    pub connect: Duration,
    /// For the head of an HTTP request to arrive, and again for the response to be taken.
    pub http: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self { hello: Duration::from_secs(5), connect: Duration::from_secs(3), http: Duration::from_secs(5) }
    }
}

/// Opens a listening socket on `addr`. Must be called inside the runtime.
///
/// `[::]` is bound for IPv4 as well, whatever the system default is, so one
/// listener serves both. IPv4 clients then show up as IPv4-mapped addresses.
pub fn bind(addr: SocketAddr) -> Result<TcpListener> {
    bind_inner(addr, false)
}

/// Opens a `SO_REUSEPORT` listening socket on `addr` so multiple accept loops
/// can distribute incoming connections across CPU cores in the kernel.
pub fn bind_reuseport(addr: SocketAddr) -> Result<TcpListener> {
    bind_inner(addr, true)
}

fn bind_inner(addr: SocketAddr, reuse_port: bool) -> Result<TcpListener> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    if matches!(addr, SocketAddr::V6(v6) if v6.ip().is_unspecified()) {
        socket.set_only_v6(false).context("allowing IPv4 on the IPv6 socket")?;
    }
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    if reuse_port {
        socket.set_reuse_port(true).context("enabling SO_REUSEPORT")?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into()).with_context(|| format!("binding {addr}"))?;
    socket.listen(BACKLOG)?;
    Ok(TcpListener::from_std(socket.into())?)
}

/// Accepts TLS connections for ever and passes each one to a pod.
/// At most `max_connections` are open at once; the rest wait in the backlog.
pub async fn serve_tls(listener: TcpListener, routes: Routes, limits: Limits, max_connections: usize) {
    serve_tls_shared(
        listener,
        routes,
        limits,
        Arc::new(Semaphore::new(max_connections)),
        Arc::new(PerIp::default()),
        None,
    )
    .await;
}

/// Tracks active in-flight connections so `fyrtal-edge` can drain cleanly
/// during zero-downtime upgrades (`SIGUSR2`) and graceful stops (`SIGTERM`).
#[derive(Default)]
pub struct ActiveConns {
    count: AtomicUsize,
    zero: Notify,
}

impl ActiveConns {
    pub fn track(self: &Arc<Self>) -> ConnGuard {
        self.count.fetch_add(1, Ordering::AcqRel);
        ConnGuard { tracker: self.clone() }
    }

    pub fn count(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    /// Waits until all active connections have closed (or returns immediately if 0).
    pub async fn wait_zero(&self) {
        loop {
            let notified = self.zero.notified();
            if self.count.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }
}

pub struct ConnGuard {
    tracker: Arc<ActiveConns>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        if self.tracker.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.tracker.zero.notify_waiters();
        }
    }
}

/// Multi-listener variant of [`serve_tls`] sharing connection/per-IP limits
/// across `SO_REUSEPORT` workers and optionally preferring pods in `local`.
pub async fn serve_tls_shared(
    listener: TcpListener,
    routes: Routes,
    limits: Limits,
    slots: Arc<Semaphore>,
    per_ip: Arc<PerIp>,
    local: Option<LocalPrefix>,
) {
    let (_tx, rx) = watch::channel(false);
    serve_tls_drainable(listener, routes, limits, slots, per_ip, local, rx, Arc::new(ActiveConns::default())).await;
}

/// Drainable variant of [`serve_tls_shared`]: stops accepting and drops
/// `listener` as soon as `shutdown` becomes `true`, while in-flight
/// connections continue running tracked by `active`.
#[allow(clippy::too_many_arguments)]
pub async fn serve_tls_drainable(
    listener: TcpListener,
    routes: Routes,
    limits: Limits,
    slots: Arc<Semaphore>,
    per_ip: Arc<PerIp>,
    local: Option<LocalPrefix>,
    mut shutdown: watch::Receiver<bool>,
    active: Arc<ActiveConns>,
) {
    while let Some((slot, client, peer)) = accept_until(&listener, &slots, &mut shutdown, &STATS.tls_limit_waits).await {
        stats::add(&STATS.tls_accepted, 1);
        let Some(ip_permit) = per_ip.acquire(peer.ip()) else {
            stats::add(&STATS.tls_refused_per_ip, 1);
            drop(client);
            drop(slot);
            continue;
        };
        let routes = routes.clone();
        let guard = active.track();
        tokio::spawn(async move {
            let _open = Open::new(&STATS.tls_open);
            pass_through(client, peer, &routes, limits, local).await;
            drop(guard);
            drop(ip_permit);
            drop(slot);
        });
    }
    // Drain any connections already queued in the kernel accept backlog before closing the listener.
    for (client, peer) in drain_queued(&listener) {
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            break;
        };
        stats::add(&STATS.tls_accepted, 1);
        let Some(ip_permit) = per_ip.acquire(peer.ip()) else {
            stats::add(&STATS.tls_refused_per_ip, 1);
            drop(client);
            drop(slot);
            continue;
        };
        let routes = routes.clone();
        let guard = active.track();
        tokio::spawn(async move {
            let _open = Open::new(&STATS.tls_open);
            pass_through(client, peer, &routes, limits, local).await;
            drop(guard);
            drop(ip_permit);
            drop(slot);
        });
    }
}

/// Accepts plain HTTP connections for ever and answers one request on each.
pub async fn serve_http(listener: TcpListener, routes: Routes, limits: Limits, max_connections: usize) {
    serve_http_shared(
        listener,
        routes,
        limits,
        Arc::new(Semaphore::new(max_connections)),
        Arc::new(PerIp::default()),
    )
    .await;
}

/// Multi-listener variant of [`serve_http`] sharing connection/per-IP limits across workers.
pub async fn serve_http_shared(
    listener: TcpListener,
    routes: Routes,
    limits: Limits,
    slots: Arc<Semaphore>,
    per_ip: Arc<PerIp>,
) {
    let (_tx, rx) = watch::channel(false);
    serve_http_drainable(listener, routes, limits, slots, per_ip, rx, Arc::new(ActiveConns::default())).await;
}

/// Drainable variant of [`serve_http_shared`].
pub async fn serve_http_drainable(
    listener: TcpListener,
    routes: Routes,
    limits: Limits,
    slots: Arc<Semaphore>,
    per_ip: Arc<PerIp>,
    mut shutdown: watch::Receiver<bool>,
    active: Arc<ActiveConns>,
) {
    while let Some((slot, client, peer)) = accept_until(&listener, &slots, &mut shutdown, &STATS.http_limit_waits).await {
        stats::add(&STATS.http_accepted, 1);
        let Some(ip_permit) = per_ip.acquire(peer.ip()) else {
            stats::add(&STATS.http_refused_per_ip, 1);
            drop(client);
            drop(slot);
            continue;
        };
        let routes = routes.clone();
        let guard = active.track();
        tokio::spawn(async move {
            let _open = Open::new(&STATS.http_open);
            answer_http(client, &routes, limits).await;
            drop(guard);
            drop(ip_permit);
            drop(slot);
        });
    }
    for (client, peer) in drain_queued(&listener) {
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            break;
        };
        stats::add(&STATS.http_accepted, 1);
        let Some(ip_permit) = per_ip.acquire(peer.ip()) else {
            stats::add(&STATS.http_refused_per_ip, 1);
            drop(client);
            drop(slot);
            continue;
        };
        let routes = routes.clone();
        let guard = active.track();
        tokio::spawn(async move {
            let _open = Open::new(&STATS.http_open);
            answer_http(client, &routes, limits).await;
            drop(guard);
            drop(ip_permit);
            drop(slot);
        });
    }
}

/// Non-blockingly drains connections already sitting in the listener's kernel
/// accept queue right before closing the socket, so queued clients are served
/// instead of receiving TCP RST during zero-downtime `SO_REUSEPORT` handoff.
fn drain_queued(listener: &TcpListener) -> Vec<(TcpStream, SocketAddr)> {
    let mut queued = Vec::new();
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    for _ in 0..128 {
        match listener.poll_accept(&mut cx) {
            std::task::Poll::Ready(Ok(pair)) => queued.push(pair),
            _ => break,
        }
    }
    queued
}

/// Waits for a free slot, then for a connection to fill it, exiting immediately
/// when `shutdown` becomes `true` so the listening socket is closed right away.
/// `waits` counts the times no slot was free: the edge was as full as it may be.
async fn accept_until(
    listener: &TcpListener,
    slots: &Arc<Semaphore>,
    shutdown: &mut watch::Receiver<bool>,
    waits: &AtomicU64,
) -> Option<(OwnedSemaphorePermit, TcpStream, SocketAddr)> {
    if *shutdown.borrow() {
        return None;
    }
    let slot = match slots.clone().try_acquire_owned() {
        Ok(slot) => slot,
        Err(_) => {
            stats::add(waits, 1);
            tokio::select! {
                res = slots.clone().acquire_owned() => res.ok()?,
                _ = shutdown.changed() => {
                    if *shutdown.borrow() { return None; }
                    slots.clone().acquire_owned().await.ok()?
                }
            }
        }
    };
    loop {
        if *shutdown.borrow() {
            return None;
        }
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return None;
                }
            }
            res = listener.accept() => match res {
                Ok((client, peer)) => return Some((slot, client, peer)),
                Err(e) => {
                    eprintln!("fyrtal-edge: cannot accept a connection: {e}");
                    tokio::time::sleep(ACCEPT_RETRY).await;
                }
            }
        }
    }
}

/// Handles one connection to the TLS port from the first byte to the last.
async fn pass_through(mut client: TcpStream, peer: SocketAddr, routes: &Routes, limits: Limits, local_prefix: Option<LocalPrefix>) {
    let Ok(local) = client.local_addr() else {
        return;
    };
    let _ = client.set_nodelay(true);
    let (hello, name) = match timeout(limits.hello, read_hello(&mut client)).await {
        Ok(Hello::Named { bytes, name }) => (bytes, name),
        Ok(Hello::Unusable) => {
            stats::add(&STATS.tls_no_name, 1);
            return refuse(client).await;
        }
        // Gone, or too slow: there is nobody worth telling.
        Ok(Hello::Closed) | Err(_) => {
            stats::add(&STATS.tls_hello_failed, 1);
            return;
        }
    };
    // The table is let go of here so that a long connection does not keep an old one alive.
    let (found, key) = {
        let table = routes.current();
        (table.backends_preferring(&name, local_prefix), table.key().map(<[u8]>::to_vec))
    };
    let Some(backends) = found else {
        stats::add(&STATS.tls_unknown_host, 1);
        return refuse(client).await;
    };
    let Some(mut backend) = connect_first(&backends, limits.connect).await else {
        stats::add(&STATS.tls_backend_failed, 1);
        return;
    };
    let mut opening = proxy_v2_header(peer, local);
    if let Some(key) = &key {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        crate::proxy::sign(&mut opening, key, now);
    }
    opening.extend_from_slice(&hello);
    if !matches!(timeout(limits.connect, backend.write_all(&opening)).await, Ok(Ok(()))) {
        stats::add(&STATS.tls_backend_failed, 1);
        return;
    }
    stats::add(&STATS.tls_proxied, 1);
    // The greeting is the first of what the client sent.
    stats::add(&STATS.bytes_in, hello.len() as u64);
    // Either side closing, failing, or sitting idle ends the connection.
    copy_with_idle_timeout(client, backend, IDLE_TIMEOUT).await;
}

/// Coarse activity tracker updated at 1-second resolution without resetting
/// Tokio sleep timers on every read/write chunk.
struct Activity {
    born: Instant,
    last_sec: AtomicU64,
}

impl Activity {
    fn new() -> Self {
        Self { born: Instant::now(), last_sec: AtomicU64::new(0) }
    }

    fn touch(&self) {
        let now = self.born.elapsed().as_secs();
        if self.last_sec.load(Ordering::Relaxed) != now {
            self.last_sec.store(now, Ordering::Relaxed);
        }
    }

    fn idle_secs(&self) -> u64 {
        self.born.elapsed().as_secs().saturating_sub(self.last_sec.load(Ordering::Relaxed))
    }
}

/// Full-duplex forwarding with idle timeout.
///
/// On Linux, bytes move directly between the two TCP sockets inside the kernel
/// via `splice(2)` (zero userspace copies). On other OSes, runs two independent
/// 64 KiB full-duplex loops.
async fn copy_with_idle_timeout(a: TcpStream, b: TcpStream, idle: Duration) {
    let activity = Arc::new(Activity::new());
    let idle_secs = idle.as_secs().max(1);
    let check_every = (idle / 4).clamp(Duration::from_secs(1), Duration::from_secs(30));

    let watchdog = async {
        loop {
            tokio::time::sleep(check_every).await;
            if activity.idle_secs() >= idle_secs {
                break;
            }
        }
    };

    #[cfg(target_os = "linux")]
    let transfer = splice_bidirectional(a, b, activity.clone());

    #[cfg(not(target_os = "linux"))]
    let transfer = copy_bidirectional_64k(a, b, activity.clone());

    tokio::select! {
        _ = transfer => {}
        _ = watchdog => {}
    }
}

#[cfg(not(target_os = "linux"))]
async fn copy_bidirectional_64k(a: TcpStream, b: TcpStream, activity: Arc<Activity>) {
    let (mut ar, mut aw) = a.into_split();
    let (mut br, mut bw) = b.into_split();
    let act1 = activity.clone();
    let act2 = activity;

    let a_to_b = async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match ar.read(&mut buf).await {
                Ok(0) => {
                    let _ = bw.shutdown().await;
                    break;
                }
                Ok(n) => {
                    stats::add(&STATS.bytes_in, n as u64);
                    act1.touch();
                    if bw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    };

    let b_to_a = async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match br.read(&mut buf).await {
                Ok(0) => {
                    let _ = aw.shutdown().await;
                    break;
                }
                Ok(n) => {
                    stats::add(&STATS.bytes_out, n as u64);
                    act2.touch();
                    if aw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    };

    tokio::join!(a_to_b, b_to_a);
}

#[cfg(target_os = "linux")]
async fn splice_bidirectional(a: TcpStream, b: TcpStream, activity: Arc<Activity>) {
    let a = Arc::new(a);
    let b = Arc::new(b);
    let a_to_b = splice_one_way(a.clone(), b.clone(), activity.clone(), &STATS.bytes_in);
    let b_to_a = splice_one_way(b, a, activity, &STATS.bytes_out);
    tokio::join!(a_to_b, b_to_a);
}

#[cfg(target_os = "linux")]
async fn splice_one_way(src: Arc<TcpStream>, dst: Arc<TcpStream>, activity: Arc<Activity>, moved: &'static AtomicU64) {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let mut fds = [-1i32; 2];
    // SAFETY: valid 2-element array passed to pipe2(2).
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
        return;
    }
    // SAFETY: pipe2 succeeded so both descriptors are valid owned fds.
    let (pipe_r, pipe_w) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    // Best-effort larger kernel pipe buffer for higher Gbps bursts.
    // SAFETY: valid pipe fd for F_SETPIPE_SZ.
    unsafe { libc::fcntl(pipe_w.as_raw_fd(), libc::F_SETPIPE_SZ, 128 * 1024) };

    let flags = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;
    let src_fd = src.as_raw_fd();
    let dst_fd = dst.as_raw_fd();
    let pr = pipe_r.as_raw_fd();
    let pw = pipe_w.as_raw_fd();
    let mut buffered: usize = 0;

    loop {
        if buffered == 0 {
            if src.readable().await.is_err() {
                break;
            }
            let res = src.try_io(tokio::io::Interest::READABLE, || {
                // SAFETY: valid non-blocking socket and pipe fds passed to splice(2).
                let n = unsafe {
                    libc::splice(
                        src_fd,
                        std::ptr::null_mut(),
                        pw,
                        std::ptr::null_mut(),
                        64 * 1024,
                        flags,
                    )
                };
                if n < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            });
            match res {
                Ok(0) => {
                    // Propagate clean TCP FIN (half-close) to destination.
                    // SAFETY: valid socket fd for SHUT_WR.
                    unsafe { libc::shutdown(dst_fd, libc::SHUT_WR) };
                    break;
                }
                Ok(n) => {
                    buffered = n;
                    activity.touch();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(_) => break,
            }
        }
        while buffered > 0 {
            if dst.writable().await.is_err() {
                return;
            }
            let res = dst.try_io(tokio::io::Interest::WRITABLE, || {
                // SAFETY: valid pipe and non-blocking socket fds passed to splice(2).
                let n = unsafe {
                    libc::splice(
                        pr,
                        std::ptr::null_mut(),
                        dst_fd,
                        std::ptr::null_mut(),
                        buffered,
                        flags,
                    )
                };
                if n < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            });
            match res {
                Ok(0) => return,
                Ok(n) => {
                    buffered -= n;
                    stats::add(moved, n as u64);
                    activity.touch();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(_) => return,
            }
        }
    }
}

/// What the start of a connection turned out to be.
enum Hello {
    /// A ClientHello for `name`. `bytes` is everything read so far, to be
    /// passed on unchanged.
    Named { bytes: Vec<u8>, name: String },
    /// Not TLS, no server name, or more than the edge will buffer.
    Unusable,
    /// The client went away before finishing.
    Closed,
}

/// Reads until the server name is known, however the client cuts up its
/// ClientHello, and never more than [`MAX_HELLO`] bytes.
async fn read_hello(client: &mut TcpStream) -> Hello {
    let mut bytes = Vec::with_capacity(2048);
    let mut reader = SniReader::default();
    loop {
        let room = MAX_HELLO - bytes.len();
        if room == 0 {
            return Hello::Unusable;
        }
        match client.take(room as u64).read_buf(&mut bytes).await {
            Ok(0) | Err(_) => return Hello::Closed,
            Ok(_) => {}
        }
        match reader.feed(&bytes) {
            Sni::Name(name) => return Hello::Named { bytes, name },
            Sni::Missing => return Hello::Unusable,
            Sni::NeedMore => {}
        }
    }
}

/// Tells a TLS client that the name it asked for is not served here.
async fn refuse(mut client: TcpStream) {
    let _ = client.write_all(&UNRECOGNIZED_NAME).await;
    let _ = client.shutdown().await;
}

/// Connects to the first backend that answers, giving each one try.
async fn connect_first(backends: &[SocketAddr], limit: Duration) -> Option<TcpStream> {
    for backend in backends {
        if let Ok(Ok(stream)) = timeout(limit, TcpStream::connect(backend)).await {
            let _ = stream.set_nodelay(true);
            return Some(stream);
        }
    }
    None
}

/// Handles one connection to the HTTP port: one request head, one response.
async fn answer_http(mut client: TcpStream, routes: &Routes, limits: Limits) {
    let Ok(Some(response)) = timeout(limits.http, read_request(&mut client, routes)).await else {
        return;
    };
    let _ = timeout(limits.http, async {
        let _ = client.write_all(&response).await;
        let _ = client.shutdown().await;
    })
    .await;
}

/// Reads until the request can be answered and returns the response, or
/// `None` if the client went away first.
async fn read_request(client: &mut TcpStream, routes: &Routes) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(1024);
    loop {
        let room = (http::MAX_HEAD - bytes.len()) as u64;
        match client.take(room).read_buf(&mut bytes).await {
            Ok(0) | Err(_) => return None,
            Ok(_) => {}
        }
        if let Some(response) = http::answer(&bytes, &routes.current()) {
            return Some(response);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sni::testing::{client_hello, hello_message, in_records};
    use crate::table::Table;
    use tokio::sync::mpsc;

    const TEST_TIMEOUT: Duration = Duration::from_secs(10);

    /// What a fake backend saw at the start of one connection.
    #[derive(Debug)]
    struct Seen {
        backend: usize,
        header: Vec<u8>,
        hello: Vec<u8>,
    }

    /// Starts a backend that reads the PROXY header and `hello_len` bytes of
    /// ClientHello, reports them, and then echoes everything, hello included.
    async fn fake_backend(id: usize, hello_len: usize, seen: mpsc::UnboundedSender<Seen>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let seen = seen.clone();
                tokio::spawn(async move {
                    let mut header = vec![0u8; 16];
                    stream.read_exact(&mut header).await.unwrap();
                    let addresses = usize::from(u16::from_be_bytes([header[14], header[15]]));
                    header.resize(16 + addresses, 0);
                    stream.read_exact(&mut header[16..]).await.unwrap();
                    let mut hello = vec![0u8; hello_len];
                    stream.read_exact(&mut hello).await.unwrap();
                    stream.write_all(&hello).await.unwrap();
                    let _ = seen.send(Seen { backend: id, header, hello });
                    let (mut read, mut write) = stream.split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });
        addr
    }

    /// An address on which nothing listens.
    async fn dead_backend() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    }

    fn routes_to(host: &str, backends: &[SocketAddr]) -> Routes {
        let list: Vec<String> = backends.iter().map(|b| format!("\"{b}\"")).collect();
        let json = format!(r#"{{"routes":{{"{host}":[{}]}},"challenges":{{"tok":"tok.key"}}}}"#, list.join(","));
        let routes = Routes::default();
        routes.replace(Table::parse(json.as_bytes()).unwrap());
        routes
    }

    fn quick() -> Limits {
        Limits { hello: Duration::from_millis(300), connect: Duration::from_secs(1), http: Duration::from_millis(300) }
    }

    async fn start_tls(routes: Routes, limits: Limits, max_connections: usize) -> SocketAddr {
        let listener = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve_tls(listener, routes, limits, max_connections));
        addr
    }

    async fn start_http(routes: Routes) -> SocketAddr {
        let listener = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve_http(listener, routes, quick(), 16));
        addr
    }

    /// Opens a connection through the edge, sends `hello` and checks that the
    /// backend's echo of it comes back. Returns the stream and the client's address.
    async fn open(edge: SocketAddr, hello: &[u8]) -> (TcpStream, SocketAddr) {
        let mut client = TcpStream::connect(edge).await.unwrap();
        let local = client.local_addr().unwrap();
        client.write_all(hello).await.unwrap();
        let mut echoed = vec![0u8; hello.len()];
        timeout(TEST_TIMEOUT, client.read_exact(&mut echoed)).await.expect("echo in time").unwrap();
        assert_eq!(echoed, hello);
        (client, local)
    }

    /// Sends `bytes` and returns everything the edge sends before it closes.
    async fn send_and_drain(edge: SocketAddr, bytes: &[u8]) -> Vec<u8> {
        let mut client = TcpStream::connect(edge).await.unwrap();
        client.write_all(bytes).await.unwrap();
        let mut reply = Vec::new();
        timeout(TEST_TIMEOUT, client.read_to_end(&mut reply)).await.expect("closed in time").unwrap();
        reply
    }

    async fn next(seen: &mut mpsc::UnboundedReceiver<Seen>) -> Seen {
        timeout(TEST_TIMEOUT, seen.recv()).await.expect("backend report in time").unwrap()
    }

    #[tokio::test]
    async fn backend_receives_proxy_header_then_the_original_bytes() {
        let hello = client_hello("Shop.Example.com.");
        let (report, mut seen) = mpsc::unbounded_channel();
        let backend = fake_backend(0, hello.len(), report).await;
        let edge = start_tls(routes_to("shop.example.com", &[backend]), Limits::default(), 16).await;

        let (mut client, client_addr) = open(edge, &hello).await;
        let got = next(&mut seen).await;
        assert_eq!(got.header, proxy_v2_header(client_addr, edge));
        assert_eq!(got.header.len(), 28);
        assert_eq!(got.header[13], 0x11);
        assert_eq!(got.hello, hello);

        // After the hello, bytes flow both ways untouched.
        for message in [&b"first flight"[..], &[0u8, 255, 22, 3, 3][..], &vec![7u8; 100_000][..]] {
            client.write_all(message).await.unwrap();
            let mut back = vec![0u8; message.len()];
            timeout(TEST_TIMEOUT, client.read_exact(&mut back)).await.expect("echo in time").unwrap();
            assert_eq!(back, message);
        }

        // Closing our side closes the backend's, which closes ours.
        client.shutdown().await.unwrap();
        let mut rest = Vec::new();
        timeout(TEST_TIMEOUT, client.read_to_end(&mut rest)).await.expect("closed in time").unwrap();
        assert!(rest.is_empty());
    }

    #[tokio::test]
    async fn hello_arriving_in_pieces_and_records_is_passed_on_whole() {
        let hello = in_records(&hello_message(Some("shop.example.com"), true, true), &[50, 120]);
        let (report, mut seen) = mpsc::unbounded_channel();
        let backend = fake_backend(0, hello.len(), report).await;
        let edge = start_tls(routes_to("shop.example.com", &[backend]), Limits::default(), 16).await;

        let mut client = TcpStream::connect(edge).await.unwrap();
        for piece in hello.chunks(37) {
            client.write_all(piece).await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let got = next(&mut seen).await;
        assert_eq!(got.hello, hello);
        let mut echoed = vec![0u8; hello.len()];
        timeout(TEST_TIMEOUT, client.read_exact(&mut echoed)).await.expect("echo in time").unwrap();
        assert_eq!(echoed, hello);
    }

    #[tokio::test]
    async fn round_robin_alternates_between_two_backends() {
        let hello = client_hello("shop.example.com");
        let (report, mut seen) = mpsc::unbounded_channel();
        let first = fake_backend(1, hello.len(), report.clone()).await;
        let second = fake_backend(2, hello.len(), report).await;
        let edge = start_tls(routes_to("shop.example.com", &[first, second]), Limits::default(), 16).await;

        let mut order = Vec::new();
        for _ in 0..6 {
            let _connection = open(edge, &hello).await;
            order.push(next(&mut seen).await.backend);
        }
        assert_eq!(order, [1, 2, 1, 2, 1, 2]);
    }

    #[tokio::test]
    async fn dead_backend_is_skipped() {
        let hello = client_hello("shop.example.com");
        let (report, mut seen) = mpsc::unbounded_channel();
        let dead = dead_backend().await;
        let live = fake_backend(7, hello.len(), report).await;
        let edge = start_tls(routes_to("shop.example.com", &[dead, live]), quick(), 16).await;

        // Whichever backend the turn falls on, the connection ends up on the live one.
        for _ in 0..4 {
            let _connection = open(edge, &hello).await;
            assert_eq!(next(&mut seen).await.backend, 7);
        }
    }

    #[tokio::test]
    async fn no_reachable_backend_closes_without_a_word() {
        let dead = [dead_backend().await, dead_backend().await];
        let edge = start_tls(routes_to("shop.example.com", &dead), quick(), 16).await;
        assert!(send_and_drain(edge, &client_hello("shop.example.com")).await.is_empty());

        let edge = start_tls(routes_to("shop.example.com", &[]), quick(), 16).await;
        assert!(send_and_drain(edge, &client_hello("shop.example.com")).await.is_empty());
    }

    #[tokio::test]
    async fn unknown_name_gets_the_alert() {
        let (report, mut seen) = mpsc::unbounded_channel();
        let backend = fake_backend(0, 0, report).await;
        let edge = start_tls(routes_to("shop.example.com", &[backend]), quick(), 16).await;

        let reply = send_and_drain(edge, &client_hello("other.example.com")).await;
        assert_eq!(reply, [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x70]);
        // A name that merely ends with a known one is still unknown.
        let reply = send_and_drain(edge, &client_hello("evil.shop.example.com")).await;
        assert_eq!(reply, UNRECOGNIZED_NAME);
        assert!(seen.try_recv().is_err(), "nothing may reach a backend");
    }

    #[tokio::test]
    async fn missing_name_and_garbage_get_the_alert() {
        let edge = start_tls(routes_to("shop.example.com", &[]), quick(), 16).await;
        let no_name = in_records(&hello_message(None, true, true), &[]);
        assert_eq!(send_and_drain(edge, &no_name).await, UNRECOGNIZED_NAME);
        assert_eq!(send_and_drain(edge, b"GET / HTTP/1.1\r\n\r\n").await, UNRECOGNIZED_NAME);
    }

    #[tokio::test]
    async fn oversized_hello_gets_the_alert() {
        let edge = start_tls(routes_to("shop.example.com", &[]), Limits::default(), 16).await;
        // Well-formed records that never finish a handshake message of the
        // largest size the parser accepts.
        let mut flood = Vec::new();
        for i in 0..5 {
            flood.extend_from_slice(&[22, 3, 3, 0x10, 0x00]);
            let mut payload = vec![0u8; 4096];
            if i == 0 {
                payload[..4].copy_from_slice(&[1, 0x00, 0x40, 0x00]);
            }
            flood.extend_from_slice(&payload);
        }
        let mut client = TcpStream::connect(edge).await.unwrap();
        // The edge may close before taking all of it, so a failed write is fine.
        let _ = client.write_all(&flood[..MAX_HELLO]).await;
        let mut reply = Vec::new();
        let _ = timeout(TEST_TIMEOUT, client.read_to_end(&mut reply)).await.expect("closed in time");
        assert_eq!(reply, UNRECOGNIZED_NAME);
    }

    #[tokio::test]
    async fn silent_client_is_dropped_and_blocks_nobody() {
        let hello = client_hello("shop.example.com");
        let (report, mut seen) = mpsc::unbounded_channel();
        let backend = fake_backend(0, hello.len(), report).await;
        let edge = start_tls(routes_to("shop.example.com", &[backend]), quick(), 16).await;

        let mut silent = TcpStream::connect(edge).await.unwrap();
        let mut stalled = TcpStream::connect(edge).await.unwrap();
        stalled.write_all(&hello[..20]).await.unwrap();

        // Others are served while those two sit there.
        let _connection = open(edge, &hello).await;
        next(&mut seen).await;

        // And both are closed, without an alert, once their time is up.
        for idle in [&mut silent, &mut stalled] {
            let mut reply = Vec::new();
            timeout(TEST_TIMEOUT, idle.read_to_end(&mut reply)).await.expect("closed in time").unwrap();
            assert!(reply.is_empty());
        }
    }

    #[tokio::test]
    async fn connection_limit_makes_the_next_client_wait() {
        let hello = client_hello("shop.example.com");
        let (report, mut seen) = mpsc::unbounded_channel();
        let backend = fake_backend(0, hello.len(), report).await;
        let edge = start_tls(routes_to("shop.example.com", &[backend]), Limits::default(), 1).await;

        let (first, _) = open(edge, &hello).await;
        next(&mut seen).await;

        let mut second = TcpStream::connect(edge).await.unwrap();
        second.write_all(&hello).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(seen.try_recv().is_err(), "the second connection must wait for a slot");

        drop(first);
        next(&mut seen).await;
    }

    #[tokio::test]
    async fn http_listener_answers_and_closes() {
        let edge = start_http(routes_to("shop.example.com", &[])).await;

        let reply = send_and_drain(edge, b"GET /.well-known/acme-challenge/tok HTTP/1.1\r\nHost: x\r\n\r\n").await;
        let reply = String::from_utf8(reply).unwrap();
        assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");
        assert!(reply.ends_with("\r\n\r\ntok.key"), "{reply}");

        let reply = send_and_drain(edge, b"GET /a?b=c HTTP/1.1\r\nHost: SHOP.example.com:80\r\n\r\n").await;
        let reply = String::from_utf8(reply).unwrap();
        assert!(reply.starts_with("HTTP/1.1 308 Permanent Redirect\r\n"), "{reply}");
        assert!(reply.contains("\r\nLocation: https://shop.example.com/a?b=c\r\n"), "{reply}");

        let reply = send_and_drain(edge, b"GET / HTTP/1.1\r\nHost: nope.example\r\n\r\n").await;
        assert!(reply.starts_with(b"HTTP/1.1 404 Not Found\r\n"));

        let reply = send_and_drain(edge, b"nonsense\r\n\r\n").await;
        assert!(reply.starts_with(b"HTTP/1.1 400 Bad Request\r\n"));
    }

    #[tokio::test]
    async fn http_request_in_pieces_is_answered_and_a_stalled_one_is_dropped() {
        let edge = start_http(routes_to("shop.example.com", &[])).await;

        let mut client = TcpStream::connect(edge).await.unwrap();
        for piece in b"GET / HTTP/1.1\r\nHost: shop.example.com\r\n\r\n".chunks(9) {
            client.write_all(piece).await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let mut reply = Vec::new();
        timeout(TEST_TIMEOUT, client.read_to_end(&mut reply)).await.expect("closed in time").unwrap();
        assert!(reply.starts_with(b"HTTP/1.1 308 "));

        assert!(send_and_drain(edge, b"GET / HTTP/1.1\r\nHost: shop").await.is_empty());
    }

    #[tokio::test]
    async fn oversized_http_head_is_a_bad_request() {
        let edge = start_http(routes_to("shop.example.com", &[])).await;
        let mut request = b"GET / HTTP/1.1\r\nX-Padding: ".to_vec();
        request.resize(http::MAX_HEAD, b'a');
        let reply = send_and_drain(edge, &request).await;
        assert!(reply.starts_with(b"HTTP/1.1 400 Bad Request\r\n"));
    }

    #[tokio::test]
    async fn wildcard_ipv6_listener_also_takes_ipv4() {
        let listener = match bind("[::]:0".parse().unwrap()) {
            Ok(listener) => listener,
            Err(e) => {
                eprintln!("skipping: this machine has no IPv6: {e:#}");
                return;
            }
        };
        let port = listener.local_addr().unwrap().port();
        let hello = client_hello("shop.example.com");
        let (report, mut seen) = mpsc::unbounded_channel();
        let backend = fake_backend(0, hello.len(), report).await;
        tokio::spawn(serve_tls(listener, routes_to("shop.example.com", &[backend]), Limits::default(), 16));

        let edge: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let (_client, client_addr) = open(edge, &hello).await;
        // The edge saw IPv4-mapped addresses and still describes the client as IPv4.
        assert_eq!(next(&mut seen).await.header, proxy_v2_header(client_addr, edge));
    }

    #[tokio::test]
    async fn graceful_drain_keeps_active_connections_alive_while_stopping_accept() {
        // Simple echo backend that skips the PROXYv2 header + ClientHello and echoes subsequent bytes.
        let hello = client_hello("shop.example.com");
        let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = backend_listener.local_addr().unwrap();
        let hello_len = hello.len();
        tokio::spawn(async move {
            let (mut sock, _) = backend_listener.accept().await.unwrap();
            let mut skip = vec![0u8; 28 + hello_len]; // 16B PROXYv2 + 12B IPv4 addrs + hello
            sock.read_exact(&mut skip).await.unwrap();
            let mut buf = [0u8; 64];
            loop {
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                sock.write_all(&buf[..n]).await.unwrap();
            }
        });

        let listener = bind_reuseport("127.0.0.1:0".parse().unwrap()).unwrap();
        let edge = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let active = Arc::new(ActiveConns::default());
        let accept_task = tokio::spawn(serve_tls_drainable(
            listener,
            routes_to("shop.example.com", &[backend]),
            Limits::default(),
            Arc::new(Semaphore::new(16)),
            Arc::new(PerIp::default()),
            None,
            shutdown_rx,
            active.clone(),
        ));

        // Open an active connection and verify it is tracked.
        let mut client = TcpStream::connect(edge).await.unwrap();
        client.write_all(&hello).await.unwrap();
        client.write_all(b"before-drain").await.unwrap();
        let mut echo = [0u8; 12];
        timeout(TEST_TIMEOUT, client.read_exact(&mut echo)).await.unwrap().unwrap();
        assert_eq!(&echo, b"before-drain");
        assert_eq!(active.count(), 1);

        // Trigger shutdown: listener task exits and drops socket, while active connection stays alive!
        shutdown_tx.send(true).unwrap();
        timeout(TEST_TIMEOUT, accept_task).await.unwrap().unwrap();
        assert_eq!(active.count(), 1);

        // Data continues flowing on the draining connection.
        client.write_all(b"during-drain").await.unwrap();
        timeout(TEST_TIMEOUT, client.read_exact(&mut echo)).await.unwrap().unwrap();
        assert_eq!(&echo, b"during-drain");

        // Closing the client completes the drain immediately.
        drop(client);
        timeout(TEST_TIMEOUT, active.wait_zero()).await.unwrap();
        assert_eq!(active.count(), 0);
    }

    #[tokio::test]
    async fn reuseport_zero_downtime_handoff_serves_new_connections_without_drop() {
        let listener_a = bind_reuseport("127.0.0.1:0".parse().unwrap()).unwrap();
        let edge = listener_a.local_addr().unwrap();
        let routes = routes_to("shop.example.com", &[]);
        let (shutdown_a_tx, shutdown_a_rx) = watch::channel(false);
        let active_a = Arc::new(ActiveConns::default());
        let task_a = tokio::spawn(serve_http_drainable(
            listener_a,
            routes.clone(),
            Limits::default(),
            Arc::new(Semaphore::new(32)),
            Arc::new(PerIp::default()),
            shutdown_a_rx,
            active_a.clone(),
        ));

        // First request served by Instance A.
        let reply = send_and_drain(edge, b"GET /a HTTP/1.1\r\nHost: shop.example.com\r\n\r\n").await;
        assert!(reply.starts_with(b"HTTP/1.1 308 "));

        // Bring up replacement Instance B on the exact same SO_REUSEPORT address.
        let listener_b = bind_reuseport(edge).unwrap();
        let (shutdown_b_tx, shutdown_b_rx) = watch::channel(false);
        let active_b = Arc::new(ActiveConns::default());
        let task_b = tokio::spawn(serve_http_drainable(
            listener_b,
            routes.clone(),
            Limits::default(),
            Arc::new(Semaphore::new(32)),
            Arc::new(PerIp::default()),
            shutdown_b_rx,
            active_b.clone(),
        ));

        // Hand off: stop Instance A from accepting while Instance B is live.
        shutdown_a_tx.send(true).unwrap();
        timeout(TEST_TIMEOUT, task_a).await.unwrap().unwrap();
        timeout(TEST_TIMEOUT, active_a.wait_zero()).await.unwrap();

        // Every subsequent connection succeeds on Instance B with zero refused connections.
        for i in 0..10 {
            let req = format!("GET /req-{i} HTTP/1.1\r\nHost: shop.example.com\r\n\r\n");
            let reply = send_and_drain(edge, req.as_bytes()).await;
            assert!(reply.starts_with(b"HTTP/1.1 308 "), "request {i} failed after handoff");
        }

        shutdown_b_tx.send(true).unwrap();
        timeout(TEST_TIMEOUT, task_b).await.unwrap().unwrap();
    }
}
