//! What the edge counts about its own work, and the file it says it in.
//!
//! The edge keeps no keys and answers nobody but the clients it routes, so it
//! has no page of its own to ask. It writes what it has counted to a file next
//! to its routes file every few seconds; the host's agent reads that file and
//! passes it on with its own report.
//!
//! Counters only grow while the process lives and start again at zero with a
//! new one. The file also says how fast each grew since it was last written,
//! so a reader need not keep two of them to know the load.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

/// How often the file is written.
pub const WRITE_EVERY: Duration = Duration::from_secs(5);

macro_rules! counters {
    ($($(#[$doc:meta])* $name:ident),* $(,)?) => {
        /// Everything the edge counts. Open connections go up and down; the rest only up.
        pub struct Stats { $($(#[$doc])* pub $name: AtomicU64),* }
        /// The counters as they stood at one moment.
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct Snapshot { $(pub $name: u64),* }
        impl Stats {
            pub const fn new() -> Self { Self { $($name: AtomicU64::new(0)),* } }
            pub fn snapshot(&self) -> Snapshot { Snapshot { $($name: self.$name.load(Ordering::Relaxed)),* } }
        }
    };
}

counters! {
    /// Connections to the TLS port that are open now.
    tls_open,
    /// Connections the TLS port has taken.
    tls_accepted,
    /// Of those, the ones passed on to a pod.
    tls_proxied,
    /// Times every slot was taken, so the next connection had to wait in the backlog.
    tls_limit_waits,
    /// Turned away because their address already had as many as one address may.
    tls_refused_per_ip,
    /// Turned away because their greeting named no server.
    tls_no_name,
    /// Turned away because nothing is served under the name they asked for.
    tls_unknown_host,
    /// Gone, or too slow, before their greeting had arrived.
    tls_hello_failed,
    /// Dropped because no pod serving the name took the connection.
    tls_backend_failed,
    /// Connections to the plain HTTP port that are open now.
    http_open,
    /// Connections the plain HTTP port has taken.
    http_accepted,
    http_limit_waits,
    http_refused_per_ip,
    /// Bytes passed from clients to pods, and from pods to clients, over TCP.
    bytes_in,
    bytes_out,
    /// QUIC datagrams received from clients.
    quic_in,
    /// Of those, the ones passed on to a pod.
    quic_forwarded,
    /// First datagrams of a connection dropped because their address sent too many.
    quic_rate_limited,
    /// QUIC datagrams passed from pods back to clients.
    quic_out,
    quic_bytes_in,
    quic_bytes_out,
}

impl Default for Stats {
    fn default() -> Self {
        Self::new()
    }
}

/// The one set of counters of this process.
pub static STATS: Stats = Stats::new();

pub fn add(counter: &AtomicU64, n: u64) {
    counter.fetch_add(n, Ordering::Relaxed);
}

/// Counts a connection as open for as long as this is held.
pub struct Open(&'static AtomicU64);

impl Open {
    pub fn new(gauge: &'static AtomicU64) -> Self {
        gauge.fetch_add(1, Ordering::Relaxed);
        Self(gauge)
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// What does not change while the process runs, or is not a counter.
#[derive(Clone, Copy, Debug)]
pub struct About {
    pub started_at: u64,
    pub max_connections: usize,
    pub workers: usize,
    pub http3: bool,
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The report as it is written: the counters now, and how fast the ones that
/// say how busy the edge is grew over the `secs` since `before`.
pub fn report(about: About, routes: usize, now: &Snapshot, before: &Snapshot, secs: f64, at: u64) -> Value {
    let per_sec = |now: u64, before: u64| -> f64 {
        if secs <= 0.0 {
            return 0.0;
        }
        ((now.saturating_sub(before)) as f64 / secs * 10.0).round() / 10.0
    };
    json!({
        "at": at,
        "started_at": about.started_at,
        "max_connections": about.max_connections,
        "workers": about.workers,
        "http3": about.http3,
        "routes": routes,
        "tls": {
            "open": now.tls_open, "accepted": now.tls_accepted, "proxied": now.tls_proxied,
            "limit_waits": now.tls_limit_waits, "refused_per_ip": now.tls_refused_per_ip,
            "no_name": now.tls_no_name, "unknown_host": now.tls_unknown_host,
            "hello_failed": now.tls_hello_failed, "backend_failed": now.tls_backend_failed,
        },
        "http": {
            "open": now.http_open, "accepted": now.http_accepted,
            "limit_waits": now.http_limit_waits, "refused_per_ip": now.http_refused_per_ip,
        },
        "bytes_in": now.bytes_in,
        "bytes_out": now.bytes_out,
        "quic": {
            "in": now.quic_in, "forwarded": now.quic_forwarded, "rate_limited": now.quic_rate_limited,
            "out": now.quic_out, "bytes_in": now.quic_bytes_in, "bytes_out": now.quic_bytes_out,
        },
        "per_second": {
            "connections": per_sec(now.tls_accepted + now.http_accepted, before.tls_accepted + before.http_accepted),
            "bytes_in": per_sec(now.bytes_in + now.quic_bytes_in, before.bytes_in + before.quic_bytes_in),
            "bytes_out": per_sec(now.bytes_out + now.quic_bytes_out, before.bytes_out + before.quic_bytes_out),
            "datagrams": per_sec(now.quic_in, before.quic_in),
        },
    })
}

/// Writes the report to `path` every [`WRITE_EVERY`] until `shutdown` becomes
/// `true`. The file is replaced in one step, so a reader never sees half of one,
/// and any temporary file is removed on exit. A file that cannot be written is
/// said once and tried again: counting matters less than serving.
pub async fn write_every(
    path: PathBuf,
    about: About,
    routes: crate::table::Routes,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    // Include our PID so an overlapping replacement during SIGUSR2 reload never
    // shares the same temporary file.
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(format!(".{}.tmp", std::process::id()));
    let tmp = PathBuf::from(tmp_os);
    let mut before = STATS.snapshot();
    let mut before_at = Instant::now();
    let mut complained = false;
    while !*shutdown.borrow() {
        tokio::select! {
            _ = tokio::time::sleep(WRITE_EVERY) => {}
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    break;
                }
                continue;
            }
        }
        let now = STATS.snapshot();
        let secs = before_at.elapsed().as_secs_f64();
        let text = report(about, routes.current().len(), &now, &before, secs, unix_now()).to_string();
        before = now;
        before_at = Instant::now();
        let written = match tokio::fs::write(&tmp, text).await {
            Ok(()) => tokio::fs::rename(&tmp, &path).await,
            Err(e) => Err(e),
        };
        match written {
            Ok(()) => complained = false,
            Err(e) if !complained => {
                eprintln!("fyrtal-edge: cannot write {}: {e}; its load is not reported", path.display());
                complained = true;
            }
            Err(_) => {}
        }
    }
    let _ = tokio::fs::remove_file(&tmp).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_connection_is_open_only_while_it_is_held() {
        static GAUGE: AtomicU64 = AtomicU64::new(0);
        let first = Open::new(&GAUGE);
        let second = Open::new(&GAUGE);
        assert_eq!(GAUGE.load(Ordering::Relaxed), 2);
        drop(first);
        assert_eq!(GAUGE.load(Ordering::Relaxed), 1);
        drop(second);
        assert_eq!(GAUGE.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn the_report_says_what_was_counted_and_how_fast_it_grew() {
        let stats = Stats::new();
        let before = stats.snapshot();
        add(&stats.tls_accepted, 40);
        add(&stats.http_accepted, 10);
        add(&stats.tls_open, 7);
        add(&stats.bytes_out, 5000);
        add(&stats.quic_bytes_out, 1000);
        let about = About { started_at: 1, max_connections: 20000, workers: 4, http3: true };
        let said = report(about, 3, &stats.snapshot(), &before, 5.0, 99);
        assert_eq!(said["tls"]["open"], 7);
        assert_eq!(said["tls"]["accepted"], 40);
        assert_eq!(said["max_connections"], 20000);
        assert_eq!(said["routes"], 3);
        assert_eq!(said["per_second"]["connections"], 10.0);
        assert_eq!(said["per_second"]["bytes_out"], 1200.0);
        assert_eq!(said["at"], 99);
        // A counter that went back, as after a restart, is not a negative rate.
        assert_eq!(report(about, 3, &before, &stats.snapshot(), 5.0, 99)["per_second"]["connections"], 0.0);
    }
}
