//! What the supervisor can tell about a pod without looking inside it: the
//! traffic that passes through its listeners, and what the kernel accounts to
//! its container.
//!
//! Every connection to and from the application goes through this process, so
//! counting is free: the bytes are counted where they are copied.
//!
//! The public listener speaks HTTP, so for it there is more: requests by the
//! class of their status, and how long the application took to answer, in the
//! buckets Prometheus histograms use. Rate, errors and duration, as a service
//! mesh would report them, without anything in the image.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The connections of one kind: to one dependency, from other services, or from the public.
#[derive(Default)]
pub struct Flow {
    open: AtomicU64,
    opened: AtomicU64,
    failed: AtomicU64,
    /// Bytes the application sent.
    from_app: AtomicU64,
    /// Bytes delivered to the application.
    to_app: AtomicU64,
}

impl Flow {
    /// Counts a connection that could not be carried.
    pub fn fail(&self) {
        self.failed.fetch_add(1, Ordering::Relaxed);
    }
}

/// The application's end of one connection. Counts the connection while it
/// exists and the bytes that pass in each direction.
pub struct Counted<T> {
    inner: T,
    flow: Arc<Flow>,
}

impl<T> Counted<T> {
    pub fn new(inner: T, flow: &Arc<Flow>) -> Self {
        flow.open.fetch_add(1, Ordering::Relaxed);
        flow.opened.fetch_add(1, Ordering::Relaxed);
        Self { inner, flow: flow.clone() }
    }
}

impl<T> Drop for Counted<T> {
    fn drop(&mut self) {
        self.flow.open.fetch_sub(1, Ordering::Relaxed);
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Counted<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            self.flow.from_app.fetch_add((buf.filled().len() - before) as u64, Ordering::Relaxed);
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Counted<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = &result {
            self.flow.to_app.fetch_add(*n as u64, Ordering::Relaxed);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Upper bounds of the latency buckets, in milliseconds; the last bucket is everything above.
pub const LATENCY_BUCKETS_MS: [u64; 12] = [5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000];

/// HTTP requests answered by the application, or on its behalf.
#[derive(Default)]
pub struct Http {
    /// By status class: 1xx, 2xx, 3xx, 4xx, 5xx.
    classes: [AtomicU64; 5],
    /// How many answers came within each bound of [`LATENCY_BUCKETS_MS`], not cumulative; one more for slower.
    buckets: [AtomicU64; LATENCY_BUCKETS_MS.len() + 1],
    /// Sum of all durations, in microseconds.
    micros: AtomicU64,
}

impl Http {
    /// Counts one answer with `status`, given `took` after the request arrived.
    pub fn record(&self, status: u16, took: std::time::Duration) {
        let class = (status / 100).clamp(1, 5) as usize - 1;
        self.classes[class].fetch_add(1, Ordering::Relaxed);
        let ms = took.as_millis() as u64;
        let slot = LATENCY_BUCKETS_MS.iter().position(|bound| ms <= *bound).unwrap_or(LATENCY_BUCKETS_MS.len());
        self.buckets[slot].fetch_add(1, Ordering::Relaxed);
        self.micros.fetch_add(took.as_micros() as u64, Ordering::Relaxed);
    }

    fn read(&self) -> HttpReport {
        let classes: Vec<u64> = self.classes.iter().map(|c| c.load(Ordering::Relaxed)).collect();
        let names = ["1xx", "2xx", "3xx", "4xx", "5xx"];
        HttpReport {
            requests: classes.iter().sum(),
            by_class: names.iter().zip(&classes).map(|(n, c)| (n.to_string(), *c)).collect(),
            latency_buckets: self.buckets.iter().map(|b| b.load(Ordering::Relaxed)).collect(),
            latency_sum_ms: self.micros.load(Ordering::Relaxed) as f64 / 1000.0,
            ..Default::default()
        }
    }
}

/// HTTP as reported: totals since the supervisor started, and over the last interval.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HttpReport {
    pub requests: u64,
    /// Requests by status class, `"2xx"` and so on.
    pub by_class: BTreeMap<String, u64>,
    /// Answers per bucket of [`LATENCY_BUCKETS_MS`], not cumulative, the last for slower ones.
    pub latency_buckets: Vec<u64>,
    pub latency_sum_ms: f64,
    /// Requests per second over the last interval.
    pub requests_per_sec: f64,
    /// Share of the requests of the last interval answered with 5xx.
    pub error_ratio: f64,
    /// The 95th percentile of the last interval, as the buckets allow: the bound of the bucket it falls in.
    pub p95_ms: Option<f64>,
}

/// The bound of the bucket that holds the `q` quantile of `counts`, or `None` without requests.
pub fn quantile_ms(counts: &[u64], q: f64) -> Option<f64> {
    let total: u64 = counts.iter().sum();
    if total == 0 {
        return None;
    }
    let wanted = (total as f64 * q).ceil().max(1.0) as u64;
    let mut seen = 0;
    for (i, c) in counts.iter().enumerate() {
        seen += c;
        if seen >= wanted {
            // Slower than every bound reads as the last one: JSON has no infinity.
            return Some(LATENCY_BUCKETS_MS[i.min(LATENCY_BUCKETS_MS.len() - 1)] as f64);
        }
    }
    None
}

fn http_with_rates(mut now: HttpReport, before: Option<&HttpReport>, secs: f64) -> HttpReport {
    let Some(before) = before.filter(|_| secs > 0.0) else {
        now.p95_ms = quantile_ms(&now.latency_buckets, 0.95);
        let errors = now.by_class.get("5xx").copied().unwrap_or(0);
        now.error_ratio = if now.requests > 0 { errors as f64 / now.requests as f64 } else { 0.0 };
        return now;
    };
    let requests = now.requests.saturating_sub(before.requests);
    now.requests_per_sec = requests as f64 / secs;
    let errors = now.by_class.get("5xx").copied().unwrap_or(0).saturating_sub(before.by_class.get("5xx").copied().unwrap_or(0));
    now.error_ratio = if requests > 0 { errors as f64 / requests as f64 } else { 0.0 };
    let interval: Vec<u64> = now
        .latency_buckets
        .iter()
        .enumerate()
        .map(|(i, c)| c.saturating_sub(before.latency_buckets.get(i).copied().unwrap_or(0)))
        .collect();
    now.p95_ms = quantile_ms(&interval, 0.95);
    now
}

/// All of a pod's traffic, by where it comes from and where it goes.
#[derive(Default)]
pub struct Traffic {
    /// From other services of the project.
    pub inbound: Arc<Flow>,
    /// From the internet, through the edge.
    pub public: Arc<Flow>,
    /// The requests among the public connections.
    pub http: Arc<Http>,
    /// To each dependency, by name.
    pub uses: BTreeMap<String, Arc<Flow>>,
}

impl Traffic {
    pub fn for_dependencies<'a>(names: impl Iterator<Item = &'a str>) -> Self {
        Self {
            uses: names.map(|n| (n.to_string(), Arc::default())).collect(),
            ..Default::default()
        }
    }
}

/// One kind of connections as reported: what is open now, totals since the
/// supervisor started, and the rate over the last interval.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FlowReport {
    pub open: u64,
    pub opened: u64,
    pub failed: u64,
    pub bytes_from_app: u64,
    pub bytes_to_app: u64,
    /// Bytes per second the application sent, over the last interval.
    pub from_app_bps: f64,
    pub to_app_bps: f64,
    /// New connections per second, over the last interval.
    pub opened_per_sec: f64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TrafficReport {
    pub inbound: FlowReport,
    pub public: FlowReport,
    /// Absent until the public listener has answered a request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpReport>,
    pub uses: BTreeMap<String, FlowReport>,
}

/// What the kernel accounts to the pod's container.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Usage {
    /// vCPU in use over the last interval: 1.0 is one hardware thread kept busy.
    pub cpu: f64,
    /// Share of the last interval the container was held back at its CPU ceiling.
    pub cpu_throttled: f64,
    pub memory_mb: f64,
    /// The most memory it has used since it started; absent on kernels that do not record it.
    pub memory_peak_mb: Option<f64>,
}

/// Turns counters into reports with rates, remembering the previous reading.
pub struct Sampler {
    traffic: Arc<Traffic>,
    last: Option<(Instant, TrafficReport)>,
    cgroup: Option<PathBuf>,
    last_cpu: Option<(Instant, u64, u64)>,
}

fn read_flow(flow: &Flow) -> FlowReport {
    FlowReport {
        open: flow.open.load(Ordering::Relaxed),
        opened: flow.opened.load(Ordering::Relaxed),
        failed: flow.failed.load(Ordering::Relaxed),
        bytes_from_app: flow.from_app.load(Ordering::Relaxed),
        bytes_to_app: flow.to_app.load(Ordering::Relaxed),
        ..Default::default()
    }
}

fn with_rates(mut now: FlowReport, before: Option<&FlowReport>, secs: f64) -> FlowReport {
    if let Some(before) = before.filter(|_| secs > 0.0) {
        let rate = |a: u64, b: u64| a.saturating_sub(b) as f64 / secs;
        now.from_app_bps = rate(now.bytes_from_app, before.bytes_from_app);
        now.to_app_bps = rate(now.bytes_to_app, before.bytes_to_app);
        now.opened_per_sec = rate(now.opened, before.opened);
    }
    now
}

/// A value from a cgroup file of `key value` lines, such as `cpu.stat`.
fn keyed(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|line| line.strip_prefix(key)?.trim().parse().ok())
}

impl Sampler {
    pub fn new(traffic: Arc<Traffic>) -> Self {
        Self {
            traffic,
            last: None,
            cgroup: None,
            last_cpu: None,
        }
    }

    /// The container has (re)started: its cgroup is a new one.
    pub fn container_started(&mut self, cgroup: Option<PathBuf>) {
        self.cgroup = cgroup;
        self.last_cpu = None;
    }

    pub fn has_cgroup(&self) -> bool {
        self.cgroup.is_some()
    }

    pub fn traffic(&mut self) -> TrafficReport {
        let now = Instant::now();
        let (secs, before) = match &self.last {
            Some((at, report)) => (now.duration_since(*at).as_secs_f64(), Some(report)),
            None => (0.0, None),
        };
        let report = TrafficReport {
            inbound: with_rates(read_flow(&self.traffic.inbound), before.map(|b| &b.inbound), secs),
            public: with_rates(read_flow(&self.traffic.public), before.map(|b| &b.public), secs),
            http: Some(self.traffic.http.read())
                .filter(|h| h.requests > 0)
                .map(|h| http_with_rates(h, before.and_then(|b| b.http.as_ref()), secs)),
            uses: self
                .traffic
                .uses
                .iter()
                .map(|(name, flow)| (name.clone(), with_rates(read_flow(flow), before.and_then(|b| b.uses.get(name)), secs)))
                .collect(),
        };
        self.last = Some((now, report.clone()));
        report
    }

    /// Reads the container's cgroup. `None` until the cgroup is known, or when it is gone.
    pub fn usage(&mut self) -> Option<Usage> {
        let dir = self.cgroup.as_deref()?;
        let usage = read_usage(dir, self.last_cpu)?;
        self.last_cpu = Some(usage.1);
        Some(usage.0)
    }
}

fn read_usage(dir: &Path, last: Option<(Instant, u64, u64)>) -> Option<(Usage, (Instant, u64, u64))> {
    let cpu_stat = std::fs::read_to_string(dir.join("cpu.stat")).ok()?;
    let used = keyed(&cpu_stat, "usage_usec")?;
    let throttled = keyed(&cpu_stat, "throttled_usec").unwrap_or(0);
    let number = |file: &str| -> Option<f64> {
        std::fs::read_to_string(dir.join(file)).ok()?.trim().parse::<f64>().ok()
    };
    const MB: f64 = 1024.0 * 1024.0;
    let now = Instant::now();
    let (cpu, cpu_throttled) = match last {
        Some((at, used_before, throttled_before)) => {
            let micros = now.duration_since(at).as_secs_f64() * 1e6;
            if micros > 0.0 {
                (
                    used.saturating_sub(used_before) as f64 / micros,
                    (throttled.saturating_sub(throttled_before) as f64 / micros).min(1.0),
                )
            } else {
                (0.0, 0.0)
            }
        }
        None => (0.0, 0.0),
    };
    let usage = Usage {
        cpu,
        cpu_throttled,
        memory_mb: number("memory.current")? / MB,
        memory_peak_mb: number("memory.peak").map(|bytes| bytes / MB),
    };
    Some((usage, (now, used, throttled)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn counts_connections_and_bytes_in_both_directions() {
        let traffic = Arc::new(Traffic::for_dependencies(["api", "main"].into_iter()));
        let mut sampler = Sampler::new(traffic.clone());
        assert_eq!(sampler.traffic().uses.keys().collect::<Vec<_>>(), ["api", "main"]);

        let (app, mut far) = tokio::io::duplex(1024);
        let mut counted = Counted::new(app, &traffic.uses["api"]);
        far.write_all(b"request!").await.unwrap();
        let mut buf = [0u8; 8];
        counted.read_exact(&mut buf).await.unwrap();
        counted.write_all(b"ok").await.unwrap();
        traffic.uses["api"].fail();

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let report = sampler.traffic();
        let api = &report.uses["api"];
        assert_eq!((api.open, api.opened, api.failed), (1, 1, 1));
        assert_eq!((api.bytes_from_app, api.bytes_to_app), (8, 2));
        assert!(api.from_app_bps > 0.0 && api.opened_per_sec > 0.0, "rates cover the time since the last reading");
        assert_eq!(report.uses["main"], FlowReport::default());

        drop(counted);
        let after = sampler.traffic();
        assert_eq!(after.uses["api"].open, 0, "a connection that ended is no longer open");
        assert_eq!(after.uses["api"].from_app_bps, 0.0, "and a quiet interval has no rate");
    }

    #[test]
    fn requests_are_counted_by_status_and_duration() {
        use std::time::Duration;
        let traffic = Arc::new(Traffic::default());
        let mut sampler = Sampler::new(traffic.clone());
        assert!(sampler.traffic().http.is_none(), "nothing to say before the first request");
        for _ in 0..18 {
            traffic.http.record(200, Duration::from_millis(3));
        }
        traffic.http.record(404, Duration::from_millis(40));
        traffic.http.record(502, Duration::from_millis(700));
        let first = sampler.traffic().http.unwrap();
        assert_eq!(first.requests, 20);
        assert_eq!((first.by_class["2xx"], first.by_class["4xx"], first.by_class["5xx"]), (18, 1, 1));
        assert_eq!(first.latency_buckets[0], 18);
        assert_eq!(first.latency_buckets.len(), LATENCY_BUCKETS_MS.len() + 1);
        assert!((first.error_ratio - 0.05).abs() < 1e-9);
        assert_eq!(first.p95_ms, Some(50.0), "the 19th of 20 answers took 40 ms");

        std::thread::sleep(Duration::from_millis(20));
        traffic.http.record(500, Duration::from_secs(60));
        let second = sampler.traffic().http.unwrap();
        assert_eq!(second.error_ratio, 1.0, "the interval holds one request, and it failed");
        assert_eq!(second.p95_ms, Some(30000.0), "slower than the last bound reads as the last bound");
        assert!(second.requests_per_sec > 0.0);
    }

    #[test]
    fn a_quantile_is_the_bound_of_its_bucket() {
        let mut counts = vec![0u64; LATENCY_BUCKETS_MS.len() + 1];
        assert_eq!(quantile_ms(&counts, 0.95), None);
        counts[2] = 90; // up to 25 ms
        counts[5] = 10; // up to 250 ms
        assert_eq!(quantile_ms(&counts, 0.5), Some(25.0));
        assert_eq!(quantile_ms(&counts, 0.95), Some(250.0));
    }

    #[test]
    fn reads_what_the_kernel_accounts_to_a_container() {
        let dir = std::env::temp_dir().join(format!("fyrtal-cgroup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cpu.stat"), "usage_usec 4000000\nuser_usec 1\nnr_throttled 3\nthrottled_usec 500000\n").unwrap();
        std::fs::write(dir.join("memory.current"), "104857600\n").unwrap();

        let (first, reading) = read_usage(&dir, None).unwrap();
        assert_eq!(first.memory_mb, 100.0);
        assert_eq!(first.memory_peak_mb, None, "an older kernel has no such file");
        assert_eq!(first.cpu, 0.0, "no rate without an earlier reading");

        // Two seconds earlier it had used one second less of CPU: half a vCPU in use.
        let earlier = (reading.0 - std::time::Duration::from_secs(2), 3_000_000, 300_000);
        std::fs::write(dir.join("memory.peak"), "209715200\n").unwrap();
        let (second, _) = read_usage(&dir, Some(earlier)).unwrap();
        assert!((second.cpu - 0.5).abs() < 0.05, "{}", second.cpu);
        assert!((second.cpu_throttled - 0.1).abs() < 0.02, "{}", second.cpu_throttled);
        assert_eq!(second.memory_peak_mb, Some(200.0));

        std::fs::remove_dir_all(&dir).unwrap();
        assert!(read_usage(&dir, None).is_none(), "a container that is gone has no usage");
    }
}
