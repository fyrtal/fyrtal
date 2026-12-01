//! The lifecycle of one pod, from network setup to cleanup.

use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::signal::unix::{signal, Signal, SignalKind};
use tokio::sync::{mpsc, Notify};

use crate::logs::{note, now_ms, Log};
use crate::mesh;
use crate::net::{self, NetNames};
use crate::runtime::Runtime;
use fyrtal_spec::pod::{PodSpec, Restart};
use crate::status::{HealthState, Phase, Status};

const PROBE_MARK: &str = "FYRTAL_PROBE";
static NEXT_PROBE_ID: AtomicU64 = AtomicU64::new(1);

const BACKOFF_START: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
/// A container that ran at least this long is considered to have started properly,
/// so its next restart is not delayed further.
const BACKOFF_RESET_AFTER: Duration = Duration::from_secs(60);
/// A single log line longer than this is split.
const MAX_LINE: usize = 64 * 1024;
/// Extra time, on top of the stop grace period, before the container is removed by force.
const STOP_MARGIN: Duration = Duration::from_secs(5);
/// A container that was healthy and has been unhealthy for this long is
/// restarted: an application that hangs does not exit by itself.
const RESTART_UNHEALTHY_AFTER: Duration = Duration::from_secs(60);
/// The same for a container that has not been healthy once since it started.
/// Longer, because starting may take a while, and as long as a deploy waits.
const RESTART_NEVER_HEALTHY_AFTER: Duration = Duration::from_secs(600);

/// What reaches the supervisor on standard input.
#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Private {
    #[serde(default)]
    pub secrets: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub registry: Option<RegistryAuth>,
}

/// Credentials for the registry the pod's image comes from.
#[derive(Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryAuth {
    pub server: String,
    pub username: String,
    pub password: String,
}

pub struct Options {
    pub state_dir: PathBuf,
    /// The host's volume pool. Needed only by pods that mount volumes.
    pub volume_pool: Option<PathBuf>,
    /// Where the env file lives while the pod runs. It holds secret values, so
    /// this should be memory-backed (`/run`), never the persistent state directory.
    pub runtime_dir: PathBuf,
    /// Secret values, by name. They exist only in this process's memory and in
    /// the env file under `runtime_dir`.
    pub secrets: std::collections::BTreeMap<String, String>,
    /// Used once, to download the image.
    pub registry: Option<RegistryAuth>,
    /// Optional unprivileged user for the TLS/HTTP/mTLS proxy subprocess.
    pub proxy_user: Option<String>,
    /// Per-pod network bandwidth limit in Mbit/s (0 disables shaping).
    pub net_rate_mbit: u32,
    pub log_max_bytes: u64,
    pub log_keep: usize,
}

/// Records a supervisor event in the pod's log and on stderr.
fn event(log: &Log, msg: &str) {
    eprintln!("fyrtal-supervisor: {msg}");
    note(log, "supervisor", msg);
}

/// Writes `status.json` atomically and fires a non-blocking Unix datagram to
/// `<runtime_dir>/events.sock` whenever `(phase, health)` changes so
/// `fyrtal-agent` pushes transitions immediately instead of waiting for its
/// 3-second heartbeat timer.
struct StatusSink {
    path: PathBuf,
    events_sock: PathBuf,
    sender: Option<std::os::unix::net::UnixDatagram>,
    last_state: Option<(Phase, HealthState)>,
}

impl StatusSink {
    fn new(path: PathBuf, events_sock: PathBuf) -> Self {
        let sender = std::os::unix::net::UnixDatagram::unbound().ok().and_then(|s| {
            s.set_nonblocking(true).ok()?;
            Some(s)
        });
        Self {
            path,
            events_sock,
            sender,
            last_state: None,
        }
    }

    fn save(&mut self, status: &mut Status) {
        if let Err(e) = status.write(&self.path) {
            eprintln!("fyrtal-supervisor: cannot write {}: {e}", self.path.display());
            return;
        }
        let state = (status.phase, status.health);
        if self.last_state != Some(state) {
            self.last_state = Some(state);
            if let Some(sock) = &self.sender {
                let _ = sock.send_to(status.id.as_bytes(), &self.events_sock);
            }
        }
    }
}

/// Runs the pod until it is stopped (services) or finishes (jobs).
/// Returns the process exit code the supervisor should end with.
pub async fn run(spec: PodSpec, opts: Options, rt: Arc<dyn Runtime>) -> Result<i32> {
    let _cgroup = crate::cgroup::enter(&spec.id, crate::cgroup::Limits::for_pod(&spec));
    let pod_dir = opts.state_dir.join(&spec.id);
    std::fs::create_dir_all(&pod_dir)
        .with_context(|| format!("creating {}", pod_dir.display()))?;
    let log = Log::open(&pod_dir.join("logs"), opts.log_max_bytes, opts.log_keep)
        .context("opening the pod log")?;
    let mut sink = StatusSink::new(pod_dir.join("status.json"), opts.runtime_dir.join("events.sock"));
    let runtime_dir = opts.runtime_dir.join(&spec.id);
    let env_file = runtime_dir.join("env");
    let names = net::names(&spec.id);
    let mut status = Status::new(&spec.id, spec.network.address.to_string(), &spec.image);
    sink.save(&mut status);

    let traffic = Arc::new(crate::stats::Traffic::for_dependencies(
        spec.mesh.iter().flat_map(|m| m.uses.iter().map(|u| u.name.as_str())),
    ));
    let mut mesh_task = None;
    let mut proxy_handle: Option<Arc<tokio::sync::Mutex<Option<crate::proxy_proc::ProxyHandle>>>> = None;
    let mut proxy_reload_task = None;
    let mut control_task = None;
    let reload = Arc::new(Notify::new());
    let drain = Arc::new(crate::forward::Drain::default());
    // Register signal handlers before creating secret files or netns so early SIGTERM runs cleanup.
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    let result = async {
        // A pod that starts without one of its secrets would fail in confusing ways
        // later, or worse, run half-configured.
        if let Some(missing) = spec.secrets.iter().find(|name| !opts.secrets.contains_key(*name)) {
            anyhow::bail!("secret {missing} was not provided to the supervisor");
        }
        // Volumes are created by the agent. Starting without one would let the
        // application write its data into the container, where it is lost.
        for v in &spec.volumes {
            let pool = opts.volume_pool.as_ref().context("this pod mounts a volume, but the host has no volume pool")?;
            let dir = fyrtal_spec::pod::volume_data_dir(pool, &v.id);
            if !dir.is_dir() {
                anyhow::bail!("volume {} does not exist at {}", v.id, dir.display());
            }
        }
        create_private_dir(&runtime_dir).context("creating the runtime directory")?;
        if let Ok(listener) = crate::control::bind(&runtime_dir.join("control.sock")) {
            control_task = Some(tokio::spawn(crate::control::serve(
                listener,
                spec.id.clone(),
                names.netns.clone(),
                rt.clone(),
                reload.clone(),
            )));
        }
        let passed = write_env_file(&env_file, &spec, &opts.secrets).context("writing the env file")?;
        let mut file_mounts = write_mount_files(&runtime_dir, &spec, &opts.secrets).context("writing mounted files")?;
        if spec.tools {
            file_mounts.push((dbtool().context("mounting the database tool")?, fyrtal_spec::pod::DBTOOL_PATH.to_string()));
        }
        tokio::select! {
            res = net::setup(&names, &spec.network.address, spec.network.service_address.as_ref(), opts.net_rate_mbit) => {
                res.context("setting up the pod network")?;
            }
            _ = wait_signal(&mut sigterm, &mut sigint) => {
                event(&log, "stop requested");
                return Ok(0);
            }
        }
        event(&log, &format!("network ready: {} in {}", spec.network.address, names.netns));
        if let Some(m) = spec.mesh.clone() {
            if let Some(proxy_user) = opts.proxy_user.as_deref() {
                let listeners = mesh::bind_listeners(&m, &spec.network, &names.netns_path(), &log).await;
                let handle = crate::proxy_proc::spawn_unprivileged(
                    proxy_user,
                    m,
                    spec.network.clone(),
                    listeners,
                    &pod_dir,
                    &runtime_dir,
                    opts.log_max_bytes,
                    opts.log_keep,
                    crate::worker_threads(&spec),
                )
                .await
                .with_context(|| format!("starting unprivileged proxy as {proxy_user}"))?;
                let slot = Arc::new(tokio::sync::Mutex::new(Some(handle)));
                let slot_sig = slot.clone();
                let reload_sig = reload.clone();
                proxy_reload_task = Some(tokio::spawn(async move {
                    loop {
                        reload_sig.notified().await;
                        if let Some(h) = slot_sig.lock().await.as_ref() {
                            h.signal_reload();
                        }
                    }
                }));
                proxy_handle = Some(slot);
            } else {
                mesh_task = Some(tokio::spawn(mesh::run(
                    m,
                    spec.network.clone(),
                    names.netns_path(),
                    mesh::Paths::in_pod_dir(&pod_dir),
                    log.clone(),
                    traffic.clone(),
                    drain.clone(),
                    reload.clone(),
                )));
            }
        }
        let pull = Pull {
            traffic: traffic.clone(),
            proxy: proxy_handle.clone(),
            env_file: env_file.clone(),
            passed,
            file_mounts,
            auth: opts.registry.clone(),
            auth_file: runtime_dir.join("registry-auth.json"),
            marker: image_marker(&opts.state_dir, &spec),
        };
        supervise(&spec, &names, &pull, &rt, &log, &mut status, &mut sink, &mut sigterm, &mut sigint).await
    }
    .await;

    // Cleanup runs on every path, including errors.
    if let Some(task) = control_task {
        task.abort();
        let _ = task.await;
    }
    if let Some(task) = proxy_reload_task {
        task.abort();
        let _ = task.await;
    }
    // Tunnels are closed while the pod still has its addresses. Closed after the
    // network is gone, the other side would never hear of it and would keep
    // sending into a tunnel that leads nowhere.
    if let Some(slot) = proxy_handle {
        log.flush();
        if let Some(handle) = slot.lock().await.take() {
            handle.shutdown().await;
        }
    }
    if let Some(task) = mesh_task {
        // Make sure queued log lines reach disk before Loki drains them.
        log.flush();
        // The last lines of a pod are often the ones that say why it ended.
        drain.finish(Duration::from_secs(3)).await;
        task.abort();
        let _ = task.await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    rt.remove(&names.netns).await;
    net::teardown(&names).await;
    let _ = std::fs::remove_dir_all(&runtime_dir);

    match &result {
        Ok(code) => {
            status.phase = Phase::Exited;
            event(&log, &format!("supervisor finished with code {code}"));
        }
        Err(e) => {
            status.phase = Phase::Failed;
            status.error = Some(format!("{e:#}"));
            event(&log, &format!("supervisor failed: {e:#}"));
        }
    }
    log.flush();
    sink.save(&mut status);
    result
}

fn create_private_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(path)
}

/// Environment variable names that affect the host-side `podman` process,
/// dynamic linker, or OS runtime if injected into `podman run`'s environment.
fn is_dangerous_host_env(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    const EXACT: &[&str] = &[
        "PATH", "HOME", "USER", "LOGNAME", "SHELL", "IFS", "ENV", "BASH_ENV",
        "PROMPT_COMMAND", "TMPDIR", "TEMP", "TMP", "HOSTALIASES", "LOCALDOMAIN",
        "RES_OPTIONS", "TZDIR", "NLSPATH", "LOCPATH", "GNUPGHOME", "NOTIFY_SOCKET",
        "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
    ];
    const PREFIXES: &[&str] = &[
        "LD_", "GLIBC_", "MALLOC_", "GCONV_", "CONTAINERS_", "PODMAN_",
        "STORAGE_", "OCI_", "XDG_", "GO", "CGO_", "SSL_CERT_", "DBUS_",
        "SYSTEMD_", "LISTEN_", "KRB5", "GSS", "OPENSSL_", "GNUTLS_", "NSS_", "GPG_",
    ];
    EXACT.contains(&upper.as_str()) || PREFIXES.iter().any(|p| upper.starts_with(p))
}

/// The env file holds secret values, so only the owner may read it.
/// It carries the spec's plain variables and, of the secrets given, those the spec lists.
///
/// The file holds one variable per line, so a value with line breaks, such as
/// a private key, cannot be written there. Those are returned instead, to be
/// handed to the container through the runtime's own environment.
fn write_env_file(
    path: &Path,
    spec: &PodSpec,
    secrets: &std::collections::BTreeMap<String, String>,
) -> std::io::Result<Vec<(String, String)>> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    let mut passed = Vec::new();
    let plain = spec.env.iter().map(|(key, value)| (key, value.as_str()));
    let secret = spec.secrets.iter().map(|name| (name, secrets.get(name).map(String::as_str).unwrap_or_default()));
    for (name, value) in plain.chain(secret) {
        if value.contains('\0') {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("{name} contains a zero byte, which no environment can hold")));
        }
        if value.contains('\n') {
            if is_dangerous_host_env(name) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("{name} cannot hold a multiline value because it is reserved by the host runtime"),
                ));
            }
            passed.push((name.clone(), value.to_string()));
        } else {
            writeln!(f, "{name}={value}")?;
        }
    }
    Ok(passed)
}

/// Writes inline config files and secret files into `runtime_dir/files/` (on tmpfs)
/// so they can be bind-mounted read-only into the container without touching persistent disk.
fn write_mount_files(
    runtime_dir: &Path,
    spec: &PodSpec,
    secrets: &std::collections::BTreeMap<String, String>,
) -> Result<Vec<(PathBuf, String)>> {
    use std::io::Write;
    if spec.files.is_empty() {
        return Ok(Vec::new());
    }
    let dir = runtime_dir.join("files");
    create_private_dir(&dir)?;
    let mut mounts = Vec::with_capacity(spec.files.len());
    for (idx, file) in spec.files.iter().enumerate() {
        let bytes: &[u8] = match (&file.content, &file.secret) {
            (Some(content), None) => content.as_bytes(),
            (None, Some(secret_name)) => secrets
                .get(secret_name)
                .with_context(|| format!("secret {secret_name} for file mount {:?} was not provided", file.path))?
                .as_bytes(),
            _ => anyhow::bail!("file mount {:?} must specify content or secret", file.path),
        };
        let host_path = dir.join(format!("f{idx}"));
        // Mode 0444 inside the 0700 host runtime_dir keeps host non-root users out while
        // allowing non-root container UIDs to read the read-only bind-mounted file.
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o444)
            .open(&host_path)?;
        f.write_all(bytes)?;
        mounts.push((host_path, file.path.clone()));
    }
    Ok(mounts)
}

/// Fyrtal's database tool, installed beside this program. Pods that back a
/// database up or bring it back get it mounted read-only; their images have the
/// database's own programs but nothing that speaks to a bucket.
fn dbtool() -> Result<PathBuf> {
    let me = std::env::current_exe().context("finding this program")?;
    let tool = me.with_file_name("fyrtal-dbtool");
    if !tool.is_file() {
        anyhow::bail!("{} is not installed; it comes with the supervisor", tool.display());
    }
    Ok(tool)
}

/// Files the pod is started with.
struct Pull {
    /// Counters of the pod's connections, kept by its listeners.
    traffic: Arc<crate::stats::Traffic>,
    /// Unprivileged proxy child handle, when `--proxy-user` is enabled.
    proxy: Option<Arc<tokio::sync::Mutex<Option<crate::proxy_proc::ProxyHandle>>>>,
    /// The container's environment.
    env_file: PathBuf,
    /// The part of it that has line breaks and so cannot be in the file.
    passed: Vec<(String, String)>,
    /// Read-only config and secret files bind-mounted into the container.
    file_mounts: Vec<(PathBuf, String)>,
    auth: Option<RegistryAuth>,
    /// Where the credentials are written for the duration of the download.
    auth_file: PathBuf,
    /// Exists once this project has pulled this image on this host.
    marker: PathBuf,
}

/// The file that records that a project has pulled an image itself.
///
/// An image that is on the host is not thereby available to every project:
/// another project's private image may be there. A project must have pulled an
/// image itself, with its own credentials, before a local copy is used.
fn image_marker(state_dir: &Path, spec: &PodSpec) -> PathBuf {
    let owner = spec
        .mesh
        .as_ref()
        .and_then(|m| fyrtal_pki::scope_of(&m.identity))
        .unwrap_or(&spec.id);
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(owner.as_bytes());
    ctx.update(&[0]);
    ctx.update(spec.image.as_bytes());
    let digest = ctx.finish();
    let name: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    // Next to the pods' directory, not inside it, where every entry is a pod.
    state_dir.parent().unwrap_or(state_dir).join("image-access").join(name)
}

/// The file podman reads registry credentials from.
pub(crate) fn auth_file_content(auth: &RegistryAuth) -> String {
    let token = base64(format!("{}:{}", auth.username, auth.password).as_bytes());
    serde_json::json!({ "auths": { auth.server.as_str(): { "auth": token } } }).to_string()
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = u32::from(chunk[0]) << 16 | u32::from(*chunk.get(1).unwrap_or(&0)) << 8 | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// What decides whether the pod is healthy.
#[derive(Clone)]
enum Probe {
    /// A command inside the container that exits with 0.
    Command(Vec<String>),
    /// An HTTP request answered with a status below 400.
    Http(std::net::SocketAddr, String),
    /// The application accepts a connection on its port.
    Accepts(std::net::SocketAddr),
}

#[derive(Clone)]
struct Checks {
    probe: Probe,
    interval: Duration,
    timeout: Duration,
    retries: u32,
    start_period: Duration,
}

/// The pod's health check: the one in its spec, or, for a pod that serves a
/// port and declares no check, whether that port accepts connections. A pod is
/// then not called healthy before its application listens, which is what lets a
/// deploy wait for it. A pod with neither is healthy while its process runs.
fn checks_for(spec: &PodSpec) -> Option<Checks> {
    let address = spec.network.address;
    if let Some(h) = &spec.health {
        let probe = match &h.http {
            Some(http) => Probe::Http((address, http.port).into(), http.path.clone()),
            None => Probe::Command(h.command.clone()),
        };
        return Some(Checks {
            probe,
            interval: Duration::from_secs(h.interval_secs),
            timeout: Duration::from_secs(h.timeout_secs),
            retries: h.retries,
            start_period: Duration::from_secs(h.start_period_secs),
        });
    }
    let port = spec.mesh.as_ref()?.app_port?;
    Some(Checks {
        probe: Probe::Accepts((address, port).into()),
        interval: Duration::from_secs(2),
        timeout: Duration::from_secs(2),
        retries: 3,
        start_period: Duration::ZERO,
    })
}

#[allow(clippy::too_many_arguments)]
async fn supervise(
    spec: &PodSpec,
    names: &NetNames,
    pull: &Pull,
    rt: &Arc<dyn Runtime>,
    log: &Log,
    status: &mut Status,
    sink: &mut StatusSink,
    sigterm: &mut Signal,
    sigint: &mut Signal,
) -> Result<i32> {
    let name = names.netns.as_str();
    let mut backoff = BACKOFF_START;

    status.phase = Phase::Pulling;
    sink.save(status);
    let checks = checks_for(spec);
    let mut sampler = crate::stats::Sampler::new(pull.traffic.clone());
    if !ensure_image(spec, pull, rt, log, sigterm, sigint).await? {
        event(log, "stop requested");
        return Ok(0);
    }

    loop {
        status.phase = Phase::Starting;
        status.health = HealthState::Unknown;
        status.health_failures = 0;
        sink.save(status);
        event(log, &format!("starting container from {}", spec.image));

        let names_passed: Vec<String> = pull.passed.iter().map(|(name, _)| name.clone()).collect();
        let mut child = rt
            .run(spec, name, &names.netns_path(), &pull.env_file, &names_passed, &pull.file_mounts)?
            .envs(pull.passed.iter().map(|(name, value)| (name, value)))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("starting the container runtime")?;
        let out = tokio::spawn(pump(child.stdout.take().expect("piped"), "stdout", log.clone()));
        let err = tokio::spawn(pump(child.stderr.take().expect("piped"), "stderr", log.clone()));
        let started = Instant::now();

        status.phase = Phase::Running;
        status.started_at_ms = Some(now_ms());
        // Without any check, a pod is healthy while its process runs.
        if checks.is_none() {
            status.health = HealthState::Healthy;
        }
        sink.save(status);

        let (health_tx, mut health_rx) = mpsc::channel::<bool>(4);
        let health_task = checks
            .clone()
            .map(|c| tokio::spawn(health_loop(rt.clone(), name.to_string(), c, health_tx)));

        sampler.container_started(None);
        let mut sample = tokio::time::interval(SAMPLE_EVERY);
        sample.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut stopping = false;
        // Set when the supervisor itself stops the container to start it afresh.
        let mut unhealthy_for: Option<Duration> = None;
        let mut health = HealthWatch::default();
        let mut force_at: Option<tokio::time::Instant> = None;
        let exit: ExitStatus = loop {
            tokio::select! {
                res = child.wait() => break res.context("waiting for the container")?,
                _ = wait_signal(sigterm, sigint), if !stopping => {
                    stopping = true;
                    event(log, "stop requested");
                    // A container that is shutting down is expected to fail its checks.
                    if let Some(task) = &health_task {
                        task.abort();
                    }
                    let grace = Duration::from_secs(spec.stop_grace_secs);
                    force_at = Some(tokio::time::Instant::now() + grace + STOP_MARGIN);
                    let rt_stop = rt.clone();
                    let name_stop = name.to_string();
                    let grace_secs = spec.stop_grace_secs;
                    tokio::spawn(async move { rt_stop.stop(&name_stop, grace_secs).await; });
                }
                _ = async { tokio::time::sleep_until(force_at.expect("guarded")).await }, if force_at.is_some() => {
                    force_at = None;
                    event(log, "container did not stop in time; removing it by force");
                    rt.remove(name).await;
                    let _ = child.start_kill();
                }
                Some(ok) = health_rx.recv(), if !stopping && unhealthy_for.is_none() => {
                    record_health(ok, checks.as_ref().map_or(1, |c| c.retries), status, log);
                    sink.save(status);
                    let overdue = health.overdue(status.health, Instant::now());
                    if let (Some(after), true) = (overdue, spec.restart != Restart::Never) {
                        unhealthy_for = Some(after);
                        event(log, &format!("unhealthy for {}s: restarting the container", after.as_secs()));
                        if let Some(task) = &health_task {
                            task.abort();
                        }
                        let grace = Duration::from_secs(spec.stop_grace_secs);
                        force_at = Some(tokio::time::Instant::now() + grace + STOP_MARGIN);
                        let rt_stop = rt.clone();
                        let name_stop = name.to_string();
                        let grace_secs = spec.stop_grace_secs;
                        tokio::spawn(async move { rt_stop.stop(&name_stop, grace_secs).await; });
                    }
                }
                _ = sample.tick() => {
                    // The container's cgroup exists a moment after it starts.
                    if !sampler.has_cgroup() {
                        sampler.container_started(rt.cgroup_dir(name).await);
                    }
                    status.usage = sampler.usage();
                    status.traffic = match &pull.proxy {
                        Some(slot) => slot.lock().await.as_ref().and_then(|h| h.read_traffic()),
                        None => Some(sampler.traffic()),
                    };
                    sink.save(status);
                }
            }
        };

        if let Some(task) = health_task {
            task.abort();
        }
        let _ = out.await;
        let _ = err.await;

        let code = exit
            .code()
            .or_else(|| exit.signal().map(|s| 128 + s))
            .unwrap_or(-1);
        status.last_exit_code = Some(code);
        status.last_exit_reason = match unhealthy_for {
            Some(after) if !stopping => Some(format!("it was restarted after failing its health check for {}s", after.as_secs())),
            _ => exit_reason(rt, name, code, stopping).await,
        };
        status.usage = None;
        status.health = HealthState::Unknown;
        status.health_failures = 0;
        match &status.last_exit_reason {
            Some(reason) => event(log, &format!("container exited with code {code}: {reason}")),
            None => event(log, &format!("container exited with code {code}")),
        }

        if stopping {
            return Ok(0);
        }
        if spec.restart == Restart::Never {
            return Ok(code);
        }

        if started.elapsed() >= BACKOFF_RESET_AFTER {
            backoff = BACKOFF_START;
        }
        status.phase = Phase::Restarting;
        status.restarts += 1;
        sink.save(status);
        event(log, &format!("restarting in {}s", backoff.as_secs()));
        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = wait_signal(sigterm, sigint) => {
                event(log, "stop requested");
                return Ok(0);
            }
        }
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
}

/// How often usage and traffic are measured.
const SAMPLE_EVERY: Duration = Duration::from_secs(5);

/// What ended the container, in words, when that is known.
async fn exit_reason(rt: &Arc<dyn Runtime>, name: &str, code: i32, stopping: bool) -> Option<String> {
    if rt.oom_killed(name).await {
        return Some("it used more memory than its limit and was killed".to_string());
    }
    match code {
        _ if stopping => None,
        137 => Some("it was killed (signal 9)".to_string()),
        143 => Some("it was terminated (signal 15)".to_string()),
        139 => Some("it crashed (segmentation fault)".to_string()),
        _ => None,
    }
}

/// Makes sure the image is on the host, downloading it if needed.
/// Returns `false` when a stop was requested during the download.
async fn ensure_image(
    spec: &PodSpec,
    pull: &Pull,
    rt: &Arc<dyn Runtime>,
    log: &Log,
    sigterm: &mut Signal,
    sigint: &mut Signal,
) -> Result<bool> {
    let present = rt.image_exists(&spec.image).await?;
    // A copy on the host is used only if this project has pulled the image
    // before. Otherwise the registry is asked, with this project's credentials:
    // that is what proves the project may have the image.
    if present && pull.marker.exists() {
        return Ok(true);
    }

    event(log, &format!("pulling {}", spec.image));
    let pulled = tokio::select! {
        res = rt.pull_image(&spec.image, pull.auth.as_ref(), &pull.auth_file, log) => {
            res?;
            true
        }
        _ = wait_signal(sigterm, sigint) => {
            let _ = std::fs::remove_file(&pull.auth_file);
            false
        }
    };
    if pulled {
        if let Some(dir) = pull.marker.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::write(&pull.marker, &spec.image);
    }
    Ok(pulled)
}

async fn wait_signal(sigterm: &mut Signal, sigint: &mut Signal) {
    tokio::select! {
        _ = sigterm.recv() => {}
        _ = sigint.recv() => {}
    }
}

/// Follows a container's health to decide when it has been unhealthy for too long.
#[derive(Default)]
struct HealthWatch {
    was_healthy: bool,
    unhealthy_since: Option<Instant>,
}

impl HealthWatch {
    /// Takes the health after a check. Returns for how long the container has
    /// been unhealthy, once that is longer than it is allowed to be.
    fn overdue(&mut self, health: HealthState, now: Instant) -> Option<Duration> {
        match health {
            HealthState::Healthy => {
                self.was_healthy = true;
                self.unhealthy_since = None;
                None
            }
            HealthState::Unknown => None,
            HealthState::Unhealthy => {
                let since = *self.unhealthy_since.get_or_insert(now);
                let limit = if self.was_healthy { RESTART_UNHEALTHY_AFTER } else { RESTART_NEVER_HEALTHY_AFTER };
                let lasted = now.duration_since(since);
                (lasted >= limit).then_some(lasted)
            }
        }
    }
}

fn record_health(ok: bool, retries: u32, status: &mut Status, log: &Log) {
    if ok {
        if status.health != HealthState::Healthy {
            event(log, "health check passed: pod is healthy");
        }
        status.health = HealthState::Healthy;
        status.health_failures = 0;
    } else {
        status.health_failures += 1;
        if status.health_failures >= retries && status.health != HealthState::Unhealthy {
            status.health = HealthState::Unhealthy;
            event(
                log,
                &format!("health check failed {} times: pod is unhealthy", status.health_failures),
            );
        }
    }
}

/// Runs the health check on a schedule and sends each result until the receiver goes away.
async fn health_loop(rt: Arc<dyn Runtime>, name: String, checks: Checks, tx: mpsc::Sender<bool>) {
    tokio::time::sleep(checks.start_period).await;
    loop {
        let ok = match &checks.probe {
            Probe::Command(command) => {
                let tag = format!("{name}-{}-{}", std::process::id(), NEXT_PROBE_ID.fetch_add(1, Ordering::Relaxed));
                match tokio::time::timeout(checks.timeout, probe_command(&rt, &name, command, &tag)).await {
                    Ok(ok) => ok,
                    Err(_) => {
                        crate::control::sweep_marked(PROBE_MARK, &tag).await;
                        false
                    }
                }
            }
            other => matches!(tokio::time::timeout(checks.timeout, probe(&rt, &name, other)).await, Ok(true)),
        };
        if tx.send(ok).await.is_err() {
            return;
        }
        tokio::time::sleep(checks.interval).await;
    }
}

async fn probe_command(rt: &Arc<dyn Runtime>, name: &str, command: &[String], tag: &str) -> bool {
    let mut cmd = rt.exec_with_env(name, &[(PROBE_MARK, tag.to_string())], command);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        // A check that outlives its timeout must not keep running.
        .kill_on_drop(true);
    matches!(cmd.status().await, Ok(s) if s.success())
}

async fn probe(rt: &Arc<dyn Runtime>, name: &str, probe: &Probe) -> bool {
    match probe {
        Probe::Command(command) => probe_command(rt, name, command, "probe").await,
        Probe::Accepts(addr) => tokio::net::TcpStream::connect(addr).await.is_ok(),
        Probe::Http(addr, path) => http_status(*addr, path).await.is_some_and(|status| status < 400),
    }
}

/// Asks the application for `path` and returns the status of its answer.
async fn http_status(addr: std::net::SocketAddr, path: &str) -> Option<u16> {
    use tokio::io::AsyncWriteExt;
    let mut stream = tokio::net::TcpStream::connect(addr).await.ok()?;
    let request = format!("GET {path} HTTP/1.0\r\nHost: localhost\r\nUser-Agent: fyrtal-health\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.ok()?;
    // The status line is all that matters: "HTTP/1.1 200 OK".
    let mut head = Vec::new();
    let mut chunk = [0u8; 256];
    while head.len() < 64 && !head.contains(&b'\n') {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => head.extend_from_slice(&chunk[..n]),
        }
    }
    let line = String::from_utf8_lossy(&head);
    let mut parts = line.split_whitespace();
    parts.next().filter(|version| version.starts_with("HTTP/"))?;
    parts.next()?.parse().ok()
}

/// Copies a container output stream into the log, one entry per line.
pub(crate) async fn pump<R: AsyncRead + Unpin>(mut reader: R, stream: &'static str, log: Log) {
    let mut chunk = [0u8; 8192];
    let mut line: Vec<u8> = Vec::new();
    let flush = |line: &mut Vec<u8>| {
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        log.write(stream, line);
        line.clear();
    };
    loop {
        let n = match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        for &b in &chunk[..n] {
            if b == b'\n' {
                flush(&mut line);
            } else {
                line.push(b);
                if line.len() >= MAX_LINE {
                    flush(&mut line);
                }
            }
        }
    }
    if !line.is_empty() {
        flush(&mut line);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fyrtal-sup-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn read_lines(dir: &Path) -> Vec<String> {
        std::fs::read_to_string(dir.join("log.jsonl"))
            .unwrap()
            .lines()
            .map(|l| {
                let v: serde_json::Value = serde_json::from_str(l).unwrap();
                v["line"].as_str().unwrap().to_string()
            })
            .collect()
    }

    #[tokio::test]
    async fn pump_splits_lines_and_keeps_the_unterminated_tail() {
        let dir = temp_dir("pump");
        let log = Log::open(&dir, 1 << 20, 1).unwrap();
        pump(&b"one\r\ntwo\n\nlast"[..], "stdout", log.clone()).await;
        log.flush();
        assert_eq!(read_lines(&dir), ["one", "two", "", "last"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn pump_splits_overlong_lines() {
        let dir = temp_dir("long");
        let log = Log::open(&dir, 1 << 30, 1).unwrap();
        let data = vec![b'x'; MAX_LINE + 10];
        pump(&data[..], "stdout", log.clone()).await;
        log.flush();
        let lines = read_lines(&dir);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].len(), MAX_LINE);
        assert_eq!(lines[1].len(), 10);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_container_is_restarted_only_after_staying_unhealthy() {
        let start = Instant::now();
        let at = |secs: u64| start + Duration::from_secs(secs);
        // Healthy once, then unhealthy: a minute is allowed.
        let mut w = HealthWatch::default();
        assert_eq!(w.overdue(HealthState::Unknown, at(0)), None);
        assert_eq!(w.overdue(HealthState::Healthy, at(5)), None);
        assert_eq!(w.overdue(HealthState::Unhealthy, at(10)), None);
        assert_eq!(w.overdue(HealthState::Unhealthy, at(69)), None);
        assert_eq!(w.overdue(HealthState::Unhealthy, at(70)), Some(Duration::from_secs(60)));
        // Recovering in between starts the count again.
        let mut w = HealthWatch::default();
        w.overdue(HealthState::Healthy, at(0));
        w.overdue(HealthState::Unhealthy, at(10));
        w.overdue(HealthState::Healthy, at(50));
        assert_eq!(w.overdue(HealthState::Unhealthy, at(60)), None);
        assert_eq!(w.overdue(HealthState::Unhealthy, at(100)), None);
        assert!(w.overdue(HealthState::Unhealthy, at(120)).is_some());
        // Never healthy: starting may take long, so ten minutes.
        let mut w = HealthWatch::default();
        assert_eq!(w.overdue(HealthState::Unhealthy, at(0)), None);
        assert_eq!(w.overdue(HealthState::Unhealthy, at(599)), None);
        assert!(w.overdue(HealthState::Unhealthy, at(600)).is_some());
    }

    #[test]
    fn health_turns_unhealthy_only_after_enough_failures_and_recovers() {
        let dir = temp_dir("health");
        let log = Log::open(&dir, 1 << 20, 1).unwrap();
        let mut st = Status::new("a", "fd00::1".into(), "busybox");

        record_health(false, 2, &mut st, &log);
        assert_eq!(st.health, HealthState::Unknown);
        record_health(false, 2, &mut st, &log);
        assert_eq!(st.health, HealthState::Unhealthy);
        record_health(true, 2, &mut st, &log);
        assert_eq!(st.health, HealthState::Healthy);
        assert_eq!(st.health_failures, 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn registry_credentials_are_written_the_way_podman_reads_them() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        let auth = RegistryAuth { server: "ghcr.io".into(), username: "acme".into(), password: "t0ken".into() };
        let file: serde_json::Value = serde_json::from_str(&auth_file_content(&auth)).unwrap();
        assert_eq!(file["auths"]["ghcr.io"]["auth"], base64(b"acme:t0ken"));
    }

    fn pod(json: &str) -> PodSpec {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn an_image_on_the_host_belongs_to_the_project_that_pulled_it() {
        let state = Path::new("/var/lib/fyrtal/pods");
        let of = |project: &str, image: &str| {
            image_marker(state, &pod(&format!(
                r#"{{ "id": "a", "image": "{image}", "network": {{ "address": "fd00::1", "service_address": "fd00::2" }},
                     "mesh": {{ "identity": "web.production.{project}.fyrtal.internal" }} }}"#
            )))
        };
        assert_eq!(of("p1", "ghcr.io/acme/web:1"), of("p1", "ghcr.io/acme/web:1"));
        assert_ne!(of("p1", "ghcr.io/acme/web:1"), of("p2", "ghcr.io/acme/web:1"), "another project must pull it itself");
        assert_ne!(of("p1", "ghcr.io/acme/web:1"), of("p1", "ghcr.io/acme/web:2"));
        assert!(of("p1", "x").starts_with("/var/lib/fyrtal/image-access"), "not among the pods' directories");
    }

    #[test]
    fn a_pod_with_a_port_and_no_check_is_healthy_when_the_port_answers() {
        let base = r#""id": "a", "image": "busybox", "network": { "address": "fd00::1", "service_address": "fd00::2" }"#;
        let with_port = pod(&format!(r#"{{ {base}, "mesh": {{ "identity": "a.b.c.fyrtal.internal", "app_port": 8080 }} }}"#));
        assert!(matches!(checks_for(&with_port).unwrap().probe, Probe::Accepts(addr) if addr.port() == 8080));
        let worker = pod(&format!(r#"{{ {base}, "mesh": {{ "identity": "a.b.c.fyrtal.internal" }} }}"#));
        assert!(checks_for(&worker).is_none(), "nothing to ask: healthy while it runs");
        let http = pod(&format!(r#"{{ {base}, "health": {{ "http": {{ "port": 8080, "path": "/healthz" }} }} }}"#));
        assert!(matches!(checks_for(&http).unwrap().probe, Probe::Http(_, path) if path == "/healthz"));
        let command = pod(&format!(r#"{{ {base}, "health": {{ "command": ["true"] }} }}"#));
        assert!(matches!(checks_for(&command).unwrap().probe, Probe::Command(_)));
    }

    #[tokio::test]
    async fn an_http_check_reads_the_status_of_the_answer() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for answer in ["HTTP/1.1 204 No Content\r\n\r\n", "HTTP/1.1 503 Service Unavailable\r\n\r\n", "nonsense\r\n"] {
                let (mut conn, _) = listener.accept().await.unwrap();
                let mut request = [0u8; 512];
                let n = conn.read(&mut request).await.unwrap();
                assert!(request[..n].starts_with(b"GET /healthz HTTP/1.0\r\n"));
                conn.write_all(answer.as_bytes()).await.unwrap();
            }
        });
        assert_eq!(http_status(addr, "/healthz").await, Some(204));
        assert_eq!(http_status(addr, "/healthz").await, Some(503));
        assert_eq!(http_status(addr, "/healthz").await, None);
        assert_eq!(http_status("[::1]:1".parse().unwrap(), "/").await, None, "nobody listens");
    }

    #[test]
    fn env_file_gets_listed_secrets_and_nothing_more() {
        let dir = temp_dir("secrets");
        std::fs::create_dir_all(&dir).unwrap();
        let spec: PodSpec = serde_json::from_str(
            r#"{ "id": "a", "image": "busybox", "network": { "address": "fd00::1" },
                 "env": { "PLAIN": "1" }, "secrets": ["API_KEY"] }"#,
        )
        .unwrap();
        let given: std::collections::BTreeMap<String, String> =
            [("API_KEY".to_string(), "s3cret".to_string()), ("OTHER".to_string(), "not listed".to_string())].into();
        let path = dir.join("env");
        assert!(write_env_file(&path, &spec, &given).unwrap().is_empty());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "PLAIN=1\nAPI_KEY=s3cret\n");

        // A value with line breaks, such as a key, stays out of the file and is handed over another way.
        let key = "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n";
        let multiline: std::collections::BTreeMap<String, String> = [("API_KEY".to_string(), key.to_string())].into();
        assert_eq!(write_env_file(&path, &spec, &multiline).unwrap(), [("API_KEY".to_string(), key.to_string())]);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "PLAIN=1\n");
        let zero: std::collections::BTreeMap<String, String> = [("API_KEY".to_string(), "a\0b".to_string())].into();
        assert!(write_env_file(&path, &spec, &zero).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn env_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("env");
        std::fs::create_dir_all(&dir).unwrap();
        let spec: PodSpec = serde_json::from_str(
            r#"{ "id": "a", "image": "busybox", "network": { "address": "fd00::1" },
                 "env": { "B": "2", "A": "one two" } }"#,
        )
        .unwrap();
        let path = dir.join("env");
        write_env_file(&path, &spec, &Default::default()).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "A=one two\nB=2\n");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn status_sink_notifies_events_sock_only_on_phase_or_health_change() {
        let dir = temp_dir("events");
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("events.sock");
        let receiver = tokio::net::UnixDatagram::bind(&sock_path).unwrap();
        let mut sink = StatusSink::new(dir.join("status.json"), sock_path);
        let mut st = Status::new("web-1", "fd00::1".into(), "busybox");

        // Initial save fires an event.
        sink.save(&mut st);
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(1), receiver.recv(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], b"web-1");

        // Repeating save with same (phase, health) does NOT spam events.sock.
        sink.save(&mut st);
        assert!(tokio::time::timeout(Duration::from_millis(50), receiver.recv(&mut buf)).await.is_err());

        // Transitioning health to Healthy fires immediately.
        st.health = HealthState::Healthy;
        sink.save(&mut st);
        let n = tokio::time::timeout(Duration::from_secs(1), receiver.recv(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], b"web-1");

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
