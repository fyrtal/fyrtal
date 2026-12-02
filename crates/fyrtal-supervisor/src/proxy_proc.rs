//! Unprivileged proxy subprocess (`fyrtal-supervisor proxy`).
//!
//! Privilege separation between pod setup and the untrusted network data plane:
//! - The privileged supervisor creates the pod's netns, binds all host and
//!   pod-loopback listening sockets (`setns`), and runs the container runtime.
//! - When `--proxy-user` is configured (e.g. `fyrtal-proxy`), the supervisor
//!   passes the already-bound listener FDs to a child `fyrtal-supervisor proxy`
//!   process running as that unprivileged user with `PR_SET_NO_NEW_PRIVS`.
//! - All public TLS/PROXYv2/HTTP2/WebSocket parsing, mTLS/Yamux proxying,
//!   metrics scraping, and Loki forwarding execute with zero root privileges
//!   and no access to container secrets (`/run/fyrtal/pods/<id>/env`).

use std::ffi::CString;
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use fyrtal_spec::pod::{Mesh, Network, Upstream};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::process::{Child, Command};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::Notify;

use crate::logs::Log;
use crate::mesh::{self, BoundListeners, Paths};
use crate::stats::{Sampler, Traffic, TrafficReport};

const TRAFFIC_EVERY: Duration = Duration::from_secs(5);

#[derive(Serialize, Deserialize)]
struct ProxyConfig {
    mesh: Mesh,
    network: Network,
    pod_dir: PathBuf,
    traffic_file: PathBuf,
    inbound_fd: Option<RawFd>,
    metrics_fd: Option<RawFd>,
    public_fd: Option<RawFd>,
    public_udp_fd: Option<RawFd>,
    scrape_fds: Vec<RawFd>,
    upstream_fds: Vec<(Upstream, Vec<RawFd>)>,
    log_max_bytes: u64,
    log_keep: usize,
}

/// Handle held by the privileged supervisor to manage its unprivileged proxy child.
pub struct ProxyHandle {
    child: Child,
    traffic_file: PathBuf,
}

impl ProxyHandle {
    /// Signals the proxy child (`SIGUSR1`) to reload certificates/endpoints immediately.
    pub fn signal_reload(&self) {
        if let Some(pid) = self.child.id() {
            // SAFETY: delivering SIGUSR1 to our own child process.
            unsafe { libc::kill(pid as i32, libc::SIGUSR1) };
        }
    }

    /// Reads the latest traffic snapshot written by the proxy child.
    pub fn read_traffic(&self) -> Option<TrafficReport> {
        let bytes = fs::read(&self.traffic_file).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    /// Asks the proxy child to drain Loki logs and close tunnels cleanly, then waits.
    pub async fn shutdown(mut self) {
        if let Some(pid) = self.child.id() {
            // SAFETY: delivering SIGTERM to our own child process.
            unsafe { libc::kill(pid as i32, libc::SIGTERM) };
        }
        if tokio::time::timeout(Duration::from_secs(4), self.child.wait()).await.is_err() {
            let _ = self.child.kill().await;
            let _ = self.child.wait().await;
        }
        let _ = fs::remove_file(&self.traffic_file);
    }
}

/// Resolves `(uid, gid)` for a system username via `getpwnam`.
pub fn lookup_user(username: &str) -> Result<(u32, u32)> {
    let c = CString::new(username).context("invalid proxy username")?;
    // SAFETY: getpwnam called with valid NUL-terminated string; fields copied immediately.
    let pw = unsafe { libc::getpwnam(c.as_ptr()) };
    if pw.is_null() {
        bail!("proxy user {username:?} does not exist");
    }
    let (uid, gid) = unsafe { ((*pw).pw_uid, (*pw).pw_gid) };
    if uid == 0 {
        bail!("proxy user {username:?} must not be root (uid 0)");
    }
    Ok((uid, gid))
}

/// Grants the proxy group read access to the pod's proxy config/TLS files and
/// write access to `logs/` & `traffic.json`, while keeping `spec.json` and
/// `/run/fyrtal/pods/<id>/env` strictly root-only (`0600`).
fn prepare_proxy_permissions(pod_dir: &Path, runtime_dir: &Path, gid: u32) {
    let chgrp = |path: &Path, mode: u32| {
        if let Ok(c) = CString::new(path.to_string_lossy().as_bytes()) {
            // SAFETY: valid path passed to chown(-1, gid).
            unsafe { libc::chown(c.as_ptr(), u32::MAX, gid) };
        }
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    };
    chgrp(pod_dir, 0o750);
    let tls = pod_dir.join("tls");
    if tls.is_dir() {
        chgrp(&tls, 0o750);
        for f in ["cert.pem", "key.pem", "ca.pem"] {
            let p = tls.join(f);
            if p.exists() {
                chgrp(&p, 0o640);
            }
        }
    }
    for f in ["endpoints.json", "access.json", "scrape.json", "logs.json", "public.json", "edge.key"] {
        let p = pod_dir.join(f);
        if p.exists() {
            chgrp(&p, 0o640);
        }
    }
    let logs = pod_dir.join("logs");
    if logs.is_dir() {
        chgrp(&logs, 0o770);
        if let Ok(entries) = fs::read_dir(&logs) {
            for e in entries.flatten() {
                chgrp(&e.path(), 0o660);
            }
        }
    }
    let sent = pod_dir.join("logs-sent.json");
    if sent.exists() {
        chgrp(&sent, 0o660);
    }
    // Proxy writes `traffic.json` into a dedicated subdirectory of runtime_dir
    // so it never gains read access to `env` or `control.sock`.
    let proxy_run = runtime_dir.join("proxy");
    let _ = fs::create_dir_all(&proxy_run);
    chgrp(runtime_dir, 0o710);
    chgrp(&proxy_run, 0o770);
}

/// Spawns `fyrtal-supervisor proxy` as `proxy_user`, inheriting `listeners`.
#[allow(clippy::too_many_arguments)]
pub async fn spawn_unprivileged(
    proxy_user: &str,
    mesh: Mesh,
    network: Network,
    listeners: BoundListeners,
    pod_dir: &Path,
    runtime_dir: &Path,
    log_max_bytes: u64,
    log_keep: usize,
    worker_threads: usize,
) -> Result<ProxyHandle> {
    let (uid, gid) = lookup_user(proxy_user)?;
    prepare_proxy_permissions(pod_dir, runtime_dir, gid);

    let mut inherited_fds: Vec<RawFd> = Vec::new();
    let mut track = |l: &std::net::TcpListener| -> RawFd {
        let fd = l.as_raw_fd();
        inherited_fds.push(fd);
        fd
    };

    let inbound_fd = listeners.inbound.as_ref().map(&mut track);
    let metrics_fd = listeners.metrics.as_ref().map(&mut track);
    let public_fd = listeners.public.as_ref().map(&mut track);
    let scrape_fds: Vec<RawFd> = listeners.scrape.iter().map(&mut track).collect();
    let upstream_fds: Vec<(Upstream, Vec<RawFd>)> = listeners
        .upstreams
        .iter()
        .map(|(u, ls)| (u.clone(), ls.iter().map(&mut track).collect()))
        .collect();
    let public_udp_fd = listeners.public_udp.as_ref().map(|u| {
        let fd = u.as_raw_fd();
        inherited_fds.push(fd);
        fd
    });

    let traffic_file = runtime_dir.join("proxy").join("traffic.json");
    let cfg = ProxyConfig {
        mesh,
        network,
        pod_dir: pod_dir.to_path_buf(),
        traffic_file: traffic_file.clone(),
        inbound_fd,
        metrics_fd,
        public_fd,
        public_udp_fd,
        scrape_fds,
        upstream_fds,
        log_max_bytes,
        log_keep,
    };
    let cfg_bytes = serde_json::to_vec(&cfg)?;

    let exe = std::env::current_exe().context("finding fyrtal-supervisor binary")?;
    let mut cmd = Command::new(exe);
    cmd.arg("proxy")
        .env("FYRTAL_PROXY_THREADS", worker_threads.clamp(2, 4).to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);

    let fds_for_child = inherited_fds.clone();
    // SAFETY: only async-signal-safe libc calls in pre_exec before execve.
    unsafe {
        cmd.pre_exec(move || {
            for &fd in &fds_for_child {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            #[cfg(target_os = "linux")]
            {
                if libc::setgroups(0, std::ptr::null()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            if libc::setgid(gid) != 0 || libc::setuid(uid) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            #[cfg(target_os = "linux")]
            {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn().context("spawning unprivileged proxy subprocess")?;
    // Parent closes its copies of the listener sockets now that the child owns them.
    drop(listeners);

    if let Some(mut stdin) = child.stdin.take() {
        tokio::spawn(async move {
            let _ = stdin.write_all(&cfg_bytes).await;
        });
    }

    Ok(ProxyHandle { child, traffic_file })
}

fn adopt_listener(fd: RawFd) -> Result<std::net::TcpListener> {
    // SAFETY: fd was intentionally inherited from the parent supervisor.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
        let listener = std::net::TcpListener::from_raw_fd(fd);
        listener.set_nonblocking(true)?;
        Ok(listener)
    }
}

fn adopt_udp(fd: RawFd) -> Result<std::net::UdpSocket> {
    // SAFETY: fd was intentionally inherited from the parent supervisor.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
        let sock = std::net::UdpSocket::from_raw_fd(fd);
        sock.set_nonblocking(true)?;
        Ok(sock)
    }
}

/// Entry point for the unprivileged `fyrtal-supervisor proxy` subcommand.
pub async fn run_child() -> Result<i32> {
    let mut text = String::new();
    std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)
        .context("reading proxy config from stdin")?;
    let cfg: ProxyConfig = serde_json::from_str(&text).context("parsing proxy config")?;

    let listeners = BoundListeners {
        inbound: cfg.inbound_fd.map(adopt_listener).transpose()?,
        metrics: cfg.metrics_fd.map(adopt_listener).transpose()?,
        public: cfg.public_fd.map(adopt_listener).transpose()?,
        public_udp: cfg.public_udp_fd.map(adopt_udp).transpose()?,
        scrape: cfg.scrape_fds.into_iter().map(adopt_listener).collect::<Result<Vec<_>>>()?,
        upstreams: cfg
            .upstream_fds
            .into_iter()
            .map(|(u, fds)| Ok((u, fds.into_iter().map(adopt_listener).collect::<Result<Vec<_>>>()?)))
            .collect::<Result<Vec<_>>>()?,
    };

    let log = Log::open(&cfg.pod_dir.join("logs"), cfg.log_max_bytes, cfg.log_keep)
        .context("opening pod log in proxy subprocess")?;
    let traffic = Arc::new(Traffic::for_dependencies(
        cfg.mesh.uses.iter().map(|u| u.name.as_str()),
    ));
    let drain = Arc::new(crate::forward::Drain::default());
    let reload = Arc::new(Notify::new());

    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigusr1 = signal(SignalKind::user_defined1())?;

    let reload_sig = reload.clone();
    let sig_task = tokio::spawn(async move {
        while sigusr1.recv().await.is_some() {
            reload_sig.notify_waiters();
        }
    });

    let mut sampler = Sampler::new(traffic.clone());
    let traffic_path = cfg.traffic_file.clone();
    let stats_task = tokio::spawn(async move {
        let mut tick = tokio::time::interval(TRAFFIC_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let report = sampler.traffic();
            if let Ok(bytes) = serde_json::to_vec(&report) {
                let tmp = traffic_path.with_extension("json.tmp");
                if fs::write(&tmp, &bytes).is_ok() {
                    let _ = fs::rename(&tmp, &traffic_path);
                }
            }
        }
    });

    let mesh_task = tokio::spawn(mesh::run_with_listeners(
        cfg.mesh,
        cfg.network,
        listeners,
        Paths::in_pod_dir(&cfg.pod_dir),
        log.clone(),
        traffic,
        drain.clone(),
        reload,
    ));

    tokio::select! {
        _ = sigterm.recv() => {}
        _ = sigint.recv() => {}
    }

    log.flush();
    drain.finish(Duration::from_secs(3)).await;
    mesh_task.abort();
    stats_task.abort();
    sig_task.abort();
    let _ = mesh_task.await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    Ok(0)
}

/// Validates that `proxy_user` is parseable and not root (used by `check`/tests).
#[allow(dead_code)]
pub fn validate_proxy_user_name(name: &str) -> Result<()> {
    if name.is_empty() || name == "root" || name.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(anyhow!("invalid non-root proxy user {name:?}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_root_or_empty_proxy_user() {
        assert!(validate_proxy_user_name("fyrtal-proxy").is_ok());
        assert!(validate_proxy_user_name("root").is_err());
        assert!(validate_proxy_user_name("").is_err());
        assert!(lookup_user("root").is_err());
    }
}
