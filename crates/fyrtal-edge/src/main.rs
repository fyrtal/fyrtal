//! fyrtal-edge: where public traffic enters.
//!
//! Opens `SO_REUSEPORT` listeners for TLS (TCP :443), HTTP (TCP :80), and
//! zero-key HTTP/3 QUIC (UDP :443).
//!
//! Zero-downtime upgrades (`SIGUSR2`, used by `systemctl reload fyrtal-edge`):
//! 1. Spawns the replacement `fyrtal-edge` binary with the same arguments.
//! 2. Waits for the replacement to bind its own `SO_REUSEPORT` listeners, load
//!    `routes.json`, and signal readiness over an inherited pipe.
//! 3. Hands service ownership to the replacement via systemd `MAINPID=`
//!    (`NOTIFY_SOCKET`), closes all listening sockets immediately so 100% of
//!    new traffic goes to the replacement, and drains active connections
//!    gracefully up to `--drain-timeout` before exiting.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::fd::{FromRawFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::Parser;
use fyrtal_edge::quic::{bind_udp_reuseport, serve_quic_shared, UdpRateLimiter};
use fyrtal_edge::serve::{bind_reuseport, serve_http_drainable, serve_tls_drainable, ActiveConns, Limits, PerIp};
use fyrtal_edge::table::{LocalPrefix, Routes, Watcher, RELOAD_EVERY};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

/// Environment variable carrying the readiness pipe FD from parent to replacement during `SIGUSR2` upgrade.
const READY_FD_ENV: &str = "FYRTAL_EDGE_READY_FD";

#[derive(Parser)]
#[command(name = "fyrtal-edge", version, about)]
struct Cli {
    /// The routes file: which host names go to which pod supervisors, and the
    /// ACME challenges to answer. Read again whenever it changes.
    #[arg(long, env = "FYRTAL_EDGE_ROUTES", default_value = "/var/lib/fyrtal/edge/routes.json")]
    routes: PathBuf,
    /// Address for TLS (TCP) and HTTP/3 QUIC (UDP) connections, passed through to pods by SNI
    #[arg(long, env = "FYRTAL_EDGE_LISTEN", default_value = "[::]:443")]
    listen: SocketAddr,
    /// Address for plain HTTP: ACME challenges and redirects to HTTPS
    #[arg(long, env = "FYRTAL_EDGE_HTTP_LISTEN", default_value = "[::]:80")]
    http_listen: SocketAddr,
    /// Where to write what the edge has counted, every few seconds, for the host's
    /// agent to pass on. Beside the routes file unless said otherwise.
    #[arg(long, env = "FYRTAL_EDGE_STATS")]
    stats: Option<std::path::PathBuf>,
    /// Connections served at once on each listener; more wait their turn
    #[arg(long, env = "FYRTAL_EDGE_MAX_CONNECTIONS", default_value_t = 20000)]
    max_connections: usize,
    /// Number of SO_REUSEPORT accept loops per listener (defaults to CPU cores, capped at 16)
    #[arg(long, env = "FYRTAL_EDGE_WORKERS")]
    workers: Option<usize>,
    /// This host's IPv6 /64 pod prefix; when set, local pods are preferred before remote hosts
    #[arg(long, env = "FYRTAL_POD_PREFIX")]
    local_prefix: Option<String>,
    /// Enable zero-key HTTP/3 (QUIC) UDP pass-through on --listen
    #[arg(long, env = "FYRTAL_EDGE_HTTP3", default_value_t = true, action = clap::ArgAction::Set)]
    http3: bool,
    /// Maximum seconds to drain active connections on SIGUSR2 zero-downtime upgrade
    /// (while the replacement binary is already serving 100% of new traffic)
    #[arg(long, env = "FYRTAL_EDGE_DRAIN_SECS", default_value_t = 60)]
    drain_timeout: u64,
    /// Maximum seconds to drain active connections on SIGTERM/SIGINT stop or restart
    /// (kept short so `systemctl restart` does not leave ports closed for a minute)
    #[arg(long, env = "FYRTAL_EDGE_STOP_DRAIN_SECS", default_value_t = 5)]
    stop_drain_timeout: u64,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    // Zero would accept nothing at all, which nobody means.
    let max_connections = cli.max_connections.max(1);
    let workers = cli
        .workers
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(2, |n| n.get()))
        .clamp(1, 16);
    let local_prefix = cli
        .local_prefix
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(LocalPrefix::parse)
        .transpose()
        .context("parsing --local-prefix")?;

    let mut tls_listeners = Vec::with_capacity(workers);
    let mut http_listeners = Vec::with_capacity(workers);
    for _ in 0..workers {
        tls_listeners.push(bind_reuseport(cli.listen).with_context(|| format!("listening on {}", cli.listen))?);
        http_listeners.push(bind_reuseport(cli.http_listen).with_context(|| format!("listening on {}", cli.http_listen))?);
    }

    let mut quic_sockets = Vec::new();
    if cli.http3 {
        let udp_addr = tls_listeners
            .first()
            .and_then(|l| l.local_addr().ok())
            .unwrap_or(cli.listen);
        for _ in 0..workers {
            match bind_udp_reuseport(udp_addr) {
                Ok(s) => quic_sockets.push(s),
                Err(e) => {
                    eprintln!("fyrtal-edge: HTTP/3 UDP disabled (cannot bind {udp_addr}/udp: {e:#})");
                    quic_sockets.clear();
                    break;
                }
            }
        }
    }

    // The table is loaded before the first connection is accepted, so a
    // restart or reload does not turn away names that are in the file.
    let routes = Routes::default();
    let stats_path = cli.stats.clone().unwrap_or_else(|| cli.routes.with_file_name("stats.json"));
    let mut watcher = Watcher::new(cli.routes, routes.clone());
    watcher.poll().await;
    let watcher_task = tokio::spawn(watcher.run(RELOAD_EVERY));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let active = Arc::new(ActiveConns::default());
    let mut accept_tasks = JoinSet::new();

    let limits = Limits::default();
    let tls_slots = Arc::new(Semaphore::new(max_connections));
    let tls_per_ip = Arc::new(PerIp::default());
    for listener in tls_listeners {
        accept_tasks.spawn(serve_tls_drainable(
            listener,
            routes.clone(),
            limits,
            tls_slots.clone(),
            tls_per_ip.clone(),
            local_prefix,
            shutdown_rx.clone(),
            active.clone(),
        ));
    }
    let http_slots = Arc::new(Semaphore::new(max_connections));
    let http_per_ip = Arc::new(PerIp::default());
    for listener in http_listeners {
        accept_tasks.spawn(serve_http_drainable(
            listener,
            routes.clone(),
            limits,
            http_slots.clone(),
            http_per_ip.clone(),
            shutdown_rx.clone(),
            active.clone(),
        ));
    }
    let h3_active = !quic_sockets.is_empty();
    if h3_active {
        let limiter = Arc::new(UdpRateLimiter::default());
        for sock in quic_sockets {
            accept_tasks.spawn(serve_quic_shared(
                sock,
                routes.clone(),
                limiter.clone(),
                local_prefix,
                shutdown_rx.clone(),
            ));
        }
    }

    let about = fyrtal_edge::stats::About {
        started_at: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        max_connections,
        workers,
        http3: h3_active,
    };
    let stats_task = tokio::spawn(fyrtal_edge::stats::write_every(stats_path, about, routes.clone(), shutdown_tx.subscribe()));

    // Tell systemd (if Type=notify) and any parent process (if SIGUSR2 reload) we are live.
    signal_parent_ready();
    sd_notify("READY=1\n");

    eprintln!(
        "fyrtal-edge: listening on {} (TLS{}) and {} (HTTP) across {} SO_REUSEPORT workers{}",
        cli.listen,
        if h3_active { "+HTTP/3" } else { "" },
        cli.http_listen,
        workers,
        if local_prefix.is_some() { " (local-host preference enabled)" } else { "" },
    );

    let mut terminate = signal(SignalKind::terminate()).context("watching for SIGTERM")?;
    let mut interrupt = signal(SignalKind::interrupt()).context("watching for SIGINT")?;
    let mut reload = signal(SignalKind::user_defined2()).context("watching for SIGUSR2")?;

    let (reason, drain_secs): (&'static str, u64) = loop {
        tokio::select! {
            _ = terminate.recv() => break ("terminated", cli.stop_drain_timeout),
            _ = interrupt.recv() => break ("interrupted", cli.stop_drain_timeout),
            _ = reload.recv() => {
                eprintln!("fyrtal-edge: SIGUSR2 received, starting zero-downtime upgrade");
                sd_notify("RELOADING=1\n");
                match spawn_replacement().await {
                    Ok(child_pid) => {
                        eprintln!("fyrtal-edge: replacement pid {child_pid} is ready; handing off and draining");
                        sd_notify(&format!("MAINPID={child_pid}\nREADY=1\n"));
                        break ("reloaded", cli.drain_timeout);
                    }
                    Err(e) => {
                        eprintln!("fyrtal-edge: zero-downtime upgrade failed ({e:#}); staying active on current binary");
                        sd_notify("STATUS=reload failed; still serving previous binary\nREADY=1\n");
                    }
                }
            }
        }
    };

    // Stop accepting new connections immediately (accept loops drain queued
    // sockets and drop listening TCP/UDP sockets here).
    let _ = shutdown_tx.send(true);
    while accept_tasks.join_next().await.is_some() {}
    watcher_task.abort();
    // The replacement, if there is one, writes the file from here on.
    let _ = stats_task.await;

    let remaining = active.count();
    if remaining > 0 && drain_secs > 0 {
        eprintln!(
            "fyrtal-edge: {reason}, draining {remaining} active connection(s) (timeout {drain_secs}s)"
        );
        // A second SIGTERM or SIGINT aborts the drain immediately so operators
        // and systemd stops are never wedged.
        tokio::select! {
            _ = tokio::time::timeout(Duration::from_secs(drain_secs), active.wait_zero()) => {}
            _ = terminate.recv() => eprintln!("fyrtal-edge: second SIGTERM received, aborting drain"),
            _ = interrupt.recv() => eprintln!("fyrtal-edge: second SIGINT received, aborting drain"),
        }
    }
    eprintln!("fyrtal-edge: {reason}, stopped ({} remaining)", active.count());
    Ok(())
}

/// If spawned by an older `fyrtal-edge` during `SIGUSR2` zero-downtime upgrade,
/// write `"OK\n"` to the inherited readiness pipe so the parent knows our
/// `SO_REUSEPORT` listeners are bound and routes are loaded.
fn signal_parent_ready() {
    let Ok(val) = std::env::var(READY_FD_ENV) else {
        return;
    };
    std::env::remove_var(READY_FD_ENV);
    let Ok(fd) = val.parse::<RawFd>() else {
        return;
    };
    if fd < 3 {
        return;
    }
    // SAFETY: `fd` was intentionally inherited from the parent's readiness pipe.
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    let _ = file.write_all(b"OK\n");
    let _ = file.flush();
}

/// Spawns the replacement `fyrtal-edge` binary with identical arguments and waits
/// up to 15 seconds for it to report ready. Returns the replacement PID on success.
async fn spawn_replacement() -> Result<u32> {
    let exe = std::env::current_exe().context("locating current fyrtal-edge binary")?;
    // On Linux, if the binary was atomically replaced via rename, `/proc/self/exe`
    // ends with `" (deleted)"`; strip that suffix to exec the newly installed file.
    let exe_str = exe.to_string_lossy();
    let target_exe = match exe_str.strip_suffix(" (deleted)") {
        Some(clean) => PathBuf::from(clean),
        None => exe,
    };

    let mut fds = [0 as RawFd; 2];
    // SAFETY: standard POSIX pipe creation.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        bail!("pipe() failed: {}", std::io::Error::last_os_error());
    }
    let (read_fd, write_fd) = (fds[0], fds[1]);
    unsafe {
        let rflags = libc::fcntl(read_fd, libc::F_GETFD);
        if rflags >= 0 {
            libc::fcntl(read_fd, libc::F_SETFD, rflags | libc::FD_CLOEXEC);
        }
    }

    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let mut cmd = Command::new(&target_exe);
    cmd.args(&args).env(READY_FD_ENV, write_fd.to_string());
    // SAFETY: only async-signal-safe fcntl in pre_exec to keep write_fd open across exec.
    unsafe {
        cmd.pre_exec(move || {
            let flags = libc::fcntl(write_fd, libc::F_GETFD);
            if flags < 0 || libc::fcntl(write_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            unsafe {
                libc::close(read_fd);
                libc::close(write_fd);
            }
            return Err(e).with_context(|| format!("spawning replacement {}", target_exe.display()));
        }
    };
    let pid = child.id();
    // Parent closes write end so read_fd sees EOF immediately if child crashes.
    unsafe { libc::close(write_fd) };

    let ready = tokio::time::timeout(
        Duration::from_secs(15),
        tokio::task::spawn_blocking(move || {
            // SAFETY: parent exclusively owns `read_fd`.
            let mut reader = unsafe { std::fs::File::from_raw_fd(read_fd) };
            let mut buf = [0u8; 16];
            let n = reader.read(&mut buf).unwrap_or(0);
            buf[..n].starts_with(b"OK")
        }),
    )
    .await;

    match ready {
        Ok(Ok(true)) => Ok(pid),
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            bail!("replacement fyrtal-edge (pid {pid}) did not become ready within 15s");
        }
    }
}

/// Sends a best-effort `sd_notify` datagram when running under systemd (`NOTIFY_SOCKET`).
fn sd_notify(msg: &str) {
    let Ok(sock_path) = std::env::var("NOTIFY_SOCKET") else {
        return;
    };
    if sock_path.is_empty() {
        return;
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(abstract_name) = sock_path.strip_prefix('@') {
            use std::os::linux::net::SocketAddrExt;
            if let Ok(addr) = std::os::unix::net::SocketAddr::from_abstract_name(abstract_name.as_bytes()) {
                if let Ok(sock) = std::os::unix::net::UnixDatagram::unbound() {
                    let _ = sock.send_to_addr(msg.as_bytes(), &addr);
                }
            }
            return;
        }
    }
    if let Ok(sock) = std::os::unix::net::UnixDatagram::unbound() {
        let _ = sock.send_to(msg.as_bytes(), &sock_path);
    }
}
