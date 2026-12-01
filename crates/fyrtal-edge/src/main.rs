//! fyrtal-edge: where public traffic enters.
//!
//! See the library documentation for what it does. This file only reads the
//! command line, opens the two listeners and waits to be told to stop.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;
use fyrtal_edge::serve::{bind_reuseport, serve_http_shared, serve_tls_shared, Limits, PerIp};
use fyrtal_edge::table::{LocalPrefix, Routes, Watcher, RELOAD_EVERY};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::Semaphore;

#[derive(Parser)]
#[command(name = "fyrtal-edge", version, about)]
struct Cli {
    /// The routes file: which host names go to which pod supervisors, and the
    /// ACME challenges to answer. Read again whenever it changes.
    #[arg(long, env = "FYRTAL_EDGE_ROUTES", default_value = "/var/lib/fyrtal/edge/routes.json")]
    routes: PathBuf,
    /// Address for TLS connections, passed through to pods by server name
    #[arg(long, env = "FYRTAL_EDGE_LISTEN", default_value = "[::]:443")]
    listen: SocketAddr,
    /// Address for plain HTTP: ACME challenges and redirects to HTTPS
    #[arg(long, env = "FYRTAL_EDGE_HTTP_LISTEN", default_value = "[::]:80")]
    http_listen: SocketAddr,
    /// Connections served at once on each listener; more wait their turn
    #[arg(long, env = "FYRTAL_EDGE_MAX_CONNECTIONS", default_value_t = 20000)]
    max_connections: usize,
    /// Number of SO_REUSEPORT accept loops per listener (defaults to CPU cores, capped at 16)
    #[arg(long, env = "FYRTAL_EDGE_WORKERS")]
    workers: Option<usize>,
    /// This host's IPv6 /64 pod prefix; when set, local pods are preferred before remote hosts
    #[arg(long, env = "FYRTAL_POD_PREFIX")]
    local_prefix: Option<String>,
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

    // The table is loaded before the first connection is accepted, so a
    // restart does not turn away names that are in the file.
    let routes = Routes::default();
    let mut watcher = Watcher::new(cli.routes, routes.clone());
    watcher.poll().await;
    tokio::spawn(watcher.run(RELOAD_EVERY));

    let limits = Limits::default();
    let tls_slots = Arc::new(Semaphore::new(max_connections));
    let tls_per_ip = Arc::new(PerIp::default());
    for listener in tls_listeners {
        tokio::spawn(serve_tls_shared(
            listener,
            routes.clone(),
            limits,
            tls_slots.clone(),
            tls_per_ip.clone(),
            local_prefix,
        ));
    }
    let http_slots = Arc::new(Semaphore::new(max_connections));
    let http_per_ip = Arc::new(PerIp::default());
    for listener in http_listeners {
        tokio::spawn(serve_http_shared(
            listener,
            routes.clone(),
            limits,
            http_slots.clone(),
            http_per_ip.clone(),
        ));
    }
    eprintln!(
        "fyrtal-edge: listening on {} (TLS) and {} (HTTP) across {} SO_REUSEPORT workers{}",
        cli.listen,
        cli.http_listen,
        workers,
        if local_prefix.is_some() { " (local-host preference enabled)" } else { "" },
    );

    let stopped_by = stop_signal().await?;
    eprintln!("fyrtal-edge: {stopped_by}, stopping");
    Ok(())
}

/// Waits until the process is asked to stop and says by what.
async fn stop_signal() -> Result<&'static str> {
    let mut terminate = signal(SignalKind::terminate()).context("watching for SIGTERM")?;
    let mut interrupt = signal(SignalKind::interrupt()).context("watching for SIGINT")?;
    Ok(tokio::select! {
        _ = terminate.recv() => "terminated",
        _ = interrupt.recv() => "interrupted",
    })
}
