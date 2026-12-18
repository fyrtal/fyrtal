//! `fyrtal-wasm`: host daemon running scale-to-zero WASI 0.2 / Spin functions.
//!
//! Watches `<runtime_dir>/desired.json` written atomically by `fyrtal-agent`,
//! pulls & AOT-compiles any new OCI Wasm components, swaps the active routing
//! table with zero dropped requests, and reports function readiness & metrics
//! back to `<runtime_dir>/status.json`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use fyrtal_spec::func::FunctionSpec;
use fyrtal_spec::pod::{MESH_PORT, PUBLIC_PORT};
use serde::{Deserialize, Serialize};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::Semaphore;

use fyrtal_wasm::control;
use fyrtal_wasm::data::DataBindings;
use fyrtal_wasm::engine::WasmEngine;
use fyrtal_wasm::logs::FunctionLog;
use fyrtal_wasm::oci::{self, RegistryAuth};
use fyrtal_wasm::outbound::{build_mesh_client_config, OutboundPolicy};
use fyrtal_wasm::runtime::{self, FunctionStats, HostState, LoadedFunction};
use wasmtime::component::Linker;
use fyrtal_wasm::serve::{
    self, build_mesh_acceptor, build_public_acceptor, MeshCertEntry, PublicCertEntry, RouterTable,
    SharedRouter,
};

const RELOAD_EVERY: Duration = Duration::from_secs(1);

#[derive(Parser)]
#[command(name = "fyrtal-wasm", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the host-side Wasm function daemon until SIGTERM/SIGINT
    Run {
        /// Persistent directory for OCI blobs, AOT `.cwasm` cache, and JSONL function logs
        #[arg(long, env = "FYRTAL_WASM_STATE_DIR", default_value = "/var/lib/fyrtal/wasm")]
        state_dir: PathBuf,
        /// Memory-backed directory where `fyrtal-agent` writes `desired.json` (with secrets) and reads `status.json`
        #[arg(long, env = "FYRTAL_WASM_RUNTIME_DIR", default_value = "/run/fyrtal/wasm")]
        runtime_dir: PathBuf,
        /// IP address to bind `:8443` (public TLS) and `:7443` (project mTLS)
        #[arg(long, env = "FYRTAL_WASM_LISTEN_IP", default_value = "::1")]
        listen_ip: IpAddr,
        /// Override public TLS port (default 8443)
        #[arg(long, default_value_t = PUBLIC_PORT)]
        public_port: u16,
        /// Override project mTLS port (default 7443)
        #[arg(long, default_value_t = MESH_PORT)]
        mesh_port: u16,
        /// Maximum log file size per function before rotation
        #[arg(long, default_value_t = 10 * 1024 * 1024)]
        log_max_bytes: u64,
        /// Rotated log files kept per function
        #[arg(long, default_value_t = 5)]
        log_keep: usize,
    },
}

/// Desired-state file written atomically by `fyrtal-agent` into `<runtime_dir>/desired.json`.
#[derive(Default, Deserialize)]
struct DesiredFile {
    #[serde(default)]
    generation: i64,
    #[serde(default)]
    functions: Vec<FunctionSpec>,
    /// Ids in `functions` that a deploy is still bringing up: pulled, compiled and reported in
    /// `status.json`, but given no hostname, identity or name until the control plane activates them.
    #[serde(default)]
    standby: HashSet<String>,
    /// Function id -> secret map (`NAME -> value`).
    #[serde(default)]
    secrets: HashMap<String, BTreeMap<String, String>>,
    /// Function id -> registry credentials for pulling its image.
    #[serde(default)]
    registry: HashMap<String, RegistryAuth>,
    /// Function id -> dependency name -> target `[ipv6]:7443` mesh endpoints.
    #[serde(default)]
    endpoints: HashMap<String, HashMap<String, Vec<String>>>,
    /// Function id -> allowed caller mTLS identities.
    #[serde(default)]
    access: HashMap<String, Vec<String>>,
    /// Function id -> project mTLS certificate bundle (`ca_pem`, `cert_pem`, `key_pem`).
    #[serde(default)]
    mesh_certs: HashMap<String, MeshCertEntry>,
    /// Function id -> public TLS certificates for its hostnames.
    #[serde(default)]
    public_certs: HashMap<String, Vec<PublicCertEntry>>,
    /// Hex-encoded Fyrtal edge PROXY v2 HMAC key (from `edge.json`).
    #[serde(default)]
    edge_key_hex: Option<String>,
    /// Optional previous edge HMAC key accepted during key rotation overlap.
    #[serde(default)]
    previous_edge_key_hex: Option<String>,
}

#[derive(Serialize)]
struct StatusFile {
    generation: i64,
    functions: HashMap<String, FunctionStatus>,
}

#[derive(Serialize)]
struct FunctionStatus {
    phase: String,
    health: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    requests_total: u64,
    errors_total: u64,
    timeouts_total: u64,
    oom_total: u64,
}

type FileStamp = (SystemTime, u64, u64);

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let m = fs::metadata(path).ok()?;
    Some((m.modified().ok()?, m.len(), m.ino()))
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

#[tokio::main]
async fn main() -> ExitCode {
    fyrtal_pki::tls::install_mtls_default_provider();
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("fyrtal-wasm: error: {e:#}");
            ExitCode::from(1)
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    let Cmd::Run {
        state_dir,
        runtime_dir,
        listen_ip,
        public_port,
        mesh_port,
        log_max_bytes,
        log_keep,
    } = cli.command;

    fs::create_dir_all(&state_dir).with_context(|| format!("creating {}", state_dir.display()))?;
    fs::create_dir_all(&runtime_dir)
        .with_context(|| format!("creating {}", runtime_dir.display()))?;

    let engine = WasmEngine::new(state_dir.join("cache"))?;
    let _ticker = engine.spawn_epoch_ticker();
    let linker = Arc::new(engine.build_linker()?);
    let router: SharedRouter = Arc::new(RwLock::new(Arc::new(RouterTable::default())));

    let public_addr = SocketAddr::new(listen_ip, public_port);
    let mesh_addr = SocketAddr::new(listen_ip, mesh_port);

    let pub_task = tokio::spawn(serve::run_public_listener(
        public_addr,
        Arc::clone(&router),
        engine.clone(),
        Arc::clone(&linker),
    ));
    let mesh_task = tokio::spawn(serve::run_mesh_listener(
        mesh_addr,
        Arc::clone(&router),
        engine.clone(),
        Arc::clone(&linker),
    ));
    let ctrl_task = tokio::spawn(control::run_control_socket(
        runtime_dir.join("control.sock"),
        Arc::clone(&router),
        engine.clone(),
        Arc::clone(&linker),
    ));

    eprintln!(
        "fyrtal-wasm: listening on public={public_addr}, mesh={mesh_addr}, state={}, runtime={}",
        state_dir.display(),
        runtime_dir.display()
    );

    let desired_path = runtime_dir.join("desired.json");
    let status_path = runtime_dir.join("status.json");
    let logs_dir = state_dir.join("logs");
    let cache_dir = state_dir.join("cache");
    let http_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()?;

    let mut last_stamp: Option<FileStamp> = None;
    let mut last_gen: i64 = 0;
    let mut last_errors: HashMap<String, String> = HashMap::new();

    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    let mut tick = tokio::time::interval(RELOAD_EVERY);

    loop {
        tokio::select! {
            _ = sigterm.recv() => {
                eprintln!("fyrtal-wasm: received SIGTERM, shutting down");
                break;
            }
            _ = sigint.recv() => {
                eprintln!("fyrtal-wasm: received SIGINT, shutting down");
                break;
            }
            _ = tick.tick() => {
                let stamp = file_stamp(&desired_path);
                if stamp.is_some() && stamp != last_stamp {
                    match reload(
                        &desired_path,
                        &http_client,
                        &engine,
                        &cache_dir,
                        &logs_dir,
                        log_max_bytes,
                        log_keep,
                        listen_ip,
                        &linker,
                        &router,
                    ).await {
                        Ok((gen, errs)) => {
                            last_stamp = stamp;
                            last_gen = gen;
                            last_errors = errs;
                        }
                        Err(e) => {
                            eprintln!("fyrtal-wasm: failed reloading {}: {e:#}", desired_path.display());
                        }
                    }
                }
                let _ = write_status(&status_path, last_gen, &router, &last_errors);
            }
        }
    }

    pub_task.abort();
    mesh_task.abort();
    ctrl_task.abort();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn reload(
    desired_path: &Path,
    client: &reqwest::Client,
    engine: &WasmEngine,
    cache_dir: &Path,
    logs_dir: &Path,
    log_max_bytes: u64,
    log_keep: usize,
    listen_ip: IpAddr,
    linker: &Linker<HostState>,
    router: &SharedRouter,
) -> Result<(i64, HashMap<String, String>)> {
    let raw = fs::read(desired_path).with_context(|| format!("reading {}", desired_path.display()))?;
    let desired: DesiredFile = serde_json::from_slice(&raw).context("parsing desired.json")?;
    let prev = router.read().unwrap().clone();

    let mut next = RouterTable::default();
    if let Some(k) = desired.edge_key_hex.as_deref().and_then(decode_hex) {
        next.edge_keys.push(k);
    }
    if let Some(prev) = desired.previous_edge_key_hex.as_deref().and_then(decode_hex) {
        if !next.edge_keys.contains(&prev) {
            next.edge_keys.push(prev);
        }
    }
    let mut all_public_certs: Vec<PublicCertEntry> = Vec::new();
    let mut errors: HashMap<String, String> = HashMap::new();

    for spec in desired.functions {
        let id = spec.id.clone();
        if let Err(e) = spec.validate() {
            errors.insert(id, format!("invalid spec: {e}"));
            continue;
        }
        // An id names one spec and one image, so a function that is already loaded is kept as
        // it is: a reload neither re-pulls it nor depends on its registry being reachable.
        let (digest, component) = if let Some(old) = prev.functions.get(&id) {
            (old.digest.clone(), Arc::clone(&old.component))
        } else {
            let pulled = match oci::pull_wasm(client, &spec.image, desired.registry.get(&id), cache_dir).await {
                Ok(p) => p,
                Err(e) => {
                    errors.insert(id, format!("pulling {}: {e:#}", spec.image));
                    continue;
                }
            };
            let component = match engine.load_or_compile(&pulled.sha256, &pulled.wasm_path).await {
                Ok(c) => c,
                Err(e) => {
                    errors.insert(id, format!("compiling {}: {e:#}", spec.image));
                    continue;
                }
            };
            if let Err(e) = runtime::check_component(linker, &component) {
                errors.insert(id, format!("{} cannot run here: {e:#}", spec.image));
                continue;
            }
            (pulled.sha256, component)
        };
        let standby = desired.standby.contains(&id);

        let mesh_tls = desired.mesh_certs.get(&id).and_then(|mc| {
            build_mesh_client_config(&mc.ca_pem, &mc.cert_pem, &mc.key_pem).ok()
        });
        if let Some(mc) = desired.mesh_certs.get(&id).filter(|_| !standby) {
            match build_mesh_acceptor(mc) {
                Ok(acc) => {
                    next.mesh_acceptors.insert(spec.identity.to_ascii_lowercase(), acc);
                }
                Err(e) => {
                    errors.insert(id.clone(), format!("project mTLS certificate cannot be used: {e:#}"));
                }
            }
        }

        let fn_endpoints = desired.endpoints.get(&id).cloned().unwrap_or_default();
        let fn_secrets = desired.secrets.get(&id).cloned().unwrap_or_default();
        let data = DataBindings::new(
            &spec.databases,
            &fn_endpoints,
            &fn_secrets,
            mesh_tls.clone(),
            spec.timeout_ms,
        );
        let outbound = match OutboundPolicy::new(
            spec.uses.clone(),
            fn_endpoints,
            mesh_tls,
            &spec.egress,
        ) {
            Ok(p) => p.with_host_address(listen_ip),
            Err(e) => {
                errors.insert(id, format!("outbound policy: {e}"));
                continue;
            }
        };

        let log = FunctionLog::open(logs_dir, &id, log_max_bytes, log_keep).ok();
        let stats = prev
            .functions
            .get(&id)
            .map(|old| Arc::clone(&old.stats))
            .unwrap_or_else(|| Arc::new(FunctionStats::default()));

        if let Some(certs) = desired.public_certs.get(&id).filter(|_| !standby) {
            for c in certs {
                next.by_hostname.insert(c.hostname.to_ascii_lowercase(), id.clone());
                all_public_certs.push(c.clone());
            }
        }
        if standby {
            next.standby.insert(id.clone());
        } else {
            next.by_identity.insert(spec.identity.to_ascii_lowercase(), id.clone());
        }

        let loaded = Arc::new(LoadedFunction {
            semaphore: Arc::new(Semaphore::new(spec.max_concurrency as usize)),
            spec,
            digest,
            component,
            secrets: fn_secrets,
            outbound,
            data,
            allowed_callers: desired.access.get(&id).cloned().unwrap_or_default(),
            log,
            stats,
        });
        next.functions.insert(id, loaded);
    }

    let (public_acceptor, rejected) = build_public_acceptor(&all_public_certs)?;
    next.public_acceptor = public_acceptor;
    for (hostname, why) in rejected {
        if let Some(id) = next.by_hostname.remove(&hostname.to_ascii_lowercase()) {
            errors.insert(id, format!("public certificate for {hostname} cannot be used: {why}"));
        }
    }
    *router.write().unwrap() = Arc::new(next);
    Ok((desired.generation, errors))
}

fn write_status(
    path: &Path,
    generation: i64,
    router: &SharedRouter,
    errors: &HashMap<String, String>,
) -> Result<()> {
    let table = router.read().unwrap().clone();
    let mut functions = HashMap::new();
    for (id, f) in &table.functions {
        let err = errors.get(id).cloned();
        functions.insert(
            id.clone(),
            FunctionStatus {
                phase: "running".into(),
                health: if err.is_none() { "healthy".into() } else { "degraded".into() },
                digest: Some(f.digest.clone()),
                error: err,
                requests_total: f.stats.requests_total.load(Ordering::Relaxed),
                errors_total: f.stats.errors_total.load(Ordering::Relaxed),
                timeouts_total: f.stats.timeouts_total.load(Ordering::Relaxed),
                oom_total: f.stats.oom_total.load(Ordering::Relaxed),
            },
        );
    }
    for (id, err) in errors {
        functions.entry(id.clone()).or_insert_with(|| FunctionStatus {
            phase: "failed".into(),
            health: "unhealthy".into(),
            digest: None,
            error: Some(err.clone()),
            requests_total: 0,
            errors_total: 0,
            timeouts_total: 0,
            oom_total: 0,
        });
    }
    let body = serde_json::to_vec_pretty(&StatusFile { generation, functions })?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, body)?;
    fs::rename(&tmp, path)?;
    Ok(())
}
