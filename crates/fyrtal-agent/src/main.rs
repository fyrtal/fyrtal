//! fyrtal-agent: one per host.
//!
//! It asks the control plane which pods this host should run, keeps a copy of the
//! answer on disk, starts and stops supervisors to match it, and reports what the
//! pods are doing.
//!
//! The copy on disk is what makes a host independent: after a reboot the agent
//! brings the pods back from it without waiting for the control plane.
//!
//! Every exchange with the control plane is mutual TLS. The agent trusts only
//! the platform CA it was installed with, and proves which host it is with a
//! certificate. All private keys, the host's and the pods', are generated here
//! and never leave the machine: only signing requests are sent.

mod blobs;
mod firewall;
mod logtail;
mod pods;
mod proxy;
mod terminal;
mod volumes;

use std::fs;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use clap::Parser;
use fyrtal_spec::func::FunctionSpec;
use fyrtal_spec::pod::PodSpec;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::Mutex;

use crate::pods::{Pods, Private};
use crate::volumes::Volumes;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const LONG_POLL_SECS: u64 = 25;
const STATUS_EVERY: Duration = Duration::from_secs(3);
const RETRY_AFTER: Duration = Duration::from_secs(3);
/// The host certificate lasts seven days and is replaced daily, like pod certificates.
const RENEW_HOST_CERTIFICATE_AFTER: Duration = Duration::from_secs(24 * 3600);

#[derive(Parser)]
#[command(name = "fyrtal-agent", version, about)]
struct Cli {
    /// HTTPS address of the control plane's listener for agents
    #[arg(long, env = "FYRTAL_CONTROL_URL")]
    control_url: String,
    /// The platform CA certificate. The control plane is trusted only if its
    /// certificate was issued by this CA.
    #[arg(long, env = "FYRTAL_CONTROL_CA")]
    control_ca: PathBuf,
    /// Shared secret used to register this host
    #[arg(long, env = "FYRTAL_ENROLL_TOKEN", hide_env_values = true)]
    enroll_token: String,
    /// Host name; defaults to the system hostname
    #[arg(long, env = "FYRTAL_HOST_NAME")]
    name: Option<String>,
    /// Zone this host belongs to
    #[arg(long, env = "FYRTAL_ZONE")]
    zone: String,
    /// Host role: `compute` (runs pods and optional edge) or `edge` (decoupled edge node, takes no pods)
    #[arg(long, env = "FYRTAL_ROLE", default_value = "compute")]
    role: String,
    /// Operator labels for hardware classes, comma-separated `key=value` pairs (e.g. `class=gpu-l4,nvme=true`)
    #[arg(long, env = "FYRTAL_LABELS", value_delimiter = ',')]
    labels: Vec<String>,
    /// The /64 routed to this host, from which pods get their addresses (required for `compute`, omitted for `edge`)
    #[arg(long, env = "FYRTAL_POD_PREFIX", default_value = "")]
    pod_prefix: String,
    #[arg(long, env = "FYRTAL_STATE_DIR", default_value = "/var/lib/fyrtal")]
    state_dir: PathBuf,
    /// Where supervisors store memory-backed runtime files (`env`, `control.sock`).
    #[arg(long, env = "FYRTAL_RUNTIME_DIR", default_value = "/run/fyrtal/pods")]
    runtime_dir: PathBuf,
    /// Directory on a snapshot-capable filesystem where pods' volumes live.
    /// Without it this host cannot run pods that need a volume.
    #[arg(long, env = "FYRTAL_VOLUME_POOL")]
    volume_pool: Option<PathBuf>,
    /// Run although the pool cannot hold volumes to their declared size.
    /// For development only: any project could then fill the pool for all others.
    #[arg(long)]
    unlimited_volumes: bool,
    /// Seconds between snapshots of every volume
    #[arg(long, env = "FYRTAL_SNAPSHOT_EVERY", default_value_t = 300)]
    snapshot_every: u64,
    /// Snapshots kept per volume; older ones are deleted
    #[arg(long, env = "FYRTAL_SNAPSHOT_KEEP", default_value_t = 288)]
    snapshot_keep: usize,
    /// Name servers for pods, separated by commas. Without this: the host's own,
    /// leaving out those only the host can reach, or failing that a public resolver.
    #[arg(long, env = "FYRTAL_POD_DNS", value_delimiter = ',')]
    pod_dns: Vec<String>,
    /// Address ranges pods may not connect to, besides private ones, separated by commas.
    /// The network the hosts themselves are in belongs here.
    #[arg(long, env = "FYRTAL_POD_DENY", value_delimiter = ',')]
    pod_deny: Vec<String>,
    /// Let pods connect to private address ranges. For development only.
    #[arg(long)]
    pods_reach_private: bool,
    /// Allow pods to make outbound connections on TCP port 25 (SMTP).
    #[arg(long, env = "FYRTAL_PODS_ALLOW_SMTP")]
    pods_allow_smtp: bool,
    /// Maximum concurrent tracked outbound connections per pod (0 disables the cap).
    #[arg(long, env = "FYRTAL_POD_MAX_CONNS", default_value_t = firewall::DEFAULT_MAX_CONNS_PER_POD)]
    pod_max_conns: u32,
    /// Per-pod network bandwidth ceiling in Mbit/s for ingress and egress (0 disables shaping).
    #[arg(long, env = "FYRTAL_POD_NET_MBIT", default_value_t = 250)]
    pod_net_mbit: u32,
    /// Container runtime backend passed to supervisors: `podman`, `crun`, or `youki`.
    #[arg(long, env = "FYRTAL_RUNTIME", default_value = "podman")]
    runtime: String,
    /// Optional btrfs directory for quota-capped direct OCI writable rootfs overlays.
    #[arg(long, env = "FYRTAL_ROOTFS_POOL")]
    rootfs_pool: Option<PathBuf>,
    /// Optional unprivileged user for supervisor TLS/HTTP/mTLS proxy subprocesses.
    #[arg(long, env = "FYRTAL_PROXY_USER")]
    proxy_user: Option<String>,
    /// Hours before unused images in the image store are garbage-collected (0 disables).
    #[arg(long, env = "FYRTAL_IMAGE_GC_HOURS", default_value_t = 24)]
    image_gc_hours: u64,
    /// Maximum disk budget in GiB for the direct OCI image store; LRU inactive images
    /// are evicted first when exceeded (0 disables size cap).
    #[arg(long, env = "FYRTAL_IMAGE_STORE_MAX_GB", default_value_t = 20)]
    image_store_max_gb: u64,
    /// Registry pull-through mirrors (`docker.io=https://mirror.gcr.io`), comma-separated.
    #[arg(long, env = "FYRTAL_REGISTRY_MIRRORS", value_delimiter = ',')]
    registry_mirror: Vec<String>,
    /// Optional address to serve verified local OCI blobs over Platform CA mTLS to peer hosts
    /// (e.g. `[::]:7446`).
    #[arg(long, env = "FYRTAL_BLOB_PEER_LISTEN")]
    blob_peer_listen: Option<std::net::SocketAddr>,
    /// Peer host blob cache URLs (`https://[fd00::2]:7446`), comma-separated.
    #[arg(long, env = "FYRTAL_BLOB_PEERS", value_delimiter = ',')]
    blob_peers: Vec<String>,
    /// Allow private/loopback registry hosts and auth realms (development only).
    #[arg(long, env = "FYRTAL_ALLOW_PRIVATE_REGISTRIES")]
    allow_private_registries: bool,
    #[arg(long, default_value = "fyrtal-supervisor")]
    supervisor: String,
    #[arg(long, default_value = "podman")]
    podman: String,
    /// Memory-backed directory shared with `fyrtal-wasm` (`desired.json`, `status.json`, `certs/`).
    #[arg(long, env = "FYRTAL_WASM_RUNTIME_DIR", default_value = "/run/fyrtal/wasm")]
    wasm_runtime_dir: PathBuf,
    /// Persistent directory where `fyrtal-wasm` stores OCI blobs, `.cwasm` cache, and function logs.
    #[arg(long, env = "FYRTAL_WASM_STATE_DIR", default_value = "/var/lib/fyrtal/wasm")]
    wasm_state_dir: PathBuf,
    /// Explicitly advertise that this compute host runs `fyrtal-wasm` (also auto-detected if `<wasm_runtime_dir>/status.json` exists).
    #[arg(long, env = "FYRTAL_WASM")]
    wasm: bool,
}

/// The pods the control plane wants here, and the generation that set describes.
#[derive(Serialize, Deserialize)]
struct Desired {
    generation: i64,
    pods: Vec<PodSpec>,
    /// Serverless Wasm functions assigned to this host's `fyrtal-wasm` daemon.
    #[serde(default)]
    functions: Vec<FunctionSpec>,
    /// Ids in `functions` a deploy is still bringing up: loaded by `fyrtal-wasm`, not yet serving.
    standby_functions: Vec<String>,
    /// Per pod, the addresses of each service it uses.
    #[serde(default)]
    endpoints: std::collections::HashMap<String, Value>,
    /// Per pod: who may open connections to it.
    #[serde(default)]
    access: std::collections::HashMap<String, Value>,
    /// Per pod: whom it scrapes and who may scrape it.
    #[serde(default)]
    scrape: std::collections::HashMap<String, Value>,
    /// Per pod: where its logs are sent.
    #[serde(default)]
    logs: std::collections::HashMap<String, Value>,
    /// The volumes this host should hold.
    #[serde(default)]
    volumes: Vec<VolumeWant>,
    /// What the host's edge routes public connections by, and the generation
    /// of that table. It changes independently of the pods.
    #[serde(default)]
    edge: Value,
    #[serde(default = "no_generation")]
    edge_generation: i64,
    /// Secret values, registry credentials and public keys per pod. Never
    /// written as they are: on disk they exist only inside `private_sealed`.
    #[serde(skip)]
    private: Private,
    /// `private`, encrypted with this host's key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    private_sealed: Option<String>,
}

fn no_generation() -> i64 {
    -1
}

#[derive(Serialize, Deserialize, Clone)]
struct VolumeWant {
    id: String,
    size_mb: u64,
    #[serde(default)]
    uid: Option<u32>,
    #[serde(default)]
    gid: Option<u32>,
    /// The latest restore asked for, if any was.
    #[serde(default)]
    restore: Option<RestoreWant>,
}

#[derive(Serialize, Deserialize, Clone)]
struct RestoreWant {
    /// Counts the restores asked for on this volume; one is carried out once.
    id: u64,
    snapshot_ms: u64,
}

/// Context under which an agent seals its copy of the secrets.
const SECRETS_CONTEXT: &str = "agent-secrets";

impl Desired {
    fn seal_secrets(&mut self, key: &fyrtal_seal::Key) -> Result<()> {
        self.private_sealed = if self.private.is_empty() {
            None
        } else {
            Some(key.seal(&serde_json::to_vec(&self.private)?, SECRETS_CONTEXT)?)
        };
        Ok(())
    }

    /// Restores `secrets` after loading from disk.
    fn open_secrets(&mut self, key: &fyrtal_seal::Key) {
        let Some(sealed) = &self.private_sealed else {
            return;
        };
        match key.open(sealed, SECRETS_CONTEXT).and_then(|bytes| Ok(serde_json::from_slice(&bytes)?)) {
            Ok(private) => self.private = private,
            Err(e) => {
                // Pods that need secrets will not start until the control plane sends
                // them again. Forgetting the generation makes the next sync ask for
                // everything, secrets included, instead of "anything new since N?".
                eprintln!("fyrtal-agent: cannot open the stored secrets ({e:#}); asking the control plane again");
                self.generation = -1;
            }
        }
    }
}

/// The key this host seals its copy of secrets with. Created on first start.
fn host_key(state_dir: &Path) -> Result<fyrtal_seal::Key> {
    let path = state_dir.join("host-secrets.key");
    if let Ok(text) = fs::read_to_string(&path) {
        return fyrtal_seal::Key::from_hex(&text).with_context(|| format!("{} is damaged", path.display()));
    }
    let key = fyrtal_seal::Key::generate()?;
    write_private(&path, key.to_hex().as_bytes())?;
    Ok(key)
}

struct Agent {
    cli: Cli,
    host_key: fyrtal_seal::Key,
    pods: Mutex<Pods>,
    /// `None` when the host has no volume pool.
    volumes: Mutex<Option<Volumes>>,
    desired: Mutex<Desired>,
    /// HTTP client carrying the host's certificate. Rebuilt after every renewal.
    client: Mutex<Option<reqwest::Client>>,
    /// How many requests for a pod's log are read at once. More wait their turn, so
    /// many people looking at logs cannot take the host's disk and processors.
    log_readers: Arc<tokio::sync::Semaphore>,
    /// Wakes `report_loop` immediately when a pod changes phase or health.
    status_wake: Arc<tokio::sync::Notify>,
}

/// Requests for logs answered at the same time on one host.
const LOG_READERS: usize = 8;

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<()> {
    fyrtal_pki::tls::install_mtls_default_provider();
    let cli = Cli::parse();
    if !cli.control_url.starts_with("https://") {
        bail!("--control-url must be an https:// address");
    }
    if !matches!(cli.role.as_str(), "compute" | "edge") {
        bail!("--role must be 'compute' or 'edge'");
    }
    let is_edge_only = cli.role == "edge";
    if !is_edge_only && cli.pod_prefix.is_empty() {
        bail!("--pod-prefix is required for compute hosts");
    }
    fs::create_dir_all(&cli.state_dir)
        .with_context(|| format!("creating {}", cli.state_dir.display()))?;
    if !is_edge_only {
        prepare_delegated_cgroup();
        enable_forwarding();
        // Isolation between pods rests on these rules, so without them no pod is started.
        let egress = firewall::Egress {
            allow_private: cli.pods_reach_private,
            allow_smtp: cli.pods_allow_smtp,
            max_conns_per_pod: cli.pod_max_conns,
            deny: cli.pod_deny.iter().filter(|r| !r.is_empty()).cloned().collect(),
        };
        firewall::install(&egress).context("installing the host firewall")?;
        // Every supervisor started from here inherits runtime, DNS, proxy user, and bandwidth settings.
        let dns = pod_dns(&cli.pod_dns);
        std::env::set_var("FYRTAL_POD_DNS", dns.join(","));
        std::env::set_var("FYRTAL_POD_NET_MBIT", cli.pod_net_mbit.to_string());
        std::env::set_var("FYRTAL_RUNTIME", &cli.runtime);
        if let Some(pool) = &cli.rootfs_pool {
            std::env::set_var("FYRTAL_ROOTFS_POOL", pool);
        }
        if let Some(user) = cli.proxy_user.as_deref().filter(|u| !u.trim().is_empty()) {
            std::env::set_var("FYRTAL_PROXY_USER", user);
        }
        let mirrors: Vec<String> = cli
            .registry_mirror
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !mirrors.is_empty() {
            fyrtal_spec::pod::parse_registry_mirrors(&mirrors)?;
            std::env::set_var("FYRTAL_REGISTRY_MIRRORS", mirrors.join(","));
        }
        let peers: Vec<String> = cli
            .blob_peers
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !peers.is_empty() {
            std::env::set_var("FYRTAL_BLOB_PEERS", peers.join(","));
            std::env::set_var("FYRTAL_BLOB_PEER_CA", &cli.control_ca);
            std::env::set_var("FYRTAL_BLOB_PEER_CERT", cli.state_dir.join("host-identity.pem"));
        }
        if cli.allow_private_registries {
            std::env::set_var("FYRTAL_ALLOW_PRIVATE_REGISTRIES", "true");
        }
    } else {
        eprintln!("fyrtal-agent: running as dedicated edge node (no pods will be placed here)");
    }

    let host_key = host_key(&cli.state_dir).context("preparing the host's key for secrets")?;
    let mut desired = load_json::<Desired>(&cli.state_dir.join("desired.json")).unwrap_or(Desired {
        // No generation yet: the first answer from the control plane always applies.
        generation: -1,
        pods: Vec::new(),
        functions: Vec::new(),
        standby_functions: Vec::new(),
        endpoints: Default::default(),
        access: Default::default(),
        scrape: Default::default(),
        logs: Default::default(),
        volumes: Vec::new(),
        edge: Value::Null,
        edge_generation: -1,
        private: Default::default(),
        private_sealed: None,
    });
    desired.open_secrets(&host_key);
    let volumes = match &cli.volume_pool {
        Some(pool) => Some(Volumes::open(pool, !cli.unlimited_volumes)?),
        None => None,
    };
    let proxy_gid = cli
        .proxy_user
        .as_deref()
        .filter(|u| !u.trim().is_empty())
        .map(lookup_user_gid)
        .transpose()?;
    let status_wake = Arc::new(tokio::sync::Notify::new());
    let pods = Pods::new(
        &cli.state_dir,
        cli.runtime_dir.clone(),
        cli.supervisor.clone(),
        cli.runtime.clone(),
        cli.podman.clone(),
        cli.volume_pool.clone(),
        cli.rootfs_pool.clone(),
        proxy_gid,
        status_wake.clone(),
    )?;
    let agent = Arc::new(Agent {
        cli,
        host_key,
        pods: Mutex::new(pods),
        volumes: Mutex::new(volumes),
        desired: Mutex::new(desired),
        client: Mutex::new(None),
        log_readers: Arc::new(tokio::sync::Semaphore::new(LOG_READERS)),
        status_wake,
    });

    // First of all, bring back what was running before, from the copy on disk.
    {
        let desired = agent.desired.lock().await;
        if !desired.pods.is_empty() {
            eprintln!(
                "fyrtal-agent: restoring {} pods from generation {} on disk",
                desired.pods.len(),
                desired.generation
            );
        }
        ensure_volumes(&mut *agent.volumes.lock().await, &desired);
        let mut pods = agent.pods.lock().await;
        write_endpoints(&pods, &desired);
        write_edge_table(&agent.cli.state_dir, &desired.edge);
        pods.reconcile(&desired.pods, &desired.private);
        agent.write_wasm_desired(&desired);
    }

    let sync = tokio::spawn(sync_loop(agent.clone()));
    let status_events = tokio::spawn(status_event_loop(agent.clone()));
    let report = tokio::spawn(report_loop(agent.clone()));
    let snapshots = tokio::spawn(snapshot_loop(agent.clone()));
    let requests = tokio::spawn(request_loop(agent.clone()));
    let image_gc = tokio::spawn(image_gc_loop(agent.clone()));
    let blob_server = agent.cli.blob_peer_listen.map(|listen| {
        let blobs_dir = agent.cli.state_dir.join("images").join("blobs").join("sha256");
        let ca_path = agent.cli.control_ca.clone();
        let id_path = agent.identity_path();
        tokio::spawn(async move {
            if let Err(e) = blobs::serve(listen, blobs_dir, ca_path, id_path).await {
                eprintln!("fyrtal-agent: peer OCI blob cache stopped: {e:#}");
            }
        })
    });

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    // Supervisors are left running on purpose: stopping the agent must not stop the pods.
    eprintln!("fyrtal-agent: stopping; pods keep running");
    sync.abort();
    status_events.abort();
    report.abort();
    snapshots.abort();
    requests.abort();
    image_gc.abort();
    if let Some(task) = blob_server {
        task.abort();
    }
    Ok(())
}

/// Moves `fyrtal-agent` into an `agent/` leaf inside its delegated cgroup v2
/// directory so controllers can be enabled for sibling `supervisors/` cgroups
/// without violating cgroup v2's "no internal processes" rule.
#[cfg(target_os = "linux")]
fn prepare_delegated_cgroup() {
    let Ok(proc_cg) = fs::read_to_string("/proc/self/cgroup") else { return };
    let Some(rel) = proc_cg.lines().find_map(|l| l.strip_prefix("0::").map(str::trim)).filter(|s| !s.is_empty() && *s != "/") else {
        return;
    };
    let dir = Path::new("/sys/fs/cgroup").join(rel.trim_start_matches('/'));
    if dir.file_name().and_then(|n| n.to_str()) == Some("agent") {
        return;
    }
    let agent_leaf = dir.join("agent");
    let supervisors = dir.join("supervisors");
    if fs::create_dir_all(&agent_leaf).is_err() || fs::create_dir_all(&supervisors).is_err() {
        return;
    }
    if fs::write(agent_leaf.join("cgroup.procs"), std::process::id().to_string()).is_err() {
        return;
    }
    for controller in ["+cpu", "+memory", "+pids"] {
        let _ = fs::write(dir.join("cgroup.subtree_control"), controller);
        let _ = fs::write(supervisors.join("cgroup.subtree_control"), controller);
    }
}

#[cfg(not(target_os = "linux"))]
fn prepare_delegated_cgroup() {}

/// Pods get routed addresses, so the host must forward IPv6.
fn enable_forwarding() {
    for (path, what) in [
        ("/proc/sys/net/ipv6/conf/all/forwarding", "IPv6 forwarding; pods will not be reachable from other hosts"),
        ("/proc/sys/net/ipv4/ip_forward", "IPv4 forwarding; pods will reach the outside over IPv6 only"),
    ] {
        if fs::read_to_string(path).map(|v| v.trim() == "1").unwrap_or(false) {
            continue;
        }
        if let Err(e) = fs::write(path, "1") {
            eprintln!("fyrtal-agent: cannot enable {what} ({e})");
        }
    }
}

/// A public resolver, used only when the host has none a pod could reach.
const FALLBACK_DNS: [&str; 2] = ["9.9.9.9", "2620:fe::fe"];

/// The name servers in a resolv.conf that a pod can reach. A server on the
/// host's own loopback, as local resolvers and container runtimes set up,
/// answers the host only; so does one in a private range, which pods may not
/// connect to.
fn usable_name_servers(resolv_conf: &str) -> Vec<String> {
    resolv_conf
        .lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        .filter_map(|rest| rest.split_whitespace().next()?.parse::<std::net::IpAddr>().ok())
        .filter(|ip| match ip {
            std::net::IpAddr::V4(v4) => !(v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()),
            std::net::IpAddr::V6(v6) => !(v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80),
        })
        .map(|ip| ip.to_string())
        .collect()
}

fn pod_dns(configured: &[String]) -> Vec<String> {
    let configured: Vec<String> = configured.iter().filter(|s| !s.trim().is_empty()).cloned().collect();
    if !configured.is_empty() {
        return configured;
    }
    let own = usable_name_servers(&fs::read_to_string("/etc/resolv.conf").unwrap_or_default());
    if !own.is_empty() {
        return own;
    }
    eprintln!("fyrtal-agent: this host's name servers cannot be reached from pods; pods will ask {}. Set --pod-dns to choose", FALLBACK_DNS.join(" and "));
    FALLBACK_DNS.iter().map(|s| s.to_string()).collect()
}

fn load_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    serde_json::from_slice(&fs::read(path).ok()?).ok()
}

/// Replaces a file in one step, readable by the owner only.
fn write_private(path: &Path, content: &[u8]) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(content)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn save_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    write_private(path, &serde_json::to_vec_pretty(value)?)
}

impl Agent {
    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.cli.control_url.trim_end_matches('/'))
    }

    /// The host's certificate and key in one file, so they are always replaced together.
    fn identity_path(&self) -> PathBuf {
        self.cli.state_dir.join("host-identity.pem")
    }

    /// A client that trusts only the platform CA, optionally presenting the host's certificate.
    fn build_client(&self, identity: Option<&[u8]>) -> Result<reqwest::Client> {
        let ca = fs::read(&self.cli.control_ca)
            .with_context(|| format!("reading the platform CA {}", self.cli.control_ca.display()))?;
        let mut builder = reqwest::Client::builder()
            .https_only(true)
            .tls_built_in_root_certs(false)
            .add_root_certificate(reqwest::Certificate::from_pem(&ca).context("the platform CA file is not a certificate")?)
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(LONG_POLL_SECS + 15));
        if let Some(pem) = identity {
            builder = builder.identity(reqwest::Identity::from_pem(pem).context("the host identity file is damaged")?);
        }
        Ok(builder.build()?)
    }

    /// The client that speaks as this host, registering the host first if needed.
    async fn client(&self) -> Result<reqwest::Client> {
        let mut cached = self.client.lock().await;
        if let Some(client) = cached.as_ref() {
            return Ok(client.clone());
        }
        let identity = match fs::read(self.identity_path()) {
            Ok(pem) => pem,
            Err(_) => self.register().await?,
        };
        let client = self.build_client(Some(&identity))?;
        *cached = Some(client.clone());
        Ok(client)
    }

    /// Registers the host and returns its new identity (certificate and key).
    async fn register(&self) -> Result<Vec<u8>> {
        let name = match &self.cli.name {
            Some(n) => n.clone(),
            None => fs::read_to_string("/proc/sys/kernel/hostname")
                .context("reading the hostname; pass --name")?
                .trim()
                .to_string(),
        };
        let mut labels = std::collections::BTreeMap::new();
        for pair in &self.cli.labels {
            if let Some((k, v)) = pair.split_once('=') {
                let (k, v) = (k.trim(), v.trim());
                if !k.is_empty() {
                    labels.insert(k.to_string(), v.to_string());
                }
            }
        }
        // The key is made here and stays here; only the request to certify it is sent.
        let request = fyrtal_pki::new_key_and_csr()?;
        let body = json!({
            "name": name,
            "zone": self.cli.zone,
            "arch": match std::env::consts::ARCH { "aarch64" => "arm64", "x86_64" => "amd64", other => other },
            "role": self.cli.role,
            "labels": labels,
            "cpu_threads": std::thread::available_parallelism().map_or(1, |n| n.get()),
            "memory_mb": memory_mb().unwrap_or(0),
            "pod_prefix": self.cli.pod_prefix,
            "volume_mb": self.volumes.lock().await.as_ref().map_or(0, |v| v.pool_mb()),
            "agent_version": VERSION,
            "wasm": self.wasm_enabled(),
            "csr_pem": request.csr_pem,
        });
        let response = self
            .build_client(None)?
            .post(self.url("/v1/agent/register"))
            .bearer_auth(&self.cli.enroll_token)
            .json(&body)
            .send()
            .await?;
        if !response.status().is_success() {
            bail!("registration refused: {} {}", response.status(), response.text().await.unwrap_or_default());
        }
        let answer: Value = response.json().await?;
        let cert = answer["cert_pem"].as_str().context("the answer has no certificate")?;
        let identity = format!("{cert}{}", request.key_pem).into_bytes();
        write_private(&self.identity_path(), &identity)?;
        save_json(&self.cli.state_dir.join("agent.json"), &json!({ "host_id": answer["host_id"], "name": name }))?;
        eprintln!("fyrtal-agent: registered as host {name} ({})", answer["host_id"].as_str().unwrap_or("?"));
        Ok(identity)
    }

    /// Drops an identity the control plane no longer accepts, so the next call registers again.
    async fn forget_identity(&self) {
        *self.client.lock().await = None;
        let _ = fs::remove_file(self.identity_path());
    }

    fn identity_expired(&self) -> bool {
        let Ok(pem) = fs::read_to_string(self.identity_path()) else {
            return false;
        };
        let Ok(not_after) = fyrtal_pki::not_after(&pem) else {
            return false;
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        now >= not_after
    }

    /// Replaces the host certificate once it is a day old, with a new key.
    async fn renew_host_certificate(&self) -> Result<()> {
        let age = fs::metadata(self.identity_path())
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok());
        if !age.is_some_and(|a| a > RENEW_HOST_CERTIFICATE_AFTER) {
            return Ok(());
        }
        let request = fyrtal_pki::new_key_and_csr()?;
        let response = self
            .client()
            .await?
            .post(self.url("/v1/agent/renew"))
            .json(&json!({ "csr_pem": request.csr_pem }))
            .timeout(Duration::from_secs(10))
            .send()
            .await?;
        if !response.status().is_success() {
            bail!("renewal refused: {}", response.status());
        }
        let answer: Value = response.json().await?;
        let cert = answer["cert_pem"].as_str().context("the answer has no certificate")?;
        write_private(&self.identity_path(), format!("{cert}{}", request.key_pem).as_bytes())?;
        // The next request builds a client around the new certificate.
        *self.client.lock().await = None;
        eprintln!("fyrtal-agent: renewed the host certificate");
        Ok(())
    }

    /// One long poll. Applies the answer when the set of pods changed.
    async fn sync_once(&self) -> Result<()> {
        let client = self.client().await?;
        let (generation, edge_generation) = {
            let desired = self.desired.lock().await;
            (desired.generation, desired.edge_generation)
        };
        let response = match client
            .get(self.url("/v1/agent/desired"))
            .query(&[
                ("generation", generation.to_string()),
                ("edge", edge_generation.to_string()),
                ("wait", LONG_POLL_SECS.to_string()),
            ])
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(e) => {
                // If the host was offline past its 7-day certificate expiry, TLS handshake fails
                // before HTTP 401 can be returned; drop the expired identity so the next loop re-registers.
                if self.identity_expired() {
                    self.forget_identity().await;
                    bail!("this host's certificate expired while offline; registering again");
                }
                return Err(e.into());
            }
        };
        if response.status() == StatusCode::UNAUTHORIZED {
            self.forget_identity().await;
            bail!("the control plane no longer accepts this host's certificate; registering again");
        }
        if !response.status().is_success() {
            bail!("control plane answered {}", response.status());
        }
        let answer: Value = response.json().await?;
        // The pods and the edge's routes arrive separately, each only when it changed.
        let pods_changed = answer["changed"] == json!(true);
        let new_edge = answer.get("edge").filter(|e| e.is_object()).cloned();
        if !pods_changed && new_edge.is_none() {
            return Ok(());
        }
        let mut desired = self.desired.lock().await;
        if pods_changed {
            // Parsed strictly: a pod this agent cannot understand must not be half-applied.
            let pods: Vec<PodSpec> =
                serde_json::from_value(answer["pods"].clone()).context("answer has pods this agent cannot read")?;
            for pod in &pods {
                pod.validate().with_context(|| format!("pod {}", pod.id))?;
            }
            let functions: Vec<FunctionSpec> = if answer["functions"].is_array() {
                serde_json::from_value(answer["functions"].clone())
                    .context("answer has functions this agent cannot read")?
            } else {
                Vec::new()
            };
            for func in &functions {
                func.validate().with_context(|| format!("function {}", func.id))?;
            }
            let volumes: Vec<VolumeWant> = serde_json::from_value(answer["volumes"].clone()).unwrap_or_default();
            for v in &volumes {
                if !volumes::valid_id(&v.id) {
                    bail!("invalid volume id {:?}", v.id);
                }
            }
            desired.generation = answer["generation"].as_i64().context("answer has no generation")?;
            desired.pods = pods;
            desired.functions = functions;
            desired.standby_functions = serde_json::from_value(answer["standby_functions"].clone()).unwrap_or_default();
            desired.endpoints = serde_json::from_value(answer["endpoints"].clone()).unwrap_or_default();
            desired.access = serde_json::from_value(answer["access"].clone()).unwrap_or_default();
            desired.scrape = serde_json::from_value(answer["scrape"].clone()).unwrap_or_default();
            desired.logs = serde_json::from_value(answer["logs"].clone()).unwrap_or_default();
            desired.volumes = volumes;
            desired.private = Private {
                secrets: serde_json::from_value(answer["secrets"].clone()).unwrap_or_default(),
                registry: serde_json::from_value(answer["registry"].clone()).unwrap_or_default(),
                public: serde_json::from_value(answer["public"].clone()).unwrap_or_default(),
            };
            desired.seal_secrets(&self.host_key)?;
            eprintln!(
                "fyrtal-agent: generation {} wants {} pods, {} functions",
                desired.generation,
                desired.pods.len(),
                desired.functions.len()
            );
        }
        if let Some(edge) = new_edge {
            desired.edge = edge;
            desired.edge_generation = answer["edge_generation"].as_i64().unwrap_or(-1);
        }
        // Disk first: if the agent dies after this line, the restart applies the new set.
        save_json(&self.cli.state_dir.join("desired.json"), &*desired)?;
        drop(desired);
        self.apply().await;
        Ok(())
    }

    /// Brings the host in line with the wanted set: certificates, endpoints, supervisors.
    async fn apply(&self) {
        // Certificates first, so a new pod or function can accept connections as soon as it starts.
        // Failing to get one does not stop the pod: its supervisor waits for the file.
        self.renew_pod_certificates().await;
        self.renew_function_certificates().await;
        // Carry out any pending volume restores without holding locks across the stop-wait sleep.
        self.restore_volumes().await;
        let desired = self.desired.lock().await;
        // Volumes before pods: a pod's supervisor refuses to start without its volume.
        ensure_volumes(&mut *self.volumes.lock().await, &desired);
        let mut pods = self.pods.lock().await;
        // A pod that was never here is a new version of something: its volume is
        // kept as it is now, so a version that damages the data can be undone.
        // Tracked per pod id so waiting for an old pod to release the volume does not
        // snapshot every 3 seconds.
        if let Some(volumes) = self.volumes.lock().await.as_ref() {
            for pod in &desired.pods {
                if pods.is_known(&pod.id) || pod.volumes.is_empty() {
                    continue;
                }
                if !pods.mark_pre_start_snapshotted(&pod.id) {
                    continue;
                }
                for mount in &pod.volumes {
                    match volumes.snapshot(&mount.id) {
                        Ok(_) => eprintln!("fyrtal-agent: kept volume {} as it was before {} starts", mount.id, pod.id),
                        Err(e) => eprintln!("fyrtal-agent: no snapshot of volume {} before {} starts: {e:#}", mount.id, pod.id),
                    }
                }
            }
        }
        write_endpoints(&pods, &desired);
        write_edge_table(&self.cli.state_dir, &desired.edge);
        // Also restarts supervisors that died since the last pass.
        pods.reconcile(&desired.pods, &desired.private);
        self.write_wasm_desired(&desired);
    }

    fn wasm_enabled(&self) -> bool {
        self.cli.role != "edge"
            && (self.cli.wasm || self.cli.wasm_runtime_dir.join("status.json").exists())
    }

    /// Renews project mTLS leaf certificates for serverless Wasm functions on this host.
    async fn renew_function_certificates(&self) {
        let certs_dir = self.cli.wasm_runtime_dir.join("certs");
        let due: Vec<String> = {
            let desired = self.desired.lock().await;
            desired
                .functions
                .iter()
                .filter(|f| {
                    let path = certs_dir.join(format!("{}.json", f.id));
                    let fresh = fs::metadata(&path)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.elapsed().ok())
                        .is_some_and(|age| age < RENEW_HOST_CERTIFICATE_AFTER);
                    !fresh
                })
                .map(|f| f.id.clone())
                .collect()
        };
        if due.is_empty() {
            return;
        }
        if fs::create_dir_all(&certs_dir).is_err() {
            return;
        }
        let Ok(client) = self.client().await else {
            return;
        };
        for id in due {
            let stored: Result<()> = async {
                let request = fyrtal_pki::new_key_and_csr()?;
                let response = client
                    .post(self.url(&format!("/v1/agent/functions/{id}/certificate")))
                    .json(&json!({ "csr_pem": request.csr_pem }))
                    .timeout(Duration::from_secs(10))
                    .send()
                    .await?;
                if !response.status().is_success() {
                    bail!("control plane answered {}", response.status());
                }
                let answer: Value = response.json().await?;
                let field = |k: &str| answer[k].as_str().ok_or_else(|| anyhow!("the answer has no {k}"));
                let bundle = json!({
                    "identity": field("identity")?,
                    "ca_pem": field("ca_pem")?,
                    "cert_pem": field("cert_pem")?,
                    "key_pem": request.key_pem,
                });
                write_private(&certs_dir.join(format!("{id}.json")), &serde_json::to_vec_pretty(&bundle)?)
            }
            .await;
            match stored {
                Ok(()) => eprintln!("fyrtal-agent: stored a certificate for function {id}"),
                Err(e) => {
                    eprintln!("fyrtal-agent: cannot renew certificate for function {id}: {e:#}");
                    continue;
                }
            }
        }
    }

    /// Writes `<wasm_runtime_dir>/desired.json` atomically for `fyrtal-wasm`.
    fn write_wasm_desired(&self, desired: &Desired) {
        let desired_path = self.cli.wasm_runtime_dir.join("desired.json");
        if desired.functions.is_empty() && !desired_path.exists() && !self.wasm_enabled() {
            return;
        }
        if let Err(e) = fs::create_dir_all(&self.cli.wasm_runtime_dir) {
            eprintln!("fyrtal-agent: cannot create {}: {e}", self.cli.wasm_runtime_dir.display());
            return;
        }
        let certs_dir = self.cli.wasm_runtime_dir.join("certs");
        let mut secrets = serde_json::Map::new();
        let mut registry = serde_json::Map::new();
        let mut endpoints = serde_json::Map::new();
        let mut access = serde_json::Map::new();
        let mut mesh_certs = serde_json::Map::new();
        let mut public_certs = serde_json::Map::new();
        let active_ids: std::collections::HashSet<&str> = desired.functions.iter().map(|f| f.id.as_str()).collect();

        for f in &desired.functions {
            if let Some(s) = desired.private.secrets.get(&f.id) {
                secrets.insert(f.id.clone(), json!(s));
            }
            if let Some(r) = desired.private.registry.get(&f.id) {
                registry.insert(f.id.clone(), json!(r));
            }
            if let Some(ep) = desired.endpoints.get(&f.id) {
                endpoints.insert(f.id.clone(), ep.clone());
            }
            if let Some(callers) = desired.access.get(&f.id).and_then(|v| v.get("callers")) {
                access.insert(f.id.clone(), callers.clone());
            }
            if let Some(pub_c) = desired.private.public.get(&f.id) {
                public_certs.insert(f.id.clone(), json!(pub_c));
            }
            if let Some(cert) = load_json::<Value>(&certs_dir.join(format!("{}.json", f.id))) {
                mesh_certs.insert(f.id.clone(), cert);
            }
        }
        // Prune stale function cert bundles no longer in the desired set.
        if let Ok(entries) = fs::read_dir(&certs_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if let Some(stem) = name.to_str().and_then(|s| s.strip_suffix(".json")) {
                    if !active_ids.contains(stem) {
                        let _ = fs::remove_file(entry.path());
                    }
                }
            }
        }
        let payload = json!({
            "generation": desired.generation,
            "functions": desired.functions,
            "standby": desired.standby_functions,
            "secrets": secrets,
            "registry": registry,
            "endpoints": endpoints,
            "access": access,
            "mesh_certs": mesh_certs,
            "public_certs": public_certs,
            "edge_key_hex": desired.edge.get("key").and_then(Value::as_str),
            "previous_edge_key_hex": desired.edge.get("previous_key").and_then(Value::as_str),
        });
        let Ok(bytes) = serde_json::to_vec(&payload) else {
            return;
        };
        // Mode 0640 and the directory's group, so unprivileged `fyrtal-wasm` (group-owner of
        // `wasm_runtime_dir`) can read it. The group is set by hand and checked on every pass:
        // after a reboot this agent may create the directory before the daemon's unit has given
        // it its group and setgid bit, and a file written then would stay root's alone.
        let readable_by_daemon = |path: &Path| -> std::io::Result<()> {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let group = fs::metadata(&self.cli.wasm_runtime_dir)?.gid();
            let meta = fs::metadata(path)?;
            if meta.gid() != group {
                std::os::unix::fs::chown(path, None, Some(group))?;
            }
            if meta.mode() & 0o777 != 0o640 {
                fs::set_permissions(path, fs::Permissions::from_mode(0o640))?;
            }
            Ok(())
        };
        if fs::read(&desired_path).ok().as_deref() == Some(bytes.as_slice()) {
            if let Err(e) = readable_by_daemon(&desired_path) {
                eprintln!("fyrtal-agent: cannot set the group of {}: {e}", desired_path.display());
            }
            return;
        }
        let tmp = desired_path.with_extension("json.tmp");
        let written = (|| -> std::io::Result<()> {
            use std::io::Write;
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o640)
                .open(&tmp)?;
            file.write_all(&bytes)?;
            readable_by_daemon(&tmp)?;
            fs::rename(&tmp, &desired_path)
        })();
        if let Err(e) = written {
            eprintln!("fyrtal-agent: cannot write {}: {e}", desired_path.display());
        }
    }

    /// How full the filesystems are that this host cannot do without: where
    /// pods and their logs live, where images are kept, the volume pool and
    /// the system's own. Several of these are often one filesystem, which is
    /// then said once, under the first name.
    fn disks(&self) -> Vec<Value> {
        let mut places: Vec<(&str, PathBuf)> = vec![("pods", self.cli.state_dir.clone())];
        if let Some(pool) = &self.cli.volume_pool {
            places.push(("volumes", pool.clone()));
        }
        if let Some(pool) = &self.cli.rootfs_pool {
            places.push(("images", pool.clone()));
        }
        places.push(("images", PathBuf::from("/var/lib/containers")));
        places.push(("system", PathBuf::from("/")));
        let mut seen: Vec<u64> = Vec::new();
        let mut disks = Vec::new();
        for (what, path) in places {
            use std::os::unix::fs::MetadataExt;
            let Ok(dev) = fs::metadata(&path).map(|m| m.dev()) else {
                continue;
            };
            if seen.contains(&dev) {
                continue;
            }
            seen.push(dev);
            if let Some((size_mb, used_mb)) = filesystem_mb(&path) {
                disks.push(json!({ "what": what, "size_mb": size_mb, "used_mb": used_mb }));
            }
        }
        disks
    }

    /// Reads what this host's edge last counted, from `<state dir>/edge/stats.json`.
    /// An edge that has stopped leaves its last file behind, which says nothing
    /// about now: a file older than half a minute is not passed on.
    fn read_edge_stats(&self) -> Option<Value> {
        let stats = load_json::<Value>(&self.cli.state_dir.join("edge").join("stats.json"))?;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
        (now.saturating_sub(stats.get("at")?.as_u64()?) <= 30).then_some(stats)
    }

    /// Reads per-function status reported by `fyrtal-wasm` from `<wasm_runtime_dir>/status.json`.
    fn read_wasm_statuses(&self) -> Vec<Value> {
        let Some(status_doc) = load_json::<Value>(&self.cli.wasm_runtime_dir.join("status.json")) else {
            return Vec::new();
        };
        let Some(map) = status_doc.get("functions").and_then(Value::as_object) else {
            return Vec::new();
        };
        // The generation the daemon had loaded when it wrote this: the control plane uses it to
        // tell a report about what it just asked for from one written before.
        let generation = status_doc.get("generation").and_then(Value::as_i64).unwrap_or(0);
        map.iter()
            .filter_map(|(id, val)| {
                let mut obj = val.as_object()?.clone();
                obj.insert("id".into(), json!(id));
                obj.insert("generation".into(), json!(generation));
                Some(Value::Object(obj))
            })
            .collect()
    }

    /// Carries out restores that were asked for and not done yet. The pod using
    /// the volume is stopped first; the pass that follows starts it again on
    /// the restored data, like any pod whose supervisor is gone.
    async fn restore_volumes(&self) {
        let pending: Vec<VolumeWant> = {
            let desired = self.desired.lock().await;
            let guard = self.volumes.lock().await;
            let Some(volumes) = guard.as_ref() else {
                return;
            };
            desired
                .volumes
                .iter()
                .filter(|w| w.restore.as_ref().is_some_and(|r| r.id > volumes.restored(&w.id)))
                .cloned()
                .collect()
        };
        for want in pending {
            let Some(restore) = want.restore.as_ref() else {
                continue;
            };
            // A database needs a while to stop cleanly. Release locks while waiting so
            // heartbeats, syncs, and log requests are never stalled.
            let mut free = self.pods.lock().await.free_volume(&want.id);
            for _ in 0..90 {
                if free {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
                free = self.pods.lock().await.free_volume(&want.id);
            }
            if !free {
                eprintln!("fyrtal-agent: volume {} is still in use; its restore waits", want.id);
                continue;
            }
            let mut guard = self.volumes.lock().await;
            let Some(volumes) = guard.as_mut() else {
                return;
            };
            match volumes.restore(&want.id, restore.id, restore.snapshot_ms) {
                Ok(()) => eprintln!("fyrtal-agent: volume {} is restored to its snapshot of {}", want.id, restore.snapshot_ms),
                Err(e) => eprintln!("fyrtal-agent: cannot restore volume {}: {e:#}", want.id),
            }
            if let Err(e) = volumes.ensure(&want.id, want.size_mb, want.uid, want.gid) {
                eprintln!("fyrtal-agent: cannot prepare volume {} after its restore: {e:#}", want.id);
            }
        }
    }

    async fn renew_pod_certificates(&self) {
        let due: Vec<String> = {
            let desired = self.desired.lock().await;
            let pods = self.pods.lock().await;
            desired
                .pods
                .iter()
                .filter(|p| p.mesh.is_some() && pods.needs_certificate(&p.id))
                .map(|p| p.id.clone())
                .collect()
        };
        if due.is_empty() {
            return;
        }
        let Ok(client) = self.client().await else {
            return;
        };
        for id in due {
            let stored: Result<()> = async {
                // The pod's key is made on this host; the control plane sees only the request.
                let request = fyrtal_pki::new_key_and_csr()?;
                let response = client
                    .post(self.url(&format!("/v1/agent/pods/{id}/certificate")))
                    .json(&json!({ "csr_pem": request.csr_pem }))
                    .timeout(Duration::from_secs(10))
                    .send()
                    .await?;
                if !response.status().is_success() {
                    bail!("control plane answered {}", response.status());
                }
                let answer: Value = response.json().await?;
                let field = |k: &str| answer[k].as_str().ok_or_else(|| anyhow!("the answer has no {k}"));
                self.pods
                    .lock()
                    .await
                    .store_certificate(&id, field("cert_pem")?, &request.key_pem, field("ca_pem")?)
            }
            .await;
            match stored {
                Ok(()) => eprintln!("fyrtal-agent: stored a certificate for pod {id}"),
                // Continue so a single failing pod does not starve renewals for other pods.
                Err(e) => {
                    eprintln!("fyrtal-agent: cannot renew certificate for pod {id}: {e:#}");
                    continue;
                }
            }
        }
    }

    /// One long poll for questions from the control plane, each answered in turn.
    async fn answer_requests_once(&self) -> Result<()> {
        let client = self.client().await?;
        let response = client
            .get(self.url("/v1/agent/requests"))
            .query(&[("wait", LONG_POLL_SECS.to_string())])
            .send()
            .await?;
        if !response.status().is_success() {
            bail!("control plane answered {}", response.status());
        }
        let body: Value = response.json().await?;
        for request in body["requests"].as_array().into_iter().flatten() {
            let Some(id) = request["id"].as_str() else {
                continue;
            };
            // A connection to a pod's port, for a person's local tools; on a connection of its own.
            if request["kind"].as_str() == Some("proxy") {
                let desired = self.desired.lock().await;
                let address_of = |pod: &str| desired.pods.iter().find(|p| p.id == pod).map(|p| p.network.address);
                if let Some((proxy_id, to)) = proxy::target(request, address_of) {
                    tokio::spawn(proxy::run(client.clone(), self.cli.control_url.clone(), proxy_id, to));
                }
                continue;
            }
            // A terminal lives as long as someone uses it, on a connection of its own.
            if request["kind"].as_str() == Some("terminal") {
                tokio::spawn(terminal::run(
                    client.clone(),
                    self.cli.control_url.clone(),
                    self.cli.runtime.clone(),
                    self.cli.podman.clone(),
                    self.cli.runtime_dir.clone(),
                    request.clone(),
                ));
                continue;
            }
            // A command may take half a minute; it must not hold up requests for logs.
            if request["kind"].as_str() == Some("exec") {
                let runtime_dir = self.cli.runtime_dir.clone();
                let podman = self.cli.podman.clone();
                let request = request.clone();
                let (client, url) = (client.clone(), self.url(&format!("/v1/agent/requests/{id}")));
                tokio::spawn(async move {
                    let answer = run_in_pod(&runtime_dir, &podman, &request).await;
                    let _ = client.post(url).json(&answer).timeout(Duration::from_secs(10)).send().await;
                });
                continue;
            }
            if request["kind"].as_str() == Some("delete_volume") {
                if let Some(vol_id) = request["volume"].as_str().map(str::to_string) {
                    let free = self.pods.lock().await.free_volume(&vol_id);
                    let in_desired = self.desired.lock().await.volumes.iter().any(|v| v.id == vol_id);
                    if free && !in_desired {
                        if let Some(volumes) = self.volumes.lock().await.as_mut() {
                            if let Err(e) = volumes.remove(&vol_id) {
                                eprintln!("fyrtal-agent: cannot delete detached volume {vol_id}: {e:#}");
                            }
                        }
                    } else {
                        eprintln!("fyrtal-agent: refusing to delete volume {vol_id} while still referenced");
                    }
                }
                continue;
            }
            if request["kind"].as_str() == Some("clone_volume") {
                let source = request["source"].as_str().unwrap_or_default().to_string();
                let target = request["target"].as_str().unwrap_or_default().to_string();
                let size_mb = request["size_mb"].as_u64().unwrap_or(0);
                let uid = request["uid"].as_u64().and_then(|v| u32::try_from(v).ok());
                let gid = request["gid"].as_u64().and_then(|v| u32::try_from(v).ok());
                let answer = match self.volumes.lock().await.as_mut() {
                    Some(volumes) => match volumes.clone_from(&source, &target, size_mb, uid, gid) {
                        Ok(()) => json!({ "ok": true, "source": source, "target": target }),
                        Err(e) => json!({ "error": format!("{e:#}") }),
                    },
                    None => json!({ "error": "this host has no btrfs volume pool configured" }),
                };
                let _ = client
                    .post(self.url(&format!("/v1/agent/requests/{id}")))
                    .json(&answer)
                    .timeout(Duration::from_secs(10))
                    .send()
                    .await;
                continue;
            }
            if request["kind"].as_str() == Some("forget_images") {
                if let (Some(scope), Some(images)) = (request["scope"].as_str(), request["images"].as_array()) {
                    use sha2::{Digest, Sha256};
                    let dir = self.cli.state_dir.join("image-access");
                    for img in images.iter().filter_map(Value::as_str) {
                        let mut hasher = Sha256::new();
                        hasher.update(scope.as_bytes());
                        hasher.update([0]);
                        hasher.update(img.as_bytes());
                        let name: String = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();
                        let _ = std::fs::remove_file(dir.join(name));
                    }
                }
                continue;
            }
            if request["kind"].as_str() == Some("invoke_function") {
                let sock = self.cli.wasm_runtime_dir.join("control.sock");
                let request = request.clone();
                let (client, url) = (client.clone(), self.url(&format!("/v1/agent/requests/{id}")));
                tokio::spawn(async move {
                    let answer = invoke_wasm_function(&sock, &request).await;
                    let _ = client.post(url).json(&answer).timeout(Duration::from_secs(10)).send().await;
                });
                continue;
            }
            // A log is read in a task of its own, off the threads that serve everything else and
            // without the lock on the pods: one slow disk or one long log holds up nobody.
            if request["kind"].as_str() == Some("logs") {
                let lines = request["lines"].as_u64().unwrap_or(200).min(5000) as usize;
                let previous = request["previous"].as_bool().unwrap_or(false);
                let pod = request["pod"].as_str().unwrap_or_default().to_string();
                let pods_dir = self.cli.state_dir.join("pods");
                let wasm_logs_dir = self.cli.wasm_state_dir.join("logs");
                let readers = self.log_readers.clone();
                let (client, url) = (client.clone(), self.url(&format!("/v1/agent/requests/{id}")));
                tokio::spawn(async move {
                    let Ok(_turn) = readers.acquire().await else { return };
                    let answer = tokio::task::spawn_blocking(move || {
                        if pod.starts_with("fn-") {
                            logtail::tail_function(&wasm_logs_dir, &pod, lines)
                        } else {
                            logtail::tail_opts(&pods_dir, &pod, lines, previous)
                        }
                    })
                        .await
                        .unwrap_or_else(|_| json!({ "error": "the log could not be read" }));
                    let _ = client.post(url).json(&answer).timeout(Duration::from_secs(10)).send().await;
                });
                continue;
            }
            let answer = json!({ "error": "this agent does not know that request" });
            let _ = client
                .post(self.url(&format!("/v1/agent/requests/{id}")))
                .json(&answer)
                .timeout(Duration::from_secs(10))
                .send()
                .await;
        }
        Ok(())
    }

    async fn report_once(&self) -> Result<()> {
        self.apply().await;
        let (statuses, volumes, generation, edge_generation) = {
            let desired = self.desired.lock().await;
            let volumes: Vec<Value> = match self.volumes.lock().await.as_ref() {
                Some(v) => desired.volumes.iter().map(|want| v.status(&want.id)).collect(),
                None => Vec::new(),
            };
            (self.pods.lock().await.statuses(&desired.pods), volumes, desired.generation, desired.edge_generation)
        };
        let fn_statuses = self.read_wasm_statuses();
        let response = self
            .client()
            .await?
            .post(self.url("/v1/agent/status"))
            // The generation tells the control plane that everything up to it is
            // in place here: `apply` ran just above, with this set.
            .json(&json!({
                "agent_version": VERSION, "generation": generation, "edge_generation": edge_generation,
                "wasm": self.wasm_enabled(),
                "pods": statuses, "functions": fn_statuses, "volumes": volumes,
                "edge": self.read_edge_stats(),
                "disks": self.disks(),
            }))
            .timeout(Duration::from_secs(10))
            .send()
            .await?;
        if response.status() == StatusCode::UNAUTHORIZED {
            self.forget_identity().await;
        }
        self.renew_host_certificate().await
    }
}

/// The size of the filesystem `path` is on and how much of it is used, in MB.
/// "Used" is what an unprivileged writer cannot have: the size less what is
/// available to it, so space the filesystem keeps for root counts as used.
fn filesystem_mb(path: &Path) -> Option<(u64, u64)> {
    let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    let unit = st.f_frsize as u64;
    let size = (st.f_blocks as u64).saturating_mul(unit) / (1024 * 1024);
    let free = (st.f_bavail as u64).saturating_mul(unit) / (1024 * 1024);
    (size > 0).then(|| (size, size.saturating_sub(free)))
}

/// Invokes a loaded function via `fyrtal-wasm`'s Unix domain control socket.
async fn invoke_wasm_function(sock: &Path, request: &Value) -> Value {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let Ok(Ok(mut stream)) =
        tokio::time::timeout(Duration::from_secs(3), tokio::net::UnixStream::connect(sock)).await
    else {
        return json!({ "ok": false, "error": format!("cannot connect to fyrtal-wasm control socket {}", sock.display()) });
    };
    let mut payload = serde_json::to_vec(&json!({
        "op": "invoke",
        "function": request["function"],
        "method": request.get("method").and_then(Value::as_str).unwrap_or("POST"),
        "path": request.get("path").and_then(Value::as_str).unwrap_or("/.fyrtal/cron"),
        "headers": request.get("headers").cloned().unwrap_or_else(|| json!({})),
        "body": request.get("body").and_then(Value::as_str).unwrap_or(""),
    }))
    .unwrap_or_default();
    payload.push(b'\n');
    if let Err(e) = stream.write_all(&payload).await {
        return json!({ "ok": false, "error": format!("writing to fyrtal-wasm control socket: {e}") });
    }
    let _ = stream.flush().await;
    let mut line = String::new();
    let mut reader = BufReader::new(stream);
    match tokio::time::timeout(Duration::from_secs(35), reader.read_line(&mut line)).await {
        Ok(Ok(n)) if n > 0 => serde_json::from_str::<Value>(&line)
            .unwrap_or_else(|e| json!({ "ok": false, "error": format!("invalid reply from fyrtal-wasm: {e}") })),
        Ok(Ok(_)) => json!({ "ok": false, "error": "fyrtal-wasm closed control socket without replying" }),
        Ok(Err(e)) => json!({ "ok": false, "error": format!("reading from fyrtal-wasm: {e}") }),
        Err(_) => json!({ "ok": false, "error": "function invocation timed out waiting for fyrtal-wasm" }),
    }
}

/// Runs one command inside a pod's container and collects what it prints.
/// Prefers the pod supervisor's `control.sock` so execution stays behind the
/// `Runtime` abstraction, falling back to `podman exec` for older supervisors.
async fn run_in_pod(runtime_dir: &Path, podman: &str, request: &Value) -> Value {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    const MAX_OUTPUT: usize = 64 * 1024;
    let pod = request["pod"].as_str().unwrap_or_default();
    let command = request["command"].as_str().unwrap_or_default();
    // The id comes from the control plane; it still must not be able to name anything but a pod.
    let safe = !pod.is_empty() && pod.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !safe || command.is_empty() {
        return json!({ "error": "not a pod id or no command" });
    }
    let timeout_secs = request["timeout_secs"].as_u64().unwrap_or(30).clamp(1, 60);
    let sock = runtime_dir.join(pod).join("control.sock");
    if let Ok(Ok(mut stream)) =
        tokio::time::timeout(Duration::from_secs(2), tokio::net::UnixStream::connect(&sock)).await
    {
        let mut payload = serde_json::to_vec(&json!({
            "op": "exec",
            "command": command,
            "timeout_secs": timeout_secs,
        }))
        .unwrap_or_default();
        payload.push(b'\n');
        if stream.write_all(&payload).await.is_ok() {
            let mut line = String::new();
            let mut reader = BufReader::new(stream);
            if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(timeout_secs + 5), reader.read_line(&mut line)).await {
                if n > 0 {
                    if let Ok(answer) = serde_json::from_str::<Value>(&line) {
                        return answer;
                    }
                }
            }
        }
    }
    let limit = Duration::from_secs(timeout_secs);
    let mut child = match tokio::process::Command::new(podman)
        .args(["exec", &format!("fy-{pod}"), "sh", "-c", command])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        // A command that outlives its time must not keep running.
        .kill_on_drop(true)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return json!({ "error": format!("cannot run the command: {e}") }),
    };
    let read_capped = |stream: Option<tokio::process::ChildStdout>| async move {
        let mut buf = Vec::new();
        if let Some(s) = stream {
            let _ = s.take((MAX_OUTPUT + 1) as u64).read_to_end(&mut buf).await;
        }
        buf
    };
    let read_err_capped = |stream: Option<tokio::process::ChildStderr>| async move {
        let mut buf = Vec::new();
        if let Some(s) = stream {
            let _ = s.take((MAX_OUTPUT + 1) as u64).read_to_end(&mut buf).await;
        }
        buf
    };
    let out_fut = read_capped(child.stdout.take());
    let err_fut = read_err_capped(child.stderr.take());
    let run = async {
        let (stdout, stderr, status) = tokio::join!(out_fut, err_fut, child.wait());
        (stdout, stderr, status)
    };
    match tokio::time::timeout(limit, run).await {
        Ok((stdout, stderr, Ok(status))) => {
            let text = |bytes: &[u8]| String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_OUTPUT)]).into_owned();
            json!({
                "pod": pod,
                "exit_code": status.code(),
                "stdout": text(&stdout),
                "stderr": text(&stderr),
                "truncated": stdout.len() > MAX_OUTPUT || stderr.len() > MAX_OUTPUT,
                "timed_out": false,
            })
        }
        Ok((_, _, Err(e))) => json!({ "error": format!("cannot run the command: {e}") }),
        Err(_) => {
            let _ = child.kill().await;
            json!({ "pod": pod, "exit_code": null, "stdout": "", "stderr": "", "truncated": false, "timed_out": true })
        }
    }
}

async fn sync_loop(agent: Arc<Agent>) {
    let mut failing = false;
    loop {
        match agent.sync_once().await {
            Ok(()) => {
                if failing {
                    eprintln!("fyrtal-agent: control plane is reachable again");
                }
                failing = false;
            }
            Err(e) => {
                // Said once per outage, not once per attempt.
                if !failing {
                    eprintln!("fyrtal-agent: cannot sync with the control plane: {e:#}; pods keep running");
                }
                failing = true;
                tokio::time::sleep(RETRY_AFTER).await;
            }
        }
    }
}

async fn request_loop(agent: Arc<Agent>) {
    loop {
        // An outage is already reported by the sync loop.
        if agent.answer_requests_once().await.is_err() {
            tokio::time::sleep(RETRY_AFTER).await;
        }
    }
}

/// Listens on `<runtime_dir>/events.sock` for non-blocking Unix datagrams sent
/// by supervisors whenever a pod changes phase or health, waking `report_loop`
/// immediately instead of waiting up to `STATUS_EVERY` (3s).
async fn status_event_loop(agent: Arc<Agent>) {
    use std::os::unix::fs::PermissionsExt;
    let dir = &agent.cli.runtime_dir;
    if fs::create_dir_all(dir).is_err() {
        return;
    }
    let path = dir.join("events.sock");
    let _ = fs::remove_file(&path);
    let Ok(sock) = tokio::net::UnixDatagram::bind(&path) else {
        return;
    };
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    let mut buf = [0u8; 128];
    loop {
        if sock.recv(&mut buf).await.is_ok() {
            agent.status_wake.notify_one();
        }
    }
}

async fn report_loop(agent: Arc<Agent>) {
    const COALESCE_DELAY: Duration = Duration::from_millis(100);
    loop {
        // Failures are already reported by the sync loop; the local reconcile still ran.
        let _ = agent.report_once().await;
        let woke = tokio::select! {
            _ = tokio::time::sleep(STATUS_EVERY) => false,
            _ = agent.status_wake.notified() => true,
        };
        if woke {
            // Brief coalesce window when several pods transition together during a deploy.
            tokio::time::sleep(COALESCE_DELAY).await;
        }
    }
}

/// Creates the volumes the host should hold. Volumes are never deleted here:
/// one that is no longer wanted keeps its data until someone removes it on purpose.
fn ensure_volumes(volumes: &mut Option<Volumes>, desired: &Desired) {
    let Some(volumes) = volumes else {
        if !desired.volumes.is_empty() {
            eprintln!("fyrtal-agent: pods here need volumes, but this host has no --volume-pool");
        }
        return;
    };
    for want in &desired.volumes {
        if let Err(e) = volumes.ensure(&want.id, want.size_mb, want.uid, want.gid) {
            eprintln!("fyrtal-agent: cannot prepare volume {}: {e:#}", want.id);
        }
    }
}

/// Looks up the primary GID of a non-root system user (for `--proxy-user`).
fn lookup_user_gid(username: &str) -> Result<u32> {
    let c = std::ffi::CString::new(username).context("invalid --proxy-user")?;
    // SAFETY: getpwnam with NUL-terminated string; copy scalar fields immediately.
    let pw = unsafe { libc::getpwnam(c.as_ptr()) };
    if pw.is_null() {
        bail!("--proxy-user {username:?} does not exist");
    }
    let (uid, gid) = unsafe { ((*pw).pw_uid, (*pw).pw_gid) };
    if uid == 0 {
        bail!("--proxy-user {username:?} must not be root");
    }
    Ok(gid)
}

fn dir_size_bytes(path: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(entries) = fs::read_dir(path) else { return 0 };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else { continue };
        if meta.is_dir() {
            total = total.saturating_add(dir_size_bytes(&p));
        } else if meta.is_file() {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

/// Garbage-collects unused manifests, unpacked layers, blobs, and stale project
/// access markers in the direct OCI image store (`<state_dir>/images`), enforcing
/// both `min_age` and an LRU disk budget (`max_bytes`).
fn prune_oci_images(
    store_root: &Path,
    access_dir: &Path,
    active_images: &std::collections::HashSet<String>,
    min_age: Duration,
    max_bytes: u64,
) -> (usize, usize, usize) {
    let manifests_dir = store_root.join("manifests");
    if !manifests_dir.is_dir() {
        return (0, 0, 0);
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let cutoff = now_ms.saturating_sub(min_age.as_millis() as u64);
    let mut kept: Vec<(PathBuf, Value, u64)> = Vec::new();
    let mut removed_manifests = 0usize;
    let mut removed_images = std::collections::HashSet::new();

    if let Ok(entries) = fs::read_dir(&manifests_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(v) = fs::read(&path).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).ok_or(()) else {
                let _ = fs::remove_file(&path);
                removed_manifests += 1;
                continue;
            };
            let img = v["image"].as_str().unwrap_or_default();
            let last_used = v["last_used_ms"].as_u64().unwrap_or(0);
            if active_images.contains(img) || last_used >= cutoff {
                kept.push((path, v, last_used));
            } else if fs::remove_file(&path).is_ok() {
                removed_manifests += 1;
                removed_images.insert(img.to_string());
            }
        }
    }

    // Enforce LRU disk budget by evicting least-recently-used inactive images first.
    if max_bytes > 0 {
        let mut layer_sizes = std::collections::HashMap::new();
        let mut blob_sizes = std::collections::HashMap::new();
        if let Ok(entries) = fs::read_dir(store_root.join("layers")) {
            for e in entries.flatten() {
                layer_sizes.insert(e.file_name().to_string_lossy().to_string(), dir_size_bytes(&e.path()));
            }
        }
        if let Ok(entries) = fs::read_dir(store_root.join("blobs").join("sha256")) {
            for e in entries.flatten() {
                blob_sizes.insert(
                    e.file_name().to_string_lossy().to_string(),
                    e.metadata().map(|m| m.len()).unwrap_or(0),
                );
            }
        }
        kept.sort_by_key(|(_, _, last_used)| *last_used);
        loop {
            let mut ref_layers = std::collections::HashSet::new();
            let mut ref_blobs = std::collections::HashSet::new();
            for (_, v, _) in &kept {
                if let Some(hex) = v["config_digest"].as_str().and_then(|d| d.strip_prefix("sha256:")) {
                    ref_blobs.insert(hex);
                }
                for d in v["layers"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                    if let Some(hex) = d.strip_prefix("sha256:") {
                        ref_layers.insert(hex);
                        ref_blobs.insert(hex);
                    }
                }
            }
            let usage: u64 = ref_layers.iter().filter_map(|h| layer_sizes.get(*h)).sum::<u64>()
                + ref_blobs.iter().filter_map(|h| blob_sizes.get(*h)).sum::<u64>();
            if usage <= max_bytes {
                break;
            }
            let Some(idx) = kept
                .iter()
                .position(|(_, v, _)| !active_images.contains(v["image"].as_str().unwrap_or_default()))
            else {
                break;
            };
            let (path, v, _) = kept.remove(idx);
            if fs::remove_file(&path).is_ok() {
                removed_manifests += 1;
                if let Some(img) = v["image"].as_str() {
                    removed_images.insert(img.to_string());
                }
            }
        }
    }

    let mut keep_layers = std::collections::HashSet::new();
    let mut keep_blobs = std::collections::HashSet::new();
    for (_, v, _) in &kept {
        if let Some(hex) = v["config_digest"].as_str().and_then(|d| d.strip_prefix("sha256:")) {
            keep_blobs.insert(hex.to_string());
        }
        for d in v["layers"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            if let Some(hex) = d.strip_prefix("sha256:") {
                keep_layers.insert(hex.to_string());
                keep_blobs.insert(hex.to_string());
            }
        }
    }

    let mut removed_layers = 0usize;
    if let Ok(entries) = fs::read_dir(store_root.join("layers")) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.contains(".tmp.") && !keep_layers.contains(&name) && fs::remove_dir_all(entry.path()).is_ok() {
                removed_layers += 1;
            }
        }
    }

    let mut removed_blobs = 0usize;
    if let Ok(entries) = fs::read_dir(store_root.join("blobs").join("sha256")) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.contains(".tmp.")
                && !name.ends_with(".part")
                && !keep_blobs.contains(&name)
                && fs::remove_file(entry.path()).is_ok()
            {
                removed_blobs += 1;
            }
        }
    }

    // Sweep stale project `image-access` markers belonging to evicted images so a
    // future pull re-verifies registry credentials cleanly.
    if !removed_images.is_empty() {
        if let Ok(entries) = fs::read_dir(access_dir) {
            for entry in entries.flatten() {
                if let Ok(img) = fs::read_to_string(entry.path()) {
                    if removed_images.contains(img.trim()) {
                        let _ = fs::remove_file(entry.path());
                    }
                }
            }
        }
    }

    (removed_manifests, removed_layers, removed_blobs)
}

async fn image_gc_loop(agent: Arc<Agent>) {
    if agent.cli.image_gc_hours == 0 && agent.cli.image_store_max_gb == 0 {
        return;
    }
    let min_age = if agent.cli.image_gc_hours == 0 {
        Duration::from_secs(u64::MAX / 2)
    } else {
        Duration::from_secs(agent.cli.image_gc_hours * 3600)
    };
    let max_bytes = agent.cli.image_store_max_gb.saturating_mul(1024 * 1024 * 1024);
    loop {
        tokio::time::sleep(Duration::from_secs(3600)).await;
        if agent.cli.runtime == "podman" && agent.cli.image_gc_hours > 0 {
            let _ = tokio::process::Command::new(&agent.cli.podman)
                .args([
                    "image",
                    "prune",
                    "--all",
                    "--force",
                    "--filter",
                    &format!("until={}h", agent.cli.image_gc_hours),
                ])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .await;
            continue;
        }
        let active: std::collections::HashSet<String> = agent
            .desired
            .lock()
            .await
            .pods
            .iter()
            .map(|p| p.image.clone())
            .collect();
        let store_root = agent.cli.state_dir.join("images");
        let access_dir = agent.cli.state_dir.join("image-access");
        let (m, l, b) = tokio::task::spawn_blocking(move || {
            prune_oci_images(&store_root, &access_dir, &active, min_age, max_bytes)
        })
        .await
        .unwrap_or((0, 0, 0));
        if m > 0 || l > 0 || b > 0 {
            eprintln!("fyrtal-agent: image GC removed {m} manifests, {l} layers, {b} blobs");
        }
    }
}

/// Snapshots every volume on a schedule and deletes the oldest snapshots.
async fn snapshot_loop(agent: Arc<Agent>) {
    let every = Duration::from_secs(agent.cli.snapshot_every.max(1));
    loop {
        tokio::time::sleep(every).await;
        let wanted: Vec<(String, Option<u64>)> =
            agent.desired.lock().await.volumes.iter().map(|v| (v.id.clone(), v.restore.as_ref().map(|r| r.id))).collect();
        let mut guard = agent.volumes.lock().await;
        let Some(volumes) = guard.as_mut() else {
            continue;
        };
        for (id, restore) in wanted {
            // While a restore is waiting, nothing is deleted: the snapshot it names must still be there.
            let waiting = restore.is_some_and(|r| r > volumes.restored(&id));
            let done = volumes.snapshot(&id).and_then(|_| if waiting { Ok(()) } else { volumes.prune(&id, agent.cli.snapshot_keep) });
            if let Err(e) = done {
                eprintln!("fyrtal-agent: snapshot of volume {id} failed: {e:#}");
            }
            volumes.measure(&id);
        }
    }
}

fn write_endpoints(pods: &Pods, desired: &Desired) {
    for pod in &desired.pods {
        if let Some(endpoints) = desired.endpoints.get(&pod.id) {
            pods.write_endpoints(&pod.id, endpoints);
        }
        if let Some(access) = desired.access.get(&pod.id) {
            pods.write_access(&pod.id, access);
        }
        if let Some(scrape) = desired.scrape.get(&pod.id) {
            pods.write_scrape(&pod.id, scrape);
        }
        if let Some(logs) = desired.logs.get(&pod.id) {
            pods.write_logs(&pod.id, logs);
        }
        if pod.mesh.as_ref().is_some_and(|m| m.public) {
            pods.write_public(&pod.id, desired.private.public.get(&pod.id));
            pods.write_edge_key(
                &pod.id,
                desired.edge["key"].as_str(),
                desired.edge["previous_key"].as_str(),
            );
        }
    }
}

/// Writes the table the host's edge routes by: `<state dir>/edge/routes.json`.
/// The edge is a separate program and re-reads the file when it changes.
fn write_edge_table(state_dir: &Path, table: &Value) {
    if !table.is_object() {
        return;
    }
    let dir = state_dir.join("edge");
    let path = dir.join("routes.json");
    let Ok(bytes) = serde_json::to_vec(table) else {
        return;
    };
    if fs::read(&path).ok().as_deref() == Some(bytes.as_slice()) {
        return;
    }
    let tmp = dir.join("routes.json.tmp");
    // Readable by owner and the edge service's group (0640) when `edge/` is group-owned by fyrtal-edge.
    let written = fs::create_dir_all(&dir)
        .and_then(|_| {
            use std::io::Write;
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o640)
                .open(&tmp)?;
            file.write_all(&bytes)
        })
        .and_then(|_| fs::rename(&tmp, &path));
    if let Err(e) = written {
        eprintln!("fyrtal-agent: cannot write the edge's routes: {e}");
    }
}

fn memory_mb() -> Option<u64> {
    let meminfo = fs::read_to_string("/proc/meminfo").ok()?;
    let kb: u64 = meminfo
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))?
        .trim()
        .trim_end_matches("kB")
        .trim()
        .parse()
        .ok()?;
    Some(kb / 1024)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_servers_only_the_host_can_reach_are_left_out() {
        let conf = "# made by a resolver\nnameserver 127.0.0.53\nnameserver 127.0.0.11\nnameserver 192.168.1.1\nnameserver ::1\nnameserver fe80::1\nnameserver fd00::53\nnameserver 1.1.1.1\nnameserver 2606:4700:4700::1111 # comment\nsearch example.com\nnameserver not-an-address\n";
        assert_eq!(usable_name_servers(conf), ["1.1.1.1", "2606:4700:4700::1111"]);
        assert!(usable_name_servers("").is_empty());
    }

    #[test]
    fn configured_name_servers_win() {
        assert_eq!(pod_dns(&["10.0.0.2".to_string(), " ".to_string()]), ["10.0.0.2"]);
    }
}
