//! fyrtal-supervisor: runs one pod.
//!
//! One supervisor process exists per pod. It builds the pod's network namespace,
//! starts the container through the runtime, records its output, runs health
//! checks, restarts it when it exits, and removes everything when told to stop.
//!
//! It also carries every connection between the pod and other services over
//! mutual TLS, so the application itself never handles certificates.

mod cgroup;
mod control;
mod forward;
mod h3_server;
mod image;
mod logs;
mod mesh;
mod net;
mod netlink;
mod oci;
mod proxy_proc;
mod public;
mod runtime;
mod scrape;
mod stats;
mod status;
mod supervisor;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};

use crate::oci::{OciConfig, OciRuntime};
use crate::runtime::{Podman, Runtime};
use fyrtal_spec::pod::PodSpec;

#[derive(Parser)]
#[command(name = "fyrtal-supervisor", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Cmd {
    /// Run a pod until it is stopped with SIGTERM (services) or exits (jobs)
    Run {
        /// Pod specification, JSON
        #[arg(long)]
        spec: PathBuf,
        /// Where status and logs are kept, one directory per pod
        #[arg(long, default_value = "/var/lib/fyrtal/pods")]
        state_dir: PathBuf,
        /// Where the env file lives while the pod runs. It holds secret values,
        /// so it should be memory-backed.
        #[arg(long, default_value = "/run/fyrtal/pods")]
        runtime_dir: PathBuf,
        /// Read secret values and registry credentials from standard input, as JSON:
        /// `{"secrets": {"NAME": "value"}, "registry": {"server": "", "username": "", "password": ""}}`
        #[arg(long)]
        secrets_stdin: bool,
        /// The host's volume pool, for pods that mount volumes
        #[arg(long)]
        volume_pool: Option<PathBuf>,
        /// Container runtime backend: `podman`, `crun`, or `youki`
        #[arg(long, env = "FYRTAL_RUNTIME", default_value = "podman")]
        runtime: String,
        /// Container runtime binary (for `--runtime podman`)
        #[arg(long, default_value = "podman")]
        podman: String,
        /// OCI runtime binary override (for `--runtime crun|youki`)
        #[arg(long, env = "FYRTAL_OCI_BIN")]
        oci_bin: Option<String>,
        /// Content-addressed OCI image store (for direct OCI runtimes)
        #[arg(long, env = "FYRTAL_IMAGE_STORE")]
        image_store: Option<PathBuf>,
        /// Registry pull-through mirrors (`docker.io=https://mirror.gcr.io`), comma-separated
        #[arg(long, env = "FYRTAL_REGISTRY_MIRRORS", value_delimiter = ',')]
        registry_mirror: Vec<String>,
        /// Peer host blob cache URLs (`https://[fd00::2]:7446`), comma-separated
        #[arg(long, env = "FYRTAL_BLOB_PEERS", value_delimiter = ',')]
        blob_peer: Vec<String>,
        /// Platform CA PEM used to authenticate peer blob cache hosts over mTLS
        #[arg(long, env = "FYRTAL_BLOB_PEER_CA")]
        blob_peer_ca: Option<PathBuf>,
        /// Host certificate PEM used for mTLS peer blob cache requests
        #[arg(long, env = "FYRTAL_BLOB_PEER_CERT")]
        blob_peer_cert: Option<PathBuf>,
        /// Host private key PEM used for mTLS peer blob cache requests
        #[arg(long, env = "FYRTAL_BLOB_PEER_KEY")]
        blob_peer_key: Option<PathBuf>,
        /// Allow private/loopback registry hosts and auth realms (development only)
        #[arg(long, env = "FYRTAL_ALLOW_PRIVATE_REGISTRIES")]
        allow_private_registries: bool,
        /// Optional btrfs directory for quota-capped writable container rootfs overlays
        #[arg(long, env = "FYRTAL_ROOTFS_POOL")]
        rootfs_pool: Option<PathBuf>,
        /// Maximum writable rootfs size per pod in MiB (direct OCI with btrfs rootfs pool)
        #[arg(long, env = "FYRTAL_POD_ROOTFS_MB", default_value_t = oci::DEFAULT_ROOTFS_MAX_MB)]
        rootfs_max_mb: u64,
        /// Per-pod block I/O throughput cap in MB/s (0 disables, direct OCI)
        #[arg(long, env = "FYRTAL_POD_IO_MBPS", default_value_t = oci::DEFAULT_IO_MAX_MBPS)]
        io_max_mbps: u64,
        /// Per-pod block I/O IOPS cap (0 disables, direct OCI)
        #[arg(long, env = "FYRTAL_POD_IO_IOPS", default_value_t = oci::DEFAULT_IO_MAX_IOPS)]
        io_max_iops: u64,
        /// Disable per-pod user namespace UID/GID remapping (direct OCI)
        #[arg(long, env = "FYRTAL_NO_USERNS")]
        no_userns: bool,
        /// Unprivileged user to run the pod's TLS/HTTP/mTLS proxy subprocess as
        #[arg(long, env = "FYRTAL_PROXY_USER")]
        proxy_user: Option<String>,
        /// Name servers for the pod, separated by commas. The agent sets this for every pod of its host.
        #[arg(long, env = "FYRTAL_POD_DNS", value_delimiter = ',')]
        dns: Vec<String>,
        /// Per-pod ingress and egress bandwidth limit in Mbit/s (0 disables shaping)
        #[arg(long, env = "FYRTAL_POD_NET_MBIT", default_value_t = net::DEFAULT_NET_RATE_MBIT)]
        net_rate_mbit: u32,
        /// Rotate the log file when it reaches this size
        #[arg(long, default_value_t = 10 * 1024 * 1024)]
        log_max_bytes: u64,
        /// Rotated log files to keep
        #[arg(long, default_value_t = 5)]
        log_keep: usize,
    },
    /// Validate a pod specification and exit
    Check {
        #[arg(long)]
        spec: PathBuf,
    },
    /// Internal unprivileged data-plane proxy subprocess
    #[command(hide = true)]
    Proxy,
}

/// Secrets and registry credentials arrive on standard input so that they
/// appear neither in the command line, which any user on the host can read,
/// nor in a file.
fn read_private(from_stdin: bool) -> anyhow::Result<supervisor::Private> {
    use anyhow::Context;
    if !from_stdin {
        return Ok(Default::default());
    }
    let mut text = String::new();
    std::io::Read::read_to_string(&mut std::io::stdin(), &mut text).context("reading secrets from standard input")?;
    serde_json::from_str(&text).context("standard input does not hold the secrets in the expected form")
}

/// How many threads carry a pod's connections.
///
/// Encrypting for one tunnel is the work of one thread at a time, so a pod
/// with busy connections needs more than one. Two is the floor; a pod that may
/// use more CPU itself gets as many as its ceiling, up to four. There is one
/// supervisor per pod, so the number is kept small.
pub(crate) fn worker_threads(spec: &PodSpec) -> usize {
    let ceiling = spec.resources.cpu_limit.or(spec.resources.cpu).unwrap_or(1.0);
    (ceiling.ceil() as usize).clamp(2, 4)
}

fn main() -> ExitCode {
    fyrtal_pki::tls::install_public_default_provider();
    let cli = Cli::parse();
    // The spec is read before the runtime exists, because it decides its size.
    let threads = match &cli.command {
        Cmd::Run { spec, .. } => PodSpec::load(spec).map(|s| worker_threads(&s)).unwrap_or(2),
        Cmd::Check { .. } => 1,
        Cmd::Proxy => std::env::var("FYRTAL_PROXY_THREADS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(2)
            .clamp(2, 4),
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .thread_name("fyrtal-supervisor")
        .enable_all()
        .build();
    match runtime {
        Ok(runtime) => runtime.block_on(run(cli)),
        Err(e) => {
            eprintln!("fyrtal-supervisor: error: cannot start: {e}");
            ExitCode::from(1)
        }
    }
}

async fn run(cli: Cli) -> ExitCode {
    let result = match cli.command {
        Cmd::Check { spec } => PodSpec::load(&spec).map(|s| {
            println!("{}: ok", s.id);
            0
        }),
        Cmd::Proxy => proxy_proc::run_child().await,
        Cmd::Run {
            spec,
            state_dir,
            runtime_dir,
            secrets_stdin,
            volume_pool,
            runtime: runtime_kind,
            podman,
            oci_bin,
            image_store,
            registry_mirror,
            blob_peer,
            blob_peer_ca,
            blob_peer_cert,
            blob_peer_key,
            allow_private_registries,
            rootfs_pool,
            rootfs_max_mb,
            io_max_mbps,
            io_max_iops,
            no_userns,
            proxy_user,
            dns,
            net_rate_mbit,
            log_max_bytes,
            log_keep,
        } => match PodSpec::load(&spec).and_then(|spec| Ok((spec, read_private(secrets_stdin)?))) {
            Ok((spec, private)) => {
                let dns_clean: Vec<String> = dns.into_iter().filter(|s| !s.trim().is_empty()).collect();
                let runtime: Arc<dyn Runtime> = match runtime_kind.as_str() {
                    "podman" => Arc::new(Podman::new(podman, volume_pool.clone()).with_dns(dns_clean)),
                    "crun" | "youki" => {
                        let store_dir = image_store.unwrap_or_else(|| {
                            state_dir.parent().unwrap_or(&state_dir).join("images")
                        });
                        let oci_state = runtime_dir
                            .parent()
                            .unwrap_or(&runtime_dir)
                            .join("oci");
                        let mirrors = match fyrtal_spec::pod::parse_registry_mirrors(&registry_mirror) {
                            Ok(m) => m,
                            Err(e) => {
                                eprintln!("fyrtal-supervisor: error: {e:#}");
                                return ExitCode::from(1);
                            }
                        };
                        let peer_urls: Vec<String> = blob_peer
                            .into_iter()
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect();
                        let store_opts = image::StoreOptions {
                            mirrors,
                            peer_urls,
                            peer_ca_pem: blob_peer_ca,
                            peer_cert_pem: blob_peer_cert,
                            peer_key_pem: blob_peer_key,
                            allow_private_registries,
                            ..Default::default()
                        };
                        Arc::new(OciRuntime::new(OciConfig {
                            bin: oci_bin.unwrap_or_else(|| runtime_kind.clone()),
                            image_store: store_dir,
                            state_root: oci_state,
                            volume_pool: volume_pool.clone(),
                            rootfs_pool,
                            rootfs_max_mb,
                            io_max_mbps,
                            io_max_iops,
                            userns: !no_userns,
                            dns: dns_clean,
                            store_opts,
                        }))
                    }
                    other => {
                        return {
                            eprintln!("fyrtal-supervisor: error: unknown --runtime {other:?} (expected podman, crun, or youki)");
                            ExitCode::from(1)
                        };
                    }
                };
                let proxy_user = proxy_user.filter(|u| !u.trim().is_empty());
                let opts = supervisor::Options {
                    state_dir,
                    volume_pool,
                    runtime_dir,
                    secrets: private.secrets,
                    registry: private.registry,
                    proxy_user,
                    net_rate_mbit,
                    log_max_bytes,
                    log_keep,
                };
                supervisor::run(spec, opts, runtime).await
            }
            Err(e) => Err(e),
        },
    };
    match result {
        Ok(code) => ExitCode::from(code.clamp(0, 255) as u8),
        Err(e) => {
            eprintln!("fyrtal-supervisor: error: {e:#}");
            ExitCode::from(1)
        }
    }
}
