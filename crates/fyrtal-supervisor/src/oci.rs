//! Direct OCI container runtime (`crun` / `youki`) without `podman` or `conmon`.
//!
//! Eliminates the Go `podman` CLI wrapper and `conmon` middleman:
//! - Pulls and unpacks OCI layers via [`crate::image::Store`].
//! - Mounts each pod's writable rootfs overlay on a btrfs subvolume with a
//!   hard qgroup size quota (falling back to runtime tmpfs when no btrfs pool
//!   is configured).
//! - Generates an OCI `config.json` with:
//!   - a unique 65,536-ID host user namespace per pod (isolating UID 0 and
//!     per-UID kernel limits like `inotify` across tenants),
//!   - an explicit hardened seccomp allowlist (blocking `io_uring`, `userfaultfd`,
//!     `bpf`, `ptrace`, `mount`, `keyctl`, etc.),
//!   - cgroup v2 CPU, memory (no swap), PIDs, and `io.max` throttling,
//!   - the same 8 Linux capabilities and `noNewPrivileges: true`.
//! - Runs `crun`/`youki` directly in the foreground so the supervisor owns the
//!   container lifecycle and reads cgroup v2 `memory.events` (`oom_kill`) directly.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use fyrtal_spec::hash::fnv1a;
use fyrtal_spec::pod::PodSpec;
use serde_json::{json, Value};
use tokio::process::Command;

use crate::image::{ImageConfig, Store, StoreOptions};
use crate::logs::Log;
use crate::runtime::{BoxFuture, Runtime};
use crate::supervisor::RegistryAuth;

/// Default writable rootfs quota per pod (MiB) when using a btrfs rootfs pool.
pub const DEFAULT_ROOTFS_MAX_MB: u64 = 1024;
/// Default per-pod block I/O throughput cap in MB/s (0 disables).
pub const DEFAULT_IO_MAX_MBPS: u64 = 100;
/// Default per-pod block I/O IOPS cap (0 disables).
pub const DEFAULT_IO_MAX_IOPS: u64 = 4000;
/// Processes and threads a pod may have at once.
const PIDS_LIMIT: u32 = 4096;
/// Start of host UID/GID blocks allocated to pod user namespaces.
const USERNS_HOST_BASE: u32 = 1_000_000;
/// Number of UIDs/GIDs mapped per pod (`0..65535` inside the container).
const USERNS_BLOCK_SIZE: u32 = 65_536;
/// Number of distinct pod userns slots (`1_000_000` .. `~2.15B`).
const USERNS_SLOTS: u64 = 32_768;

/// Capabilities granted inside the container: identical to the Podman backend.
const OCI_CAPABILITIES: &[&str] = &[
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_KILL",
    "CAP_NET_BIND_SERVICE",
    "CAP_SETGID",
    "CAP_SETUID",
];

/// Deterministic host UID/GID range `(host_base, size)` for a pod's user namespace.
/// Each pod gets a dedicated 65,536-ID range so root inside the container never
/// maps to host UID 0 and per-UID limits (`inotify`, keyrings) are isolated.
pub fn userns_range(pod_id: &str) -> (u32, u32) {
    let slot = (fnv1a(pod_id.as_bytes()) % USERNS_SLOTS) as u32;
    (USERNS_HOST_BASE + slot * USERNS_BLOCK_SIZE, USERNS_BLOCK_SIZE)
}

#[derive(Debug, Clone)]
pub struct OciConfig {
    /// OCI runtime binary (`crun` or `youki`).
    pub bin: String,
    /// Content-addressed OCI image store (`/var/lib/fyrtal/images`).
    pub image_store: PathBuf,
    /// Runtime state directory for OCI containers and bundles (`/run/fyrtal/oci`).
    pub state_root: PathBuf,
    /// Persistent volume pool (`/var/lib/fyrtal/volumes`).
    pub volume_pool: Option<PathBuf>,
    /// Optional btrfs directory for quota-enforced writable rootfs overlays.
    pub rootfs_pool: Option<PathBuf>,
    /// Maximum writable rootfs size in MiB (enforced via btrfs qgroups).
    pub rootfs_max_mb: u64,
    /// Per-pod cgroup v2 `io.max` throughput cap in MB/s (0 disables).
    pub io_max_mbps: u64,
    /// Per-pod cgroup v2 `io.max` IOPS cap (0 disables).
    pub io_max_iops: u64,
    /// Enable per-pod user namespace UID/GID remapping.
    pub userns: bool,
    /// DNS servers written into the container's `/etc/resolv.conf`.
    pub dns: Vec<String>,
    /// OCI puller options (registry mirrors, peer blob cache, SSRF & size caps).
    pub store_opts: StoreOptions,
}

pub struct OciRuntime {
    cfg: OciConfig,
    store: Store,
}

impl OciRuntime {
    pub fn new(cfg: OciConfig) -> Self {
        let store = Store::with_options(cfg.image_store.clone(), cfg.store_opts.clone());
        Self { cfg, store }
    }

    fn oci_root(&self) -> PathBuf {
        self.cfg.state_root.join("state")
    }

    fn bundle_dir(&self, name: &str) -> PathBuf {
        self.cfg.state_root.join("bundles").join(name)
    }

    fn rootfs_subvol(&self, name: &str) -> Option<PathBuf> {
        self.cfg.rootfs_pool.as_ref().map(|p| p.join(name))
    }

    fn cmd(&self) -> Command {
        let mut c = Command::new(&self.cfg.bin);
        c.arg("--root").arg(self.oci_root());
        c
    }

    fn read_cgroup_dir(&self, name: &str) -> Option<PathBuf> {
        let bundle = self.bundle_dir(name);
        let rel = fs::read_to_string(bundle.join("cgroup.path")).ok()?;
        let rel = rel.trim();
        if rel.is_empty() {
            return None;
        }
        let dir = Path::new("/sys/fs/cgroup").join(rel.trim_start_matches('/'));
        dir.join("memory.current").exists().then_some(dir)
    }

    fn prepare_bundle(
        &self,
        spec: &PodSpec,
        name: &str,
        netns_path: &str,
        env_file: &Path,
        passed: &[String],
        file_mounts: &[(PathBuf, String)],
    ) -> Result<PathBuf> {
        let stored = self.store.load(&spec.image).with_context(|| {
            format!("image {} is not present in {}", spec.image, self.store.root().display())
        })?;
        self.store.touch(&spec.image);
        let lowerdirs = self.store.lowerdirs(&stored)?;

        fs::create_dir_all(self.oci_root())?;
        let bundle = self.bundle_dir(name);
        let rootfs = bundle.join("rootfs");

        // Clean any leftover mount from a previous run/restart of the same pod.
        unmount_best_effort(&rootfs);
        fs::create_dir_all(&rootfs)?;

        let (upper, work, io_dev) = prepare_overlay_backing(
            self.rootfs_subvol(name).as_deref(),
            &bundle.join("overlay"),
            self.cfg.rootfs_max_mb,
        )?;
        mount_overlay(&lowerdirs, &upper, &work, &rootfs)?;

        let resolv_path = bundle.join("resolv.conf");
        write_resolv_conf(&resolv_path, &self.cfg.dns)?;

        let env_pairs = load_env_pairs(env_file, passed)?;
        let cgroup_rel = container_cgroup_rel_path(name);
        fs::write(bundle.join("cgroup.path"), &cgroup_rel)?;

        let (uid, gid) = resolve_image_user(&rootfs, &stored.config.user);

        let oci_json = build_oci_config(
            spec,
            &stored.config,
            uid,
            gid,
            netns_path,
            &cgroup_rel,
            &resolv_path,
            &env_pairs,
            self.cfg.volume_pool.as_deref(),
            file_mounts,
            self.cfg.userns,
            io_dev.as_deref(),
            self.cfg.io_max_mbps,
            self.cfg.io_max_iops,
        );
        let config_path = bundle.join("config.json");
        fs::write(&config_path, serde_json::to_vec_pretty(&oci_json)?)?;
        let _ = fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600));
        Ok(bundle)
    }
}

impl Runtime for OciRuntime {
    fn image_exists<'a>(&'a self, image: &'a str) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move { Ok(self.store.exists(image)) })
    }

    fn pull_image<'a>(
        &'a self,
        image: &'a str,
        auth: Option<&'a RegistryAuth>,
        _auth_file: &'a Path,
        log: &'a Log,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.store.pull(image, auth, log).await?;
            Ok(())
        })
    }

    fn run(
        &self,
        spec: &PodSpec,
        name: &str,
        netns_path: &str,
        env_file: &Path,
        passed: &[String],
        file_mounts: &[(PathBuf, String)],
    ) -> Result<Command> {
        let bundle = self.prepare_bundle(spec, name, netns_path, env_file, passed, file_mounts)?;
        let mut c = self.cmd();
        c.arg("run").arg("--bundle").arg(&bundle).arg(name);
        Ok(c)
    }

    fn exec_with_env(&self, name: &str, env: &[(&str, String)], argv: &[String]) -> Command {
        let mut c = self.cmd();
        c.arg("exec");
        for (k, v) in env {
            c.arg("--env").arg(format!("{k}={v}"));
        }
        c.arg(name).args(argv);
        c
    }

    fn stop<'a>(&'a self, name: &'a str, grace_secs: u64) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let _ = self
                .cmd()
                .args(["kill", name, "SIGTERM"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(grace_secs);
            while tokio::time::Instant::now() < deadline {
                let alive = self
                    .cmd()
                    .args(["state", name])
                    .stdin(Stdio::null())
                    .stderr(Stdio::null())
                    .output()
                    .await
                    .ok()
                    .filter(|o| o.status.success())
                    .and_then(|o| serde_json::from_slice::<Value>(&o.stdout).ok())
                    .is_some_and(|v| v["status"].as_str() == Some("running"));
                if !alive {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            let _ = self
                .cmd()
                .args(["kill", "--all", name, "SIGKILL"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await;
        })
    }

    fn remove<'a>(&'a self, name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let _ = self
                .cmd()
                .args(["delete", "--force", name])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await;
            let bundle = self.bundle_dir(name);
            unmount_best_effort(&bundle.join("rootfs"));
            if let Some(subvol) = self.rootfs_subvol(name) {
                delete_btrfs_subvol_best_effort(&subvol);
            }
            let _ = fs::remove_dir_all(&bundle);
        })
    }

    fn cgroup_dir<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Option<PathBuf>> {
        Box::pin(async move { self.read_cgroup_dir(name) })
    }

    fn oom_killed<'a>(&'a self, name: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let Some(dir) = self.read_cgroup_dir(name) else {
                return false;
            };
            let Ok(events) = fs::read_to_string(dir.join("memory.events")) else {
                return false;
            };
            parse_oom_kill_count(&events) > 0
        })
    }
}

/// Parses `oom_kill <N>` from cgroup v2 `memory.events`.
pub fn parse_oom_kill_count(memory_events: &str) -> u64 {
    memory_events
        .lines()
        .find_map(|line| line.strip_prefix("oom_kill ")?.trim().parse().ok())
        .unwrap_or(0)
}

/// Builds the container's relative cgroup v2 path, nesting under the agent's
/// delegated cgroup when running inside one.
fn container_cgroup_rel_path(name: &str) -> String {
    #[cfg(target_os = "linux")]
    if let Ok(proc_cg) = fs::read_to_string("/proc/self/cgroup") {
        if let Some(rel) = crate::cgroup::parse_cgroup_v2_path(&proc_cg) {
            let p = Path::new(&rel);
            let base = if p.file_name().and_then(|n| n.to_str()) == Some("agent") {
                p.parent().unwrap_or(p)
            } else if p.parent().and_then(|n| n.file_name()).and_then(|n| n.to_str()) == Some("supervisors") {
                p.parent().and_then(Path::parent).unwrap_or(p)
            } else {
                p
            };
            let base_str = base.to_string_lossy();
            let base_trimmed = base_str.trim_end_matches('/');
            return format!("{base_trimmed}/containers/{name}");
        }
    }
    format!("/fyrtal-containers/{name}")
}

/// Combines OCI image entrypoint/cmd with the pod spec's command override.
pub fn resolve_argv(img: &ImageConfig, spec_command: &[String]) -> Vec<String> {
    if !spec_command.is_empty() {
        if img.entrypoint.is_empty() {
            return spec_command.to_vec();
        }
        let mut out = img.entrypoint.clone();
        out.extend_from_slice(spec_command);
        return out;
    }
    let mut out = img.entrypoint.clone();
    out.extend_from_slice(&img.cmd);
    if out.is_empty() {
        out.push("/bin/sh".to_string());
    }
    out
}

/// Merges image default environment variables with pod env/secrets.
fn merge_env(img_env: &[String], pod_env: &[(String, String)]) -> Vec<String> {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    map.insert(
        "PATH".to_string(),
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
    );
    for entry in img_env {
        if let Some((k, v)) = entry.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    for (k, v) in pod_env {
        map.insert(k.clone(), v.clone());
    }
    map.into_iter().map(|(k, v)| format!("{k}={v}")).collect()
}

fn load_env_pairs(env_file: &Path, passed: &[String]) -> Result<Vec<(String, String)>> {
    let mut pairs = Vec::new();
    if let Ok(text) = fs::read_to_string(env_file) {
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                pairs.push((k.to_string(), v.to_string()));
            }
        }
    }
    for name in passed {
        if let Ok(val) = std::env::var(name) {
            pairs.push((name.clone(), val));
        }
    }
    Ok(pairs)
}

fn write_resolv_conf(path: &Path, dns: &[String]) -> Result<()> {
    let mut text = String::new();
    if dns.is_empty() {
        text.push_str("nameserver 9.9.9.9\nnameserver 2620:fe::fe\n");
    } else {
        for s in dns {
            text.push_str(&format!("nameserver {s}\n"));
        }
    }
    fs::write(path, text)?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o444));
    Ok(())
}

/// Resolves an OCI image `User` string (`""`, `"1000"`, `"1000:2000"`, `"node"`,
/// `"node:staff"`) against `rootfs/etc/passwd` and `rootfs/etc/group`.
pub fn resolve_image_user(rootfs: &Path, user_spec: &str) -> (u32, u32) {
    let trimmed = user_spec.trim();
    if trimmed.is_empty() {
        return (0, 0);
    }
    let (user_part, group_part) = match trimmed.split_once(':') {
        Some((u, g)) => (u.trim(), Some(g.trim())),
        None => (trimmed, None),
    };
    let passwd = fs::read_to_string(rootfs.join("etc/passwd")).unwrap_or_default();
    let group_file = fs::read_to_string(rootfs.join("etc/group")).unwrap_or_default();

    let (uid, passwd_gid) = if let Ok(n) = user_part.parse::<u32>() {
        let g = passwd
            .lines()
            .find_map(|line| {
                let mut cols = line.split(':');
                let _name = cols.next()?;
                let _pw = cols.next()?;
                let u: u32 = cols.next()?.parse().ok()?;
                let g: u32 = cols.next()?.parse().ok()?;
                (u == n).then_some(g)
            })
            .unwrap_or(0);
        (n, g)
    } else {
        passwd
            .lines()
            .find_map(|line| {
                let mut cols = line.split(':');
                let name = cols.next()?;
                let _pw = cols.next()?;
                let u: u32 = cols.next()?.parse().ok()?;
                let g: u32 = cols.next()?.parse().ok()?;
                (name == user_part).then_some((u, g))
            })
            .unwrap_or((0, 0))
    };

    let gid = match group_part {
        Some(g) if !g.is_empty() => {
            if let Ok(n) = g.parse::<u32>() {
                n
            } else {
                group_file
                    .lines()
                    .find_map(|line| {
                        let mut cols = line.split(':');
                        let name = cols.next()?;
                        let _pw = cols.next()?;
                        let id: u32 = cols.next()?.parse().ok()?;
                        (name == g).then_some(id)
                    })
                    .unwrap_or(passwd_gid)
            }
        }
        _ => passwd_gid,
    };
    (uid, gid)
}

/// Builds a complete OCI Runtime Spec `config.json` document.
#[allow(clippy::too_many_arguments)]
pub fn build_oci_config(
    spec: &PodSpec,
    img: &ImageConfig,
    uid: u32,
    gid: u32,
    netns_path: &str,
    cgroup_rel_path: &str,
    resolv_conf_path: &Path,
    pod_env: &[(String, String)],
    volume_pool: Option<&Path>,
    file_mounts: &[(PathBuf, String)],
    userns: bool,
    io_device: Option<&str>,
    io_max_mbps: u64,
    io_max_iops: u64,
) -> Value {
    let argv = resolve_argv(img, &spec.command);
    let env = merge_env(&img.env, pod_env);
    let cwd = if img.working_dir.is_empty() { "/" } else { &img.working_dir };

    let mut mounts = vec![
        json!({ "destination": "/proc", "type": "proc", "source": "proc" }),
        json!({
            "destination": "/dev", "type": "tmpfs", "source": "tmpfs",
            "options": ["nosuid", "strictatime", "mode=755", "size=65536k"]
        }),
        json!({
            "destination": "/dev/pts", "type": "devpts", "source": "devpts",
            "options": ["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"]
        }),
        json!({
            "destination": "/dev/shm", "type": "tmpfs", "source": "shm",
            "options": ["nosuid", "noexec", "nodev", "mode=1777", "size=67108864"]
        }),
        json!({
            "destination": "/dev/mqueue", "type": "mqueue", "source": "mqueue",
            "options": ["nosuid", "noexec", "nodev"]
        }),
        json!({
            "destination": "/sys", "type": "sysfs", "source": "sysfs",
            "options": ["nosuid", "noexec", "nodev", "ro"]
        }),
        json!({
            "destination": "/etc/resolv.conf", "type": "bind",
            "source": resolv_conf_path.display().to_string(),
            "options": ["rbind", "ro", "nosuid", "nodev", "noexec"]
        }),
    ];

    let (uid_mappings, gid_mappings) = if userns {
        let (base, size) = userns_range(&spec.id);
        let map = vec![json!({ "containerID": 0, "hostID": base, "size": size })];
        (Some(map.clone()), Some(map))
    } else {
        (None, None)
    };

    if let Some(pool) = volume_pool {
        for v in &spec.volumes {
            let source = fyrtal_spec::pod::volume_data_dir(pool, &v.id);
            let mut m = json!({
                "destination": v.path,
                "type": "bind",
                "source": source.display().to_string(),
                "options": ["rbind", "rw", "nosuid", "nodev"]
            });
            if let (Some(um), Some(gm)) = (&uid_mappings, &gid_mappings) {
                // Linux 5.12+ idmapped bind mounts translate volume ownership into the pod userns.
                m["uidMappings"] = json!(um);
                m["gidMappings"] = json!(gm);
            }
            mounts.push(m);
        }
    }

    for (source, dest) in file_mounts {
        mounts.push(json!({
            "destination": dest,
            "type": "bind",
            "source": source.display().to_string(),
            "options": ["rbind", "ro", "nosuid", "nodev"]
        }));
    }

    let mut namespaces = vec![
        json!({ "type": "pid" }),
        json!({ "type": "ipc" }),
        json!({ "type": "uts" }),
        json!({ "type": "mount" }),
        json!({ "type": "cgroup" }),
        json!({ "type": "network", "path": netns_path }),
    ];
    if userns {
        namespaces.push(json!({ "type": "user" }));
    }

    let mut resources = serde_json::Map::new();
    resources.insert("pids".into(), json!({ "limit": PIDS_LIMIT }));
    let mut unified = serde_json::Map::new();

    if let Some(mem_mb) = spec.resources.memory_mb {
        let limit = mem_mb * 1024 * 1024;
        resources.insert("memory".into(), json!({ "limit": limit, "swap": limit }));
        unified.insert("memory.swap.max".into(), json!("0"));
    }
    let mut cpu_obj = serde_json::Map::new();
    if let Some(cpu) = spec.resources.cpu {
        cpu_obj.insert("shares".into(), json!(((cpu * 1024.0).round() as u64).max(2)));
    }
    if let Some(limit) = spec.resources.cpu_limit.or(spec.resources.cpu) {
        let period: u64 = 100_000;
        let quota = ((limit * period as f64).round() as i64).max(1000);
        cpu_obj.insert("period".into(), json!(period));
        cpu_obj.insert("quota".into(), json!(quota));
    }
    if !cpu_obj.is_empty() {
        resources.insert("cpu".into(), Value::Object(cpu_obj));
    }
    if let Some(dev) = io_device {
        let mut parts = Vec::new();
        if io_max_mbps > 0 {
            let bps = io_max_mbps * 1024 * 1024;
            parts.push(format!("rbps={bps}"));
            parts.push(format!("wbps={bps}"));
        }
        if io_max_iops > 0 {
            parts.push(format!("riops={io_max_iops}"));
            parts.push(format!("wiops={io_max_iops}"));
        }
        if !parts.is_empty() {
            unified.insert("io.max".into(), json!(format!("{dev} {}", parts.join(" "))));
        }
    }
    if !unified.is_empty() {
        resources.insert("unified".into(), Value::Object(unified));
    }

    let mut linux = json!({
        "namespaces": namespaces,
        "cgroupsPath": cgroup_rel_path,
        "resources": Value::Object(resources),
        "seccomp": hardened_seccomp(),
        "maskedPaths": [
            "/proc/acpi", "/proc/asound", "/proc/kcore", "/proc/keys",
            "/proc/latency_stats", "/proc/timer_list", "/proc/timer_stats",
            "/proc/sched_debug", "/proc/scsi", "/sys/firmware", "/sys/devices/virtual/powercap"
        ],
        "readonlyPaths": [
            "/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"
        ]
    });
    if let (Some(um), Some(gm)) = (uid_mappings, gid_mappings) {
        linux["uidMappings"] = json!(um);
        linux["gidMappings"] = json!(gm);
    }

    json!({
        "ociVersion": "1.0.2-dev",
        "process": {
            "terminal": false,
            "user": { "uid": uid, "gid": gid },
            "args": argv,
            "env": env,
            "cwd": cwd,
            "capabilities": {
                "bounding": OCI_CAPABILITIES,
                "effective": OCI_CAPABILITIES,
                "inheritable": OCI_CAPABILITIES,
                "permitted": OCI_CAPABILITIES,
            },
            "rlimits": [
                { "type": "RLIMIT_NOFILE", "hard": 65536, "soft": 65536 }
            ],
            "noNewPrivileges": true,
            "oomScoreAdj": 500
        },
        "root": { "path": "rootfs", "readonly": false },
        "hostname": spec.id,
        "mounts": mounts,
        "linux": linux
    })
}

/// Explicit hardened OCI seccomp allowlist (default `EPERM`).
///
/// Explicitly excludes high-risk kernel exploit and host-escape syscalls:
/// `io_uring_*`, `userfaultfd`, `bpf`, `perf_event_open`, `kexec_*`,
/// `*_module`, `mount`/`umount2`/`pivot_root`, `ptrace`, `process_vm_*`,
/// `keyctl`/`add_key`/`request_key`, `unshare`, `setns`, `reboot`, `swapon`,
/// `swapoff`, `syslog`, `acct`, `quotactl`, `open_by_handle_at`.
pub fn hardened_seccomp() -> Value {
    const ALLOWED: &[&str] = &[
        "accept", "accept4", "access", "adjtimex", "alarm", "arch_prctl",
        "bind", "brk", "capget", "capset", "chdir", "chmod", "chown", "chown32",
        "clock_getres", "clock_getres_time64", "clock_gettime", "clock_gettime64",
        "clock_nanosleep", "clock_nanosleep_time64", "clone", "clone3", "close",
        "close_range", "connect", "copy_file_range", "creat", "dup", "dup2", "dup3",
        "epoll_create", "epoll_create1", "epoll_ctl", "epoll_ctl_old", "epoll_pwait",
        "epoll_pwait2", "epoll_wait", "epoll_wait_old", "eventfd", "eventfd2",
        "execve", "execveat", "exit", "exit_group", "faccessat", "faccessat2",
        "fadvise64", "fadvise64_64", "fallocate", "fchdir", "fchmod", "fchmodat",
        "fchmodat2", "fchown", "fchown32", "fchownat", "fcntl", "fcntl64",
        "fdatasync", "fgetxattr", "flistxattr", "flock", "fork", "fremovexattr",
        "fsetxattr", "fstat", "fstat64", "fstatat64", "fstatfs", "fstatfs64",
        "fsync", "ftruncate", "ftruncate64", "futex", "futex_time64", "futimesat",
        "getcpu", "getcwd", "getdents", "getdents64", "getegid", "getegid32",
        "geteuid", "geteuid32", "getgid", "getgid32", "getgroups", "getgroups32",
        "getitimer", "getpeername", "getpgid", "getpgrp", "getpid", "getppid",
        "getpriority", "getrandom", "getresgid", "getresgid32", "getresuid",
        "getresuid32", "getrlimit", "get_robust_list", "getrusage", "getsid",
        "getsockname", "getsockopt", "get_thread_area", "gettid", "gettimeofday",
        "getuid", "getuid32", "getxattr", "inotify_add_watch", "inotify_init",
        "inotify_init1", "inotify_rm_watch", "io_cancel", "ioctl", "io_destroy",
        "io_getevents", "io_pgetevents", "io_pgetevents_time64", "ioprio_get",
        "ioprio_set", "io_setup", "io_submit", "ipc", "kill", "lchown", "lchown32",
        "lgetxattr", "link", "linkat", "listen", "listxattr", "llistxattr",
        "_llseek", "lremovexattr", "lseek", "lsetxattr", "lstat", "lstat64",
        "madvise", "membarrier", "memfd_create", "mincore", "mkdir", "mkdirat",
        "mknod", "mknodat", "mlock", "mlock2", "mlockall", "mmap", "mmap2",
        "mprotect", "mq_getsetattr", "mq_notify", "mq_open", "mq_timedreceive",
        "mq_timedreceive_time64", "mq_timedsend", "mq_timedsend_time64", "mq_unlink",
        "mremap", "msgctl", "msgget", "msgrcv", "msgsnd", "msync", "munlock",
        "munlockall", "munmap", "nanosleep", "newfstatat", "_newselect", "open",
        "openat", "openat2", "pause", "pidfd_open", "pidfd_send_signal", "pipe",
        "pipe2", "poll", "ppoll", "ppoll_time64", "prctl", "pread64", "preadv",
        "preadv2", "prlimit64", "pselect6", "pselect6_time64", "pwrite64", "pwritev",
        "pwritev2", "read", "readahead", "readlink", "readlinkat", "readv", "recv",
        "recvfrom", "recvmmsg", "recvmmsg_time64", "recvmsg", "remap_file_pages",
        "removexattr", "rename", "renameat", "renameat2", "restart_syscall", "rmdir",
        "rseq", "rt_sigaction", "rt_sigpending", "rt_sigprocmask", "rt_sigqueueinfo",
        "rt_sigreturn", "rt_sigsuspend", "rt_sigtimedwait", "rt_sigtimedwait_time64",
        "rt_tgsigqueueinfo", "sched_getaffinity", "sched_getattr", "sched_getparam",
        "sched_get_priority_max", "sched_get_priority_min", "sched_getscheduler",
        "sched_rr_get_interval", "sched_rr_get_interval_time64", "sched_setaffinity",
        "sched_setattr", "sched_setparam", "sched_setscheduler", "sched_yield",
        "seccomp", "select", "semctl", "semget", "semop", "semtimedop",
        "semtimedop_time64", "send", "sendfile", "sendfile64", "sendmmsg", "sendmsg",
        "sendto", "setfsgid", "setfsgid32", "setfsuid", "setfsuid32", "setgid",
        "setgid32", "setgroups", "setgroups32", "setitimer", "setpgid", "setpriority",
        "setregid", "setregid32", "setresgid", "setresgid32", "setresuid",
        "setresuid32", "setreuid", "setreuid32", "setrlimit", "set_robust_list",
        "setsid", "setsockopt", "set_thread_area", "set_tid_address", "setuid",
        "setuid32", "setxattr", "shmat", "shmctl", "shmdt", "shmget", "shutdown",
        "sigaltstack", "signalfd", "signalfd4", "sigprocmask", "sigreturn", "socket",
        "socketcall", "socketpair", "splice", "stat", "stat64", "statfs", "statfs64",
        "statx", "symlink", "symlinkat", "sync", "sync_file_range", "syncfs",
        "sysinfo", "tee", "tgkill", "time", "timer_create", "timer_delete",
        "timer_getoverrun", "timer_gettime", "timer_gettime64", "timer_settime",
        "timer_settime64", "timerfd_create", "timerfd_gettime", "timerfd_gettime64",
        "timerfd_settime", "timerfd_settime64", "times", "tkill", "truncate",
        "truncate64", "ugetrlimit", "umask", "uname", "unlink", "unlinkat", "utime",
        "utimensat", "utimensat_time64", "utimes", "vfork", "vmsplice", "wait4",
        "waitid", "waitpid", "write", "writev",
    ];
    json!({
        "defaultAction": "SCMP_ACT_ERRNO",
        "defaultErrnoRet": 1,
        "architectures": [
            "SCMP_ARCH_X86_64",
            "SCMP_ARCH_X86",
            "SCMP_ARCH_X32",
            "SCMP_ARCH_AARCH64"
        ],
        "syscalls": [
            {
                "names": ALLOWED,
                "action": "SCMP_ACT_ALLOW"
            }
        ]
    })
}

/// Prepares the writable overlay `upper` and `work` directories, creating a
/// quota-capped btrfs subvolume when `btrfs_subvol` is provided.
/// Returns `(upper, work, optional block device "major:minor" for cgroup io.max)`.
fn prepare_overlay_backing(
    btrfs_subvol: Option<&Path>,
    fallback_dir: &Path,
    rootfs_max_mb: u64,
) -> Result<(PathBuf, PathBuf, Option<String>)> {
    let base = if let Some(subvol) = btrfs_subvol {
        if let Some(parent) = subvol.parent() {
            fs::create_dir_all(parent)?;
        }
        if !subvol.is_dir() {
            let created = std::process::Command::new("btrfs")
                .args(["subvolume", "create"])
                .arg(subvol)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if created && rootfs_max_mb > 0 {
                let _ = std::process::Command::new("btrfs")
                    .args(["qgroup", "limit", &format!("{rootfs_max_mb}M")])
                    .arg(subvol)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            } else if !created {
                fs::create_dir_all(subvol)?;
            }
        }
        subvol.to_path_buf()
    } else {
        fs::create_dir_all(fallback_dir)?;
        fallback_dir.to_path_buf()
    };
    let upper = base.join("upper");
    let work = base.join("work");
    fs::create_dir_all(&upper)?;
    fs::create_dir_all(&work)?;
    let dev = block_dev_major_minor(&base);
    Ok((upper, work, dev))
}

#[cfg(target_os = "linux")]
fn block_dev_major_minor(path: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let dev = fs::metadata(path).ok()?.dev();
    let major = libc::major(dev);
    let minor = libc::minor(dev);
    // Virtual filesystems (tmpfs, btrfs pseudo-devs) have major 0; cgroup io.max requires a real block major.
    (major > 0).then(|| format!("{major}:{minor}"))
}

#[cfg(not(target_os = "linux"))]
fn block_dev_major_minor(_path: &Path) -> Option<String> {
    None
}

#[cfg(target_os = "linux")]
fn mount_overlay(lowerdirs: &[PathBuf], upper: &Path, work: &Path, target: &Path) -> Result<()> {
    use std::ffi::CString;
    if lowerdirs.is_empty() {
        bail!("cannot mount overlayfs with zero image layers");
    }
    let lowers: Vec<String> = lowerdirs.iter().map(|p| p.display().to_string()).collect();
    let opts = format!(
        "lowerdir={},upperdir={},workdir={}",
        lowers.join(":"),
        upper.display(),
        work.display()
    );
    let source = CString::new("overlay")?;
    let target_c = CString::new(target.to_string_lossy().as_bytes())?;
    let fstype = CString::new("overlay")?;
    let data = CString::new(opts)?;
    // SAFETY: valid NUL-terminated C strings passed to Linux mount(2).
    let rc = unsafe {
        libc::mount(
            source.as_ptr(),
            target_c.as_ptr(),
            fstype.as_ptr(),
            0,
            data.as_ptr().cast(),
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("mounting overlayfs at {}", target.display()));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn mount_overlay(_lowerdirs: &[PathBuf], _upper: &Path, _work: &Path, _target: &Path) -> Result<()> {
    bail!("direct OCI overlayfs mounts run on Linux only")
}

#[cfg(target_os = "linux")]
fn unmount_best_effort(target: &Path) {
    if let Ok(target_c) = std::ffi::CString::new(target.to_string_lossy().as_bytes()) {
        // SAFETY: valid NUL-terminated path passed to umount2(MNT_DETACH).
        unsafe { libc::umount2(target_c.as_ptr(), libc::MNT_DETACH) };
    }
}

#[cfg(not(target_os = "linux"))]
fn unmount_best_effort(_target: &Path) {}

fn delete_btrfs_subvol_best_effort(subvol: &Path) {
    if !subvol.exists() {
        return;
    }
    let deleted = std::process::Command::new("btrfs")
        .args(["subvolume", "delete"])
        .arg(subvol)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !deleted {
        let _ = fs::remove_dir_all(subvol);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(json: &str) -> PodSpec {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn userns_ranges_are_deterministic_and_non_root() {
        let (a_base, a_size) = userns_range("web-1");
        let (b_base, b_size) = userns_range("api-1");
        assert_eq!(a_size, 65_536);
        assert_eq!(b_size, 65_536);
        assert!(a_base >= USERNS_HOST_BASE);
        assert_eq!(userns_range("web-1"), (a_base, a_size));
        assert_ne!(a_base, b_base);
    }

    #[test]
    fn hardened_seccomp_blocks_dangerous_syscalls_and_allows_normal_ones() {
        let sc = hardened_seccomp();
        assert_eq!(sc["defaultAction"], "SCMP_ACT_ERRNO");
        let allowed: Vec<&str> = sc["syscalls"][0]["names"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        for good in ["read", "write", "socket", "epoll_wait", "futex", "execve", "openat"] {
            assert!(allowed.contains(&good), "missing {good}");
        }
        for dangerous in [
            "io_uring_setup",
            "io_uring_enter",
            "io_uring_register",
            "userfaultfd",
            "bpf",
            "perf_event_open",
            "mount",
            "umount2",
            "pivot_root",
            "ptrace",
            "keyctl",
            "unshare",
            "setns",
            "init_module",
            "kexec_load",
            "reboot",
            "open_by_handle_at",
        ] {
            assert!(!allowed.contains(&dangerous), "dangerous syscall {dangerous} must not be allowed");
        }
    }

    #[test]
    fn builds_complete_oci_config_with_userns_limits_and_mounts() {
        let s = spec(
            r#"{
                "id": "web-1",
                "image": "ghcr.io/acme/web:1",
                "command": ["--port", "8080"],
                "network": { "address": "fd00::10" },
                "resources": { "cpu": 0.5, "cpu_limit": 1.5, "memory_mb": 256 },
                "volumes": [{ "id": "data-1", "path": "/data" }]
            }"#,
        );
        let img = ImageConfig {
            entrypoint: vec!["/app/server".into()],
            cmd: vec!["--default".into()],
            env: vec!["FOO=from_image".into(), "KEEP=1".into()],
            working_dir: "/app".into(),
            user: String::new(),
        };
        let cfg = build_oci_config(
            &s,
            &img,
            1000,
            1000,
            "/run/netns/fy-web-1",
            "/fyrtal/containers/fy-web-1",
            Path::new("/run/fyrtal/oci/bundles/fy-web-1/resolv.conf"),
            &[("FOO".into(), "from_pod".into())],
            Some(Path::new("/pool")),
            &[(PathBuf::from("/run/fyrtal/pods/web-1/files/f0"), "/etc/app.conf".into())],
            true,
            Some("259:0"),
            100,
            4000,
        );
        assert_eq!(cfg["hostname"], "web-1");
        assert_eq!(cfg["process"]["user"]["uid"], 1000);
        assert_eq!(cfg["process"]["user"]["gid"], 1000);
        assert_eq!(cfg["process"]["cwd"], "/app");
        assert_eq!(cfg["process"]["noNewPrivileges"], true);
        assert_eq!(cfg["process"]["args"], json!(["/app/server", "--port", "8080"]));
        let env: Vec<&str> = cfg["process"]["env"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        assert!(env.contains(&"FOO=from_pod"));
        assert!(env.contains(&"KEEP=1"));
        assert_eq!(cfg["linux"]["resources"]["memory"]["limit"], 256 * 1024 * 1024);
        assert_eq!(cfg["linux"]["resources"]["memory"]["swap"], 256 * 1024 * 1024);
        assert_eq!(cfg["linux"]["resources"]["cpu"]["quota"], 150_000);
        assert_eq!(cfg["linux"]["resources"]["pids"]["limit"], 4096);
        assert_eq!(cfg["linux"]["resources"]["unified"]["io.max"], "259:0 rbps=104857600 wbps=104857600 riops=4000 wiops=4000");
        assert!(cfg["linux"]["uidMappings"].is_array());
        let ns_types: Vec<&str> = cfg["linux"]["namespaces"].as_array().unwrap().iter().map(|n| n["type"].as_str().unwrap()).collect();
        assert!(ns_types.contains(&"user"));
        assert!(ns_types.contains(&"network"));
    }

    #[test]
    fn parses_cgroup_v2_oom_events() {
        assert_eq!(parse_oom_kill_count("low 0\nhigh 0\nmax 2\noom 1\noom_kill 1\n"), 1);
        assert_eq!(parse_oom_kill_count("low 0\noom_kill 0\n"), 0);
    }

    #[test]
    fn resolves_oci_image_user_from_numeric_and_passwd() {
        let dir = std::env::temp_dir().join(format!("fyrtal-user-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc")).unwrap();
        fs::write(
            dir.join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/sh\nnode:x:1000:1000::/home/node:/bin/sh\npostgres:x:999:999::/var/lib/postgresql:/bin/bash\n",
        )
        .unwrap();
        fs::write(dir.join("etc/group"), "root:x:0:\nstaff:x:50:\nnode:x:1000:\n").unwrap();

        assert_eq!(resolve_image_user(&dir, ""), (0, 0));
        assert_eq!(resolve_image_user(&dir, "65532:65532"), (65532, 65532));
        assert_eq!(resolve_image_user(&dir, "1000"), (1000, 1000));
        assert_eq!(resolve_image_user(&dir, "node"), (1000, 1000));
        assert_eq!(resolve_image_user(&dir, "node:staff"), (1000, 50));
        assert_eq!(resolve_image_user(&dir, "postgres:999"), (999, 999));

        let _ = fs::remove_dir_all(&dir);
    }
}
