//! The pods on this host: one supervisor process per pod.
//!
//! Supervisors are started detached. They keep running when the agent stops or is
//! upgraded, and a restarted agent finds them again through their pid files.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result};
use fyrtal_spec::pod::PodSpec;
use serde_json::{json, Value};
use tokio::process::Command;

/// Directories of pods that are no longer wanted are kept this long, for their logs.
const KEEP_STOPPED_FOR: Duration = Duration::from_secs(3600);
const SUPERVISOR_LOG_MAX: u64 = 10 * 1024 * 1024;
const RESTART_DELAY_MAX: Duration = Duration::from_secs(60);
/// Certificates last seven days and are replaced daily.
const RENEW_CERTIFICATE_AFTER: Duration = Duration::from_secs(24 * 3600);

/// Secret values by pod id, then by secret name. Held in memory only.
pub type SecretMap = HashMap<String, std::collections::BTreeMap<String, String>>;

/// Everything the control plane sends that must not lie on disk in the clear.
#[derive(Default, Clone, serde::Serialize, serde::Deserialize)]
pub struct Private {
    #[serde(default)]
    pub secrets: SecretMap,
    /// Per pod, the credentials for the registry its image comes from.
    #[serde(default)]
    pub registry: HashMap<String, Value>,
    /// Per pod, the certificates and keys of its public hostnames.
    #[serde(default)]
    pub public: HashMap<String, Value>,
}

impl Private {
    pub fn is_empty(&self) -> bool {
        self.secrets.is_empty() && self.registry.is_empty() && self.public.is_empty()
    }
}

pub struct Pods {
    /// `<state dir>/pods`; one directory per pod.
    dir: PathBuf,
    /// `<runtime dir>`; where each supervisor places `env` and `control.sock`.
    runtime_dir: PathBuf,
    supervisor_bin: String,
    /// Runtime backend (`podman`, `crun`, or `youki`).
    runtime: String,
    podman_bin: String,
    /// Passed on to supervisors, for pods that mount volumes.
    volume_pool: Option<PathBuf>,
    /// Optional btrfs directory for direct OCI writable rootfs subvolumes.
    rootfs_pool: Option<PathBuf>,
    /// Optional GID of the unprivileged proxy user so rotated files stay readable (`0640`).
    proxy_gid: Option<u32>,
    /// Supervisors that died are restarted with a growing delay.
    restarts: HashMap<String, Backoff>,
    /// Pods held back because another pod still has their volume; kept so the
    /// reason is logged once, not on every pass.
    waiting_for_volume: HashSet<String>,
    /// Pods for which a pre-start volume snapshot was already taken.
    pre_start_snapshotted: HashSet<String>,
    /// Stopped non-wanted pods whose crashed-supervisor leftovers were already swept.
    cleaned_orphans: HashSet<String>,
    /// Notified immediately when a supervisor process exits.
    status_wake: std::sync::Arc<tokio::sync::Notify>,
}

fn create_private_dir(path: &Path) -> std::io::Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(path)?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    Ok(())
}

struct Backoff {
    attempts: u32,
    not_before: Instant,
}

impl Pods {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        state_dir: &Path,
        runtime_dir: PathBuf,
        supervisor_bin: String,
        runtime: String,
        podman_bin: String,
        volume_pool: Option<PathBuf>,
        rootfs_pool: Option<PathBuf>,
        proxy_gid: Option<u32>,
        status_wake: std::sync::Arc<tokio::sync::Notify>,
    ) -> Result<Self> {
        let dir = state_dir.join("pods");
        create_private_dir(&dir).with_context(|| format!("creating {}", dir.display()))?;
        if let Some(gid) = proxy_gid {
            grant_group(&dir, gid, 0o710);
        }
        Ok(Self {
            dir,
            runtime_dir,
            supervisor_bin,
            runtime,
            podman_bin,
            volume_pool,
            rootfs_pool,
            proxy_gid,
            restarts: HashMap::new(),
            waiting_for_volume: HashSet::new(),
            pre_start_snapshotted: HashSet::new(),
            cleaned_orphans: HashSet::new(),
            status_wake,
        })
    }

    pub fn mark_pre_start_snapshotted(&mut self, id: &str) -> bool {
        self.pre_start_snapshotted.insert(id.to_string())
    }

    /// Starts supervisors for wanted pods that have none, and stops supervisors
    /// of pods that are no longer wanted.
    pub fn reconcile(&mut self, wanted: &[PodSpec], private: &Private) {
        let wanted_ids: HashSet<&str> = wanted.iter().map(|p| p.id.as_str()).collect();
        let held = self.volumes_in_use();

        for pod in wanted {
            if self.supervisor_pid(&pod.id).is_some() {
                self.restarts.remove(&pod.id);
                continue;
            }
            // A job runs once. When its supervisor has ended with a result, the
            // job is done, however it went; the control plane decides what follows.
            if pod.restart == fyrtal_spec::pod::Restart::Never && self.finished(&pod.id) {
                continue;
            }
            // A volume is written by one pod at a time. When a database's pod is
            // replaced, the new one waits here until the old one has gone; two
            // PostgreSQL servers on one data directory would destroy it.
            let holder = pod.volumes.iter().find_map(|v| held.get(&v.id).filter(|other| **other != pod.id).map(|other| (&v.id, other)));
            if let Some((volume, other)) = holder {
                if self.waiting_for_volume.insert(pod.id.clone()) {
                    eprintln!("fyrtal-agent: pod {} waits for volume {volume}, still held by pod {other}", pod.id);
                }
                continue;
            }
            self.waiting_for_volume.remove(&pod.id);
            if let Some(b) = self.restarts.get(&pod.id) {
                if Instant::now() < b.not_before {
                    continue;
                }
            }
            let attempts = self.restarts.get(&pod.id).map_or(0, |b| b.attempts);
            let delay = Duration::from_secs(1 << attempts.min(6)).min(RESTART_DELAY_MAX);
            self.restarts.insert(
                pod.id.clone(),
                Backoff {
                    attempts: attempts + 1,
                    not_before: Instant::now() + delay,
                },
            );
            match self.start(pod, private.secrets.get(&pod.id), private.registry.get(&pod.id)) {
                Ok(pid) => eprintln!("fyrtal-agent: started supervisor {pid} for pod {}", pod.id),
                Err(e) => eprintln!("fyrtal-agent: cannot start pod {}: {e:#}", pod.id),
            }
        }

        for id in self.known_ids() {
            if wanted_ids.contains(id.as_str()) {
                continue;
            }
            self.restarts.remove(&id);
            self.pre_start_snapshotted.remove(&id);
            match self.supervisor_pid(&id) {
                Some(pid) => {
                    eprintln!("fyrtal-agent: stopping pod {id}");
                    // SAFETY: plain signal delivery to a pid we verified belongs to this pod's supervisor.
                    unsafe { libc::kill(pid, libc::SIGTERM) };
                }
                None => {
                    // If the supervisor died abnormally (e.g. SIGKILL/OOM) before running
                    // cleanup, sweep any orphaned container, netns, veth, and tmpfs dir once.
                    if !self.finished(&id) && self.cleaned_orphans.insert(id.clone()) {
                        let pod_id = id.clone();
                        let runtime = self.runtime.clone();
                        let podman = self.podman_bin.clone();
                        let runtime_dir = self.runtime_dir.clone();
                        let rootfs_pool = self.rootfs_pool.clone();
                        tokio::spawn(async move {
                            cleanup_orphaned_pod(&runtime, &podman, &pod_id, &runtime_dir, rootfs_pool.as_deref()).await;
                        });
                    }
                    // Wipe key material as soon as the supervisor exits; only logs/status stay for an hour.
                    let pod_dir = self.dir.join(&id);
                    let _ = fs::remove_file(pod_dir.join("tls/key.pem"));
                    let _ = fs::remove_file(pod_dir.join("public.json"));
                    let _ = fs::remove_file(pod_dir.join("edge.key"));
                    self.remove_if_old(&id);
                }
            }
        }
    }

    /// Whether the pod's supervisor has ended and left a final status.
    fn finished(&self, id: &str) -> bool {
        fs::read(self.dir.join(id).join("status.json"))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .and_then(|status| status.get("phase").and_then(Value::as_str).map(|p| matches!(p, "exited" | "failed")))
            .unwrap_or(false)
    }

    /// Stores the certificates of a pod's public hostnames where its supervisor
    /// reads them, or removes the file when the pod has none.
    /// Gives a pod with a public port the key(s) its edge signs with. Without it
    /// the pod's supervisor accepts no public connection. When `previous` is
    /// present during key rotation, both keys are written (one per line) so
    /// in-flight connections signed with the old key remain valid.
    pub fn write_edge_key(&self, id: &str, key: Option<&str>, previous: Option<&str>) {
        let pod_dir = self.dir.join(id);
        let path = pod_dir.join("edge.key");
        let Some(key) = key else {
            return;
        };
        let contents = match previous.filter(|p| !p.is_empty() && *p != key) {
            Some(prev) => format!("{key}\n{prev}\n"),
            None => key.to_string(),
        };
        if fs::read_to_string(&path).ok().as_deref() == Some(contents.as_str()) {
            return;
        }
        let tmp = pod_dir.join("edge.key.tmp");
        let written = create_private_dir(&pod_dir).and_then(|_| {
            let mut file = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
            std::io::Write::write_all(&mut file, contents.as_bytes())?;
            fs::rename(&tmp, &path)
        });
        if written.is_err() {
            eprintln!("fyrtal-agent: cannot write the edge's key for pod {id}");
        } else {
            self.grant_proxy_read(&pod_dir, &path);
            self.notify_reload(id);
        }
    }

    pub fn write_public(&self, id: &str, certificates: Option<&Value>) {
        let pod_dir = self.dir.join(id);
        let path = pod_dir.join("public.json");
        let Some(certificates) = certificates else {
            let _ = fs::remove_file(&path);
            return;
        };
        let Ok(bytes) = serde_json::to_vec(certificates) else {
            return;
        };
        if fs::read(&path).ok().as_deref() == Some(bytes.as_slice()) {
            return;
        }
        let tmp = pod_dir.join("public.json.tmp");
        let written = create_private_dir(&pod_dir).and_then(|_| {
            // It holds private keys, like the files under `tls`.
            let mut file = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
            std::io::Write::write_all(&mut file, &bytes)?;
            fs::rename(&tmp, &path)
        });
        if written.is_err() {
            eprintln!("fyrtal-agent: cannot write the public certificates of pod {id}");
        } else {
            self.grant_proxy_read(&pod_dir, &path);
            self.notify_reload(id);
        }
    }

    fn start(
        &self,
        pod: &PodSpec,
        secrets: Option<&std::collections::BTreeMap<String, String>>,
        registry: Option<&Value>,
    ) -> Result<i32> {
        let pod_dir = self.dir.join(&pod.id);
        create_private_dir(&pod_dir)?;
        let spec_path = pod_dir.join("spec.json");
        // The spec contains environment values, so it is private like the env file.
        let mut spec_file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&spec_path)?;
        serde_json::to_writer_pretty(&mut spec_file, pod)?;
        let log_path = pod_dir.join("supervisor.log");
        if fs::metadata(&log_path).is_ok_and(|m| m.len() > SUPERVISOR_LOG_MAX) {
            let _ = fs::rename(&log_path, pod_dir.join("supervisor.1.log"));
        }
        let log = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&log_path)?;

        // Secret values go to the supervisor through a pipe: not on its command
        // line, which every user on the host can read, and not in a file.
        let secrets = secrets.filter(|_| !pod.secrets.is_empty());
        let secrets_json = match (secrets, registry) {
            (None, None) => None,
            _ => Some(serde_json::to_vec(&json!({
                "secrets": secrets.cloned().unwrap_or_default(),
                "registry": registry,
            }))?),
        };
        let mut command = Command::new(&self.supervisor_bin);
        command
            .arg("run")
            .arg("--spec")
            .arg(&spec_path)
            .arg("--state-dir")
            .arg(&self.dir)
            .arg("--runtime-dir")
            .arg(&self.runtime_dir)
            .arg("--runtime")
            .arg(&self.runtime)
            .arg("--podman")
            .arg(&self.podman_bin);
        if let Some(pool) = &self.volume_pool {
            command.arg("--volume-pool").arg(pool);
        }
        if let Some(rootfs_pool) = &self.rootfs_pool {
            command.arg("--rootfs-pool").arg(rootfs_pool);
        }
        if secrets_json.is_some() {
            command.arg("--secrets-stdin").stdin(Stdio::piped());
        } else {
            command.stdin(Stdio::null());
        }
        let mut child = command
            .stdout(log.try_clone()?)
            .stderr(log)
            // Its own process group: signals sent to the agent do not reach it.
            .process_group(0)
            .spawn()
            .with_context(|| format!("running {}", self.supervisor_bin))?;
        let pid = child.id().context("supervisor exited at once")? as i32;
        fs::write(pod_dir.join("supervisor.pid"), pid.to_string())?;
        if let (Some(bytes), Some(mut stdin)) = (secrets_json, child.stdin.take()) {
            tokio::spawn(async move {
                use tokio::io::AsyncWriteExt;
                let _ = stdin.write_all(&bytes).await;
                // Dropping the pipe tells the supervisor that all secrets have arrived.
            });
        }
        // Collect the exit status when it ends, so it does not linger as a zombie,
        // and immediately wake status reporting so job completions / crashes report fast.
        let wake = self.status_wake.clone();
        tokio::spawn(async move {
            let mut child = child;
            let _ = child.wait().await;
            wake.notify_one();
        });
        Ok(pid)
    }

    /// Which pod currently holds each volume: every pod with a live supervisor
    /// holds the volumes its spec mounts, wanted or not.
    /// Whether this pod has ever been started here.
    pub fn is_known(&self, id: &str) -> bool {
        self.dir.join(id).join("spec.json").is_file()
    }

    /// Asks the supervisor of whichever pod uses the volume to stop, and says
    /// whether the volume is free now. The supervisor stops its container
    /// first, so "free" means nothing writes to the volume any more.
    pub fn free_volume(&self, volume: &str) -> bool {
        let Some(pod) = self.volumes_in_use().remove(volume) else {
            return true;
        };
        if let Some(pid) = self.supervisor_pid(&pod) {
            // SAFETY: sending a signal has no memory effects.
            unsafe { libc::kill(pid, libc::SIGTERM) };
        }
        false
    }

    fn volumes_in_use(&self) -> HashMap<String, String> {
        let mut held = HashMap::new();
        for id in self.known_ids() {
            if self.supervisor_pid(&id).is_none() {
                continue;
            }
            let spec: Option<PodSpec> = fs::read(self.dir.join(&id).join("spec.json"))
                .ok()
                .and_then(|bytes| serde_json::from_slice(&bytes).ok());
            for volume in spec.map(|s| s.volumes).unwrap_or_default() {
                held.insert(volume.id, id.clone());
            }
        }
        held
    }

    /// The pid of the pod's live supervisor, if there is one.
    ///
    /// A pid file alone proves nothing after a reboot or once the pid is reused,
    /// so the process's command line must name this pod's spec.
    fn supervisor_pid(&self, id: &str) -> Option<i32> {
        let pid: i32 = fs::read_to_string(self.dir.join(id).join("supervisor.pid"))
            .ok()?
            .trim()
            .parse()
            .ok()?;
        let cmdline = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        let wanted = self.dir.join(id).join("spec.json");
        let wanted = wanted.to_string_lossy();
        let is_ours = cmdline
            .split(|b| *b == 0)
            .any(|arg| String::from_utf8_lossy(arg) == wanted);
        // A zombie still has a command line; its state says it is gone.
        let zombie = fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|s| s.rsplit(") ").next().map(|rest| rest.starts_with('Z')))
            .unwrap_or(false);
        (is_ours && !zombie).then_some(pid)
    }

    fn known_ids(&self) -> Vec<String> {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        entries
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_dir())
            .filter_map(|e| e.file_name().into_string().ok())
            .collect()
    }

    fn remove_if_old(&mut self, id: &str) {
        let pod_dir = self.dir.join(id);
        let last_touched = fs::metadata(pod_dir.join("status.json"))
            .or_else(|_| fs::metadata(&pod_dir))
            .and_then(|m| m.modified())
            .unwrap_or(SystemTime::now());
        if last_touched.elapsed().unwrap_or_default() > KEEP_STOPPED_FOR {
            let _ = fs::remove_dir_all(&pod_dir);
            self.cleaned_orphans.remove(id);
        }
    }

    /// Writes the addresses of the services a pod uses, where its supervisor reads them.
    /// The file is only replaced when its content changes, so supervisors reload only then.
    pub fn write_endpoints(&self, id: &str, endpoints: &Value) {
        self.write_json(id, "endpoints.json", endpoints);
    }

    /// Writes who may open connections to a pod, where its supervisor reads that.
    pub fn write_access(&self, id: &str, access: &Value) {
        self.write_json(id, "access.json", access);
    }

    /// Writes whom a pod scrapes for metrics and who may scrape it, where its supervisor reads that.
    pub fn write_scrape(&self, id: &str, scrape: &Value) {
        self.write_json(id, "scrape.json", scrape);
    }

    /// Writes where a pod's logs are sent, where its supervisor reads that.
    pub fn write_logs(&self, id: &str, logs: &Value) {
        self.write_json(id, "logs.json", logs);
    }

    fn write_json(&self, id: &str, file: &str, value: &Value) {
        let pod_dir = self.dir.join(id);
        let path = pod_dir.join(file);
        let Ok(bytes) = serde_json::to_vec(value) else {
            return;
        };
        if fs::read(&path).ok().as_deref() == Some(bytes.as_slice()) {
            return;
        }
        let tmp = pod_dir.join(format!("{file}.tmp"));
        let written = create_private_dir(&pod_dir).and_then(|_| {
            let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
            std::io::Write::write_all(&mut f, &bytes)?;
            fs::rename(&tmp, &path)
        });
        if written.is_err() {
            eprintln!("fyrtal-agent: cannot write {file} for pod {id}");
        } else {
            self.grant_proxy_read(&pod_dir, &path);
            self.notify_reload(id);
        }
    }

    fn grant_proxy_read(&self, pod_dir: &Path, file: &Path) {
        if let Some(gid) = self.proxy_gid {
            grant_group(pod_dir, gid, 0o750);
            grant_group(file, gid, 0o640);
        }
    }

    /// Best-effort ping to the supervisor's control socket so file changes take
    /// effect immediately rather than waiting for the 2-second poll interval.
    pub fn notify_reload(&self, id: &str) {
        let sock = self.runtime_dir.join(id).join("control.sock");
        if !sock.exists() {
            return;
        }
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            if let Ok(Ok(mut stream)) =
                tokio::time::timeout(Duration::from_millis(250), tokio::net::UnixStream::connect(&sock)).await
            {
                let _ = stream.write_all(b"{\"op\":\"reload\"}\n").await;
            }
        });
    }

    /// Whether the pod has no certificate yet, has one without its key, or its
    /// certificate is due for renewal.
    ///
    /// The key is wiped when a pod stops while the certificate stays with the logs.
    /// A pod started again under the same name, as after a failed deploy is tried
    /// again, would otherwise look provided for and never be given a key.
    pub fn needs_certificate(&self, id: &str) -> bool {
        let cert = self.dir.join(id).join("tls/cert.pem");
        if !self.dir.join(id).join("tls/key.pem").exists() {
            return true;
        }
        match fs::metadata(&cert).and_then(|m| m.modified()) {
            Ok(written) => written.elapsed().unwrap_or_default() > RENEW_CERTIFICATE_AFTER,
            Err(_) => true,
        }
    }

    /// Stores a certificate for the pod's supervisor to pick up.
    ///
    /// The certificate is written last: until it lands, the supervisor sees a key
    /// that does not match the old certificate, refuses the pair and keeps its
    /// previous settings.
    pub fn store_certificate(&self, id: &str, cert_pem: &str, key_pem: &str, ca_pem: &str) -> Result<()> {
        let tls = self.dir.join(id).join("tls");
        create_private_dir(&tls)?;
        for (name, content) in [("ca.pem", ca_pem), ("key.pem", key_pem), ("cert.pem", cert_pem)] {
            let tmp = tls.join(format!("{name}.tmp"));
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            std::io::Write::write_all(&mut file, content.as_bytes())?;
            let dest = tls.join(name);
            fs::rename(&tmp, &dest)?;
            if let Some(gid) = self.proxy_gid {
                grant_group(&self.dir.join(id), gid, 0o750);
                grant_group(&tls, gid, 0o750);
                grant_group(&dest, gid, 0o640);
            }
        }
        self.notify_reload(id);
        Ok(())
    }

    /// What each wanted pod is doing, as its supervisor last recorded it.
    pub fn statuses(&self, wanted: &[PodSpec]) -> Vec<Value> {
        wanted
            .iter()
            .map(|pod| {
                let alive = self.supervisor_pid(&pod.id).is_some();
                let recorded: Option<Value> = fs::read(self.dir.join(&pod.id).join("status.json"))
                    .ok()
                    .and_then(|bytes| serde_json::from_slice(&bytes).ok());
                let mut status = recorded.unwrap_or_else(|| json!({ "id": pod.id, "phase": "pending" }));
                let phase = status.get("phase").and_then(Value::as_str).unwrap_or("pending");
                // A status that claims activity with no supervisor behind it is stale.
                if !alive && matches!(phase, "pulling" | "starting" | "running" | "restarting") {
                    status["phase"] = json!("lost");
                    status["health"] = json!("unknown");
                }
                status["supervisor_alive"] = json!(alive);
                status
            })
            .collect()
    }
}

fn grant_group(path: &Path, gid: u32, mode: u32) {
    if let Ok(c) = std::ffi::CString::new(path.to_string_lossy().as_bytes()) {
        // SAFETY: valid NUL-terminated path passed to chown(-1, gid).
        unsafe { libc::chown(c.as_ptr(), u32::MAX, gid) };
    }
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
}

/// Best-effort cleanup of container, netns, veth, and tmpfs runtime directory
/// left behind when a pod's supervisor died abnormally (e.g. SIGKILL/OOM).
async fn cleanup_orphaned_pod(
    runtime: &str,
    podman: &str,
    pod_id: &str,
    runtime_dir: &Path,
    rootfs_pool: Option<&Path>,
) {
    let netns = format!("fy-{pod_id}");
    let host_if = format!("fy{:010x}", fyrtal_spec::hash::fnv1a(pod_id.as_bytes()) & 0xff_ffff_ffff);
    if runtime == "podman" {
        let _ = tokio::time::timeout(
            Duration::from_secs(10),
            Command::new(podman)
                .args(["rm", "--force", "--ignore", &netns])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status(),
        )
        .await;
    } else {
        let oci_root = runtime_dir.parent().unwrap_or(runtime_dir).join("oci");
        let _ = tokio::time::timeout(
            Duration::from_secs(10),
            Command::new(runtime)
                .arg("--root")
                .arg(oci_root.join("state"))
                .args(["delete", "--force", &netns])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status(),
        )
        .await;
        let bundle = oci_root.join("bundles").join(&netns);
        #[cfg(target_os = "linux")]
        if let Ok(c) = std::ffi::CString::new(bundle.join("rootfs").to_string_lossy().as_bytes()) {
            // SAFETY: valid NUL-terminated path passed to umount2(MNT_DETACH).
            unsafe { libc::umount2(c.as_ptr(), libc::MNT_DETACH) };
        }
        let _ = fs::remove_dir_all(&bundle);
        if let Some(pool) = rootfs_pool {
            let subvol = pool.join(&netns);
            if subvol.exists() {
                let _ = Command::new("btrfs")
                    .args(["subvolume", "delete"])
                    .arg(&subvol)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .await;
                let _ = fs::remove_dir_all(&subvol);
            }
        }
    }
    for args in [["netns", "del", &netns], ["link", "del", &host_if]] {
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            Command::new("ip")
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status(),
        )
        .await;
    }
    let _ = fs::remove_dir_all(runtime_dir.join(pod_id));
    eprintln!("fyrtal-agent: swept orphaned runtime resources for stopped pod {pod_id}");
}
