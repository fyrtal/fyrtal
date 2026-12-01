//! The container runtime behind an interface.
//!
//! The supervisor owns networking, logs and lifecycle; the runtime only pulls an
//! image and runs a process from it inside a namespace the supervisor prepared.
//! Both `Podman` and direct OCI (`crun`/`youki` in [`crate::oci`]) implement
//! [`Runtime`].

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::process::Command;

use crate::logs::Log;
use crate::supervisor::RegistryAuth;
use fyrtal_spec::pod::PodSpec;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait Runtime: Send + Sync {
    /// Succeeds with `true` when the image is already present on the host.
    fn image_exists<'a>(&'a self, image: &'a str) -> BoxFuture<'a, Result<bool>>;
    /// Downloads the image. `auth` holds registry credentials when the project has any;
    /// `auth_file` is a temporary path on tmpfs for runtimes that read credentials from a file.
    fn pull_image<'a>(
        &'a self,
        image: &'a str,
        auth: Option<&'a RegistryAuth>,
        auth_file: &'a Path,
        log: &'a Log,
    ) -> BoxFuture<'a, Result<()>>;
    /// Runs the container in the foreground: the returned command stays alive as long
    /// as the container does, and its stdout and stderr are the container's.
    /// The image must already be present.
    /// `passed` names variables the container takes from this command's own
    /// environment instead of the env file: those whose values have several lines.
    /// `file_mounts` lists `(host_path, container_path)` read-only bind mounts.
    fn run(
        &self,
        spec: &PodSpec,
        name: &str,
        netns_path: &str,
        env_file: &Path,
        passed: &[String],
        file_mounts: &[(PathBuf, String)],
    ) -> Result<Command>;
    /// Runs a command inside the running container with extra environment variables.
    fn exec_with_env(&self, name: &str, env: &[(&str, String)], argv: &[String]) -> Command;
    /// Asks the container to stop, killing it after `grace_secs`.
    fn stop<'a>(&'a self, name: &'a str, grace_secs: u64) -> BoxFuture<'a, ()>;
    /// Kills and removes the container and any runtime-owned bundle/mounts if they exist.
    fn remove<'a>(&'a self, name: &'a str) -> BoxFuture<'a, ()>;
    /// Returns the container's cgroup v2 directory on the host, when available.
    fn cgroup_dir<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Option<PathBuf>>;
    /// Returns `true` if the kernel OOM-killed the container.
    fn oom_killed<'a>(&'a self, name: &'a str) -> BoxFuture<'a, bool>;
}

pub struct Podman {
    bin: String,
    /// The host's volume pool, where pods' persistent volumes live.
    volume_pool: Option<std::path::PathBuf>,
    /// The name servers pods ask. Empty leaves it to the runtime, which copies
    /// the host's, and those are often reachable from the host only.
    dns: Vec<String>,
}

impl Podman {
    pub fn new(bin: impl Into<String>, volume_pool: Option<std::path::PathBuf>) -> Self {
        Self {
            bin: bin.into(),
            volume_pool,
            dns: Vec::new(),
        }
    }

    pub fn with_dns(mut self, dns: Vec<String>) -> Self {
        self.dns = dns;
        self
    }

    fn cmd(&self) -> Command {
        Command::new(&self.bin)
    }
}

/// The capabilities a container starts with. Enough for the usual images, which
/// start as root, prepare their files and drop to an ordinary user.
const CAPABILITIES: &str = "chown,dac_override,fowner,fsetid,kill,net_bind_service,setgid,setuid";
/// Processes and threads a pod may have at once.
const PIDS_LIMIT: u32 = 4096;

impl Runtime for Podman {
    fn image_exists<'a>(&'a self, image: &'a str) -> BoxFuture<'a, Result<bool>> {
        Box::pin(async move {
            let mut c = self.cmd();
            c.args(["image", "exists", image])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            Ok(c.status()
                .await
                .context("asking the container runtime about the image")?
                .success())
        })
    }

    fn pull_image<'a>(
        &'a self,
        image: &'a str,
        auth: Option<&'a RegistryAuth>,
        auth_file: &'a Path,
        log: &'a Log,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let written_auth = if let Some(auth) = auth {
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(auth_file)
                    .context("writing the registry credentials")?;
                f.write_all(crate::supervisor::auth_file_content(auth).as_bytes())?;
                true
            } else {
                false
            };

            let mut c = self.cmd();
            c.arg("pull");
            if written_auth {
                c.arg("--authfile").arg(auth_file);
            }
            c.arg(image)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);

            let res = async {
                let mut child = c.spawn().context("starting the image pull")?;
                let out = tokio::spawn(crate::supervisor::pump(
                    child.stdout.take().expect("piped"),
                    "runtime",
                    log.clone(),
                ));
                let err = tokio::spawn(crate::supervisor::pump(
                    child.stderr.take().expect("piped"),
                    "runtime",
                    log.clone(),
                ));
                let exit = child.wait().await.context("waiting for the image pull")?;
                let _ = out.await;
                let _ = err.await;
                if !exit.success() {
                    anyhow::bail!("pulling {image} failed; see the pod log");
                }
                Ok(())
            }
            .await;

            if written_auth {
                let _ = std::fs::remove_file(auth_file);
            }
            res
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
        let mut c = self.cmd();
        c.arg("run")
            // Not removed when it exits: the supervisor first asks why it ended,
            // then removes it or replaces it with the next start.
            .arg("--replace")
            .args(["--name", name])
            // Join the namespace the supervisor built; podman configures no network itself.
            .arg(format!("--network=ns:{netns_path}"))
            // The supervisor pulls beforehand, so starting never waits on a download.
            .arg("--pull=never")
            // Without these the container inherits the host's name: every pod would
            // be called the same and would learn which host it runs on.
            .arg("--uts=private")
            .arg(format!("--hostname={}", spec.id))
            // Output goes straight to the supervisor's pipes; podman keeps no copy.
            .arg("--log-driver=passthrough")
            // Stated explicitly: a host configured with cgroups disabled would otherwise
            // run the container with no CPU or memory limit and report no error.
            .arg("--cgroups=enabled")
            .arg("--cgroupns=private")
            // A small init process as PID 1: it forwards signals to the application and
            // reaps orphaned children, which most applications do not do themselves.
            .arg("--init")
            // What a container's root may do, stated here so it does not depend on
            // how the host is configured: own files, switch to another user, bind
            // a low port, signal its own processes. Nothing that reaches the network
            // below TCP and UDP, the kernel, or devices.
            .arg("--cap-drop=all")
            .arg(format!("--cap-add={CAPABILITIES}"))
            // A program cannot gain privileges its parent did not have, whatever
            // files the image contains.
            .arg("--security-opt=no-new-privileges")
            // A runaway application exhausts its own processes, not the host's.
            .arg(format!("--pids-limit={PIDS_LIMIT}"))
            .arg("--env-file")
            .arg(env_file)
            .arg(format!("--stop-timeout={}", spec.stop_grace_secs));
        // A name without a value means "as in my own environment": the only way
        // to hand over a value that has line breaks, which a file of lines cannot hold.
        for name in passed {
            c.arg("--env").arg(name);
        }
        for server in &self.dns {
            c.arg(format!("--dns={server}"));
        }
        if let Some(cpu) = spec.resources.cpu {
            // The reservation decides the pod's share when the host is busy.
            c.arg(format!("--cpu-shares={}", ((cpu * 1024.0).round() as u64).max(2)));
        }
        if let Some(limit) = spec.resources.cpu_limit.or(spec.resources.cpu) {
            // The limit, or the reservation when there is none, is the most it may use.
            c.arg(format!("--cpus={limit}"));
        }
        if let Some(mem) = spec.resources.memory_mb {
            c.arg(format!("--memory={mem}m"));
            c.arg(format!("--memory-swap={mem}m"));
        }
        // The supervisor has already checked that the pool is set and the volumes exist.
        if let Some(pool) = &self.volume_pool {
            for v in &spec.volumes {
                let source = fyrtal_spec::pod::volume_data_dir(pool, &v.id);
                c.arg(format!("--volume={}:{}", source.display(), v.path));
            }
        }
        // Read-only config and secret files written into memory-backed runtime storage.
        for (source, dest) in file_mounts {
            c.arg(format!("--volume={}:{dest}:ro", source.display()));
        }
        // Everything after the image is the container's command, never a podman flag.
        c.arg(&spec.image).args(&spec.command);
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
                .arg("stop")
                .arg(format!("--time={grace_secs}"))
                .arg(name)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await;
        })
    }

    fn remove<'a>(&'a self, name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let mut rm = self.cmd();
            rm.args(["rm", "--force", "--ignore", name])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            let _ = tokio::time::timeout(Duration::from_secs(10), rm.status()).await;
        })
    }

    fn cgroup_dir<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Option<PathBuf>> {
        Box::pin(async move {
            let mut cmd = self.cmd();
            cmd.args(["inspect", "--type", "container", "--format", "{{.State.CgroupPath}}", name])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            let out = tokio::time::timeout(Duration::from_secs(5), cmd.output()).await.ok()?.ok()?;
            let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !out.status.success() || path.is_empty() {
                return None;
            }
            let dir = Path::new("/sys/fs/cgroup").join(path.trim_start_matches('/'));
            // Some runtimes put the container's own processes one level down.
            [dir.join("container"), dir].into_iter().find(|d| d.join("memory.current").exists())
        })
    }

    fn oom_killed<'a>(&'a self, name: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let mut cmd = self.cmd();
            cmd.args(["inspect", "--type", "container", "--format", "{{.State.OOMKilled}}", name])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            tokio::time::timeout(Duration::from_secs(5), cmd.output())
                .await
                .ok()
                .and_then(Result::ok)
                .is_some_and(|out| String::from_utf8_lossy(&out.stdout).trim() == "true")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(c: &Command) -> Vec<String> {
        c.as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    fn spec(json: &str) -> PodSpec {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn run_puts_image_and_command_last() {
        let spec = spec(
            r#"{ "id": "api-1", "image": "busybox:1.36", "command": ["sh", "-c", "echo hi"],
                 "network": { "address": "fd00::10" },
                 "resources": { "cpu": 0.5, "memory_mb": 256 } }"#,
        );
        let c = Podman::new("podman", None).run(&spec, "fy-api-1", "/run/netns/fy-api-1", Path::new("/s/env"), &[], &[]).unwrap();
        let a = args(&c);
        assert_eq!(a[0], "run");
        assert!(a.contains(&"--network=ns:/run/netns/fy-api-1".to_string()));
        assert!(a.contains(&"--cgroups=enabled".to_string()));
        assert!(a.contains(&"--cap-drop=all".to_string()));
        assert!(a.iter().any(|x| x.starts_with("--cap-add=") && !x.contains("net_raw") && !x.contains("sys_admin")));
        assert!(a.contains(&"--security-opt=no-new-privileges".to_string()));
        assert!(a.contains(&"--pids-limit=4096".to_string()));
        assert!(a.contains(&"--hostname=api-1".to_string()));
        assert!(a.contains(&"--cpus=0.5".to_string()));
        assert!(a.contains(&"--memory=256m".to_string()));
        assert_eq!(&a[a.len() - 4..], ["busybox:1.36", "sh", "-c", "echo hi"]);
    }

    #[test]
    fn run_mounts_volumes_from_the_pool() {
        let spec = spec(
            r#"{ "id": "db-1", "image": "postgres:17", "network": { "address": "fd00::10" },
                 "volumes": [{ "id": "main-0123456789", "path": "/var/lib/postgresql/data" }] }"#,
        );
        let podman = Podman::new("podman", Some("/pool".into()));
        let a = args(&podman.run(
            &spec,
            "fy-db-1",
            "/run/netns/fy-db-1",
            Path::new("/s/env"),
            &[],
            &[(std::path::PathBuf::from("/run/fyrtal/db-1/files/f0"), "/etc/app/config.yaml".to_string())],
        ).unwrap());
        assert!(a.contains(&"--volume=/pool/main-0123456789/data:/var/lib/postgresql/data".to_string()));
        assert!(a.contains(&"--volume=/run/fyrtal/db-1/files/f0:/etc/app/config.yaml:ro".to_string()));
        assert_eq!(a.last().unwrap(), "postgres:17");
    }

    #[test]
    fn a_variable_passed_by_name_comes_before_the_image() {
        let spec: PodSpec = serde_json::from_str(r#"{ "id": "a", "image": "busybox", "network": { "address": "fd00::1" } }"#).unwrap();
        let c = Podman::new("podman", None).run(&spec, "fy-a", "/run/netns/fy-a", Path::new("/s/env"), &["SIGNING_KEY".to_string()], &[]).unwrap();
        let a: Vec<String> = c.as_std().get_args().map(|s| s.to_string_lossy().into_owned()).collect();
        let at = a.windows(2).position(|w| w == ["--env", "SIGNING_KEY"]).expect("the variable is named, without a value");
        assert!(at < a.iter().position(|x| x == "busybox").unwrap(), "after the image it would be an argument of the application");
    }

    #[test]
    fn run_omits_limits_when_not_set() {
        let spec = spec(r#"{ "id": "a", "image": "busybox", "network": { "address": "fd00::10" } }"#);
        let c = Podman::new("podman", None).run(&spec, "fy-a", "/run/netns/fy-a", Path::new("/s/env"), &[], &[]).unwrap();
        let a = args(&c);
        assert!(!a.iter().any(|x| x.starts_with("--cpus") || x.starts_with("--memory")));
        assert_eq!(a.last().unwrap(), "busybox");
    }

    #[test]
    fn run_applies_cpu_limit_even_without_cpu_reservation() {
        let spec = spec(r#"{ "id": "a", "image": "busybox", "network": { "address": "fd00::10" }, "resources": { "cpu_limit": 1.5 } }"#);
        let c = Podman::new("podman", None).run(&spec, "fy-a", "/run/netns/fy-a", Path::new("/s/env"), &[], &[]).unwrap();
        let a = args(&c);
        assert!(a.contains(&"--cpus=1.5".to_string()));
        assert!(!a.iter().any(|x| x.starts_with("--cpu-shares")));
    }
}
