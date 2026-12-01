//! Cgroup v2 self-isolation for `fyrtal-supervisor`.
//!
//! The supervisor runs outside the container's cgroup so it can manage the
//! container and carry its mTLS/public connections. Without limits of its own,
//! a pod could bypass its CPU and memory caps by flooding its supervisor with
//! logs, scrapes, or TLS connections.
//!
//! On Linux with cgroup v2 delegation (enabled by `Delegate=yes` on
//! `fyrtal-agent.service`), the supervisor places itself in a dedicated leaf
//! cgroup capped in proportion to its pod's reservation and removes that leaf
//! on clean exit.

use std::path::PathBuf;

use fyrtal_spec::pod::PodSpec;

const CPU_PERIOD_USEC: u64 = 100_000;
const MIN_CPU_QUOTA_USEC: u64 = 50_000; // 0.5 vCPU
const MAX_CPU_QUOTA_USEC: u64 = 400_000; // 4.0 vCPU
const BASE_MEMORY_MB: u64 = 64;
const MAX_EXTRA_MEMORY_MB: u64 = 192; // 256 MiB total ceiling
const SUPERVISOR_PIDS_MAX: u32 = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub cpu_quota_usec: u64,
    pub cpu_period_usec: u64,
    pub memory_max_bytes: u64,
    pub pids_max: u32,
}

impl Limits {
    /// Derives supervisor cgroup limits from the pod's own resource reservation.
    pub fn for_pod(spec: &PodSpec) -> Self {
        let ceiling = spec.resources.cpu_limit.or(spec.resources.cpu).unwrap_or(1.0);
        let cpu_quota_usec = ((ceiling * CPU_PERIOD_USEC as f64).round() as u64)
            .clamp(MIN_CPU_QUOTA_USEC, MAX_CPU_QUOTA_USEC);
        let pod_mem_mb = spec.resources.memory_mb.unwrap_or(256);
        let mem_mb = BASE_MEMORY_MB + (pod_mem_mb / 4).min(MAX_EXTRA_MEMORY_MB);
        Self {
            cpu_quota_usec,
            cpu_period_usec: CPU_PERIOD_USEC,
            memory_max_bytes: mem_mb * 1024 * 1024,
            pids_max: SUPERVISOR_PIDS_MAX,
        }
    }
}

/// Keeps track of the supervisor's own cgroup so it is cleaned up on exit.
pub struct Guard {
    #[allow(dead_code)]
    dir: PathBuf,
    #[allow(dead_code)]
    return_to: PathBuf,
}

#[cfg(target_os = "linux")]
impl Drop for Guard {
    fn drop(&mut self) {
        // Move this process out of the leaf before removing it; otherwise rmdir gets EBUSY.
        let pid = std::process::id().to_string();
        let _ = std::fs::write(self.return_to.join("cgroup.procs"), &pid);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// Parses the cgroup v2 unified hierarchy path from `/proc/self/cgroup` content.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn parse_cgroup_v2_path(proc_cgroup: &str) -> Option<String> {
    proc_cgroup.lines().find_map(|line| {
        let rest = line.strip_prefix("0::")?;
        let trimmed = rest.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    })
}

/// Places the current supervisor process into a capped cgroup v2 leaf, best-effort.
/// Returns `None` on non-Linux hosts or when cgroup v2 delegation is unavailable.
#[cfg(target_os = "linux")]
pub fn enter(pod_id: &str, limits: Limits) -> Option<Guard> {
    let proc_cg = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let rel = parse_cgroup_v2_path(&proc_cg)?;
    let root = std::path::Path::new("/sys/fs/cgroup");
    let current = root.join(rel.trim_start_matches('/'));

    // When started by `fyrtal-agent`, the agent lives in `<delegated>/agent`
    // and supervisors belong in `<delegated>/supervisors/fy-<pod_id>`.
    let (supervisors_dir, return_to) = if current.file_name().and_then(|n| n.to_str()) == Some("agent") {
        let base = current.parent()?.to_path_buf();
        (base.join("supervisors"), current.clone())
    } else {
        // Standalone supervisor (e.g. `dev/try-supervisor.sh`): try a sibling under parent.
        let parent = current.parent()?.to_path_buf();
        (parent.join("fyrtal-supervisors"), current.clone())
    };

    if std::fs::create_dir_all(&supervisors_dir).is_err() {
        return None;
    }
    // Enable controllers on the supervisors parent best-effort.
    for controller in ["+cpu", "+memory", "+pids"] {
        let _ = std::fs::write(supervisors_dir.join("cgroup.subtree_control"), controller);
    }

    let leaf = supervisors_dir.join(format!("fy-{pod_id}"));
    if std::fs::create_dir_all(&leaf).is_err() {
        return None;
    }

    let _ = std::fs::write(leaf.join("memory.max"), limits.memory_max_bytes.to_string());
    let _ = std::fs::write(leaf.join("memory.swap.max"), "0");
    let _ = std::fs::write(
        leaf.join("cpu.max"),
        format!("{} {}", limits.cpu_quota_usec, limits.cpu_period_usec),
    );
    let _ = std::fs::write(leaf.join("pids.max"), limits.pids_max.to_string());

    if std::fs::write(leaf.join("cgroup.procs"), std::process::id().to_string()).is_err() {
        let _ = std::fs::remove_dir(&leaf);
        return None;
    }
    Some(Guard { dir: leaf, return_to })
}

#[cfg(not(target_os = "linux"))]
pub fn enter(_pod_id: &str, _limits: Limits) -> Option<Guard> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(json: &str) -> PodSpec {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn limits_scale_with_pod_resources_and_stay_bounded() {
        let small = spec(r#"{ "id": "a", "image": "busybox", "network": { "address": "fd00::1" }, "resources": { "cpu": 0.1, "memory_mb": 64 } }"#);
        let l = Limits::for_pod(&small);
        assert_eq!(l.cpu_quota_usec, MIN_CPU_QUOTA_USEC);
        assert_eq!(l.memory_max_bytes, (64 + 16) * 1024 * 1024);
        assert_eq!(l.pids_max, SUPERVISOR_PIDS_MAX);

        let big = spec(r#"{ "id": "b", "image": "busybox", "network": { "address": "fd00::2" }, "resources": { "cpu": 2.0, "cpu_limit": 8.0, "memory_mb": 4096 } }"#);
        let l = Limits::for_pod(&big);
        assert_eq!(l.cpu_quota_usec, MAX_CPU_QUOTA_USEC);
        assert_eq!(l.memory_max_bytes, 256 * 1024 * 1024);
    }

    #[test]
    fn parses_cgroup_v2_path() {
        assert_eq!(parse_cgroup_v2_path("0::/system.slice/fyrtal-agent.service/agent\n"), Some("/system.slice/fyrtal-agent.service/agent".to_string()));
        assert_eq!(parse_cgroup_v2_path("1:name=systemd:/foo\n0::/\n"), Some("/".to_string()));
        assert_eq!(parse_cgroup_v2_path("1:cpu:/foo\n"), None);
    }
}
