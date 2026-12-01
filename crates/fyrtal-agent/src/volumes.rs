//! Persistent volumes on this host.
//!
//! The host has one *volume pool*: a directory on a filesystem that can take
//! atomic snapshots. Each volume is a directory in it:
//!
//! ```text
//! <pool>/<volume id>/data            the live data, mounted into the pod
//! <pool>/<volume id>/snaps/<time>    read-only snapshots, named by Unix milliseconds
//! ```
//!
//! A snapshot is taken in one instant across the whole volume. That is what
//! makes it safe for a running database: PostgreSQL finds its files exactly as
//! they were at that instant and recovers from its own journal, the same way it
//! does after a power cut.
//!
//! The filesystem is behind [`Backend`]. btrfs is implemented; ZFS is meant to be
//! the second, when there is a machine with it to test on.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, PartialEq)]
enum Backend {
    Btrfs,
}

pub struct Volumes {
    pool: PathBuf,
    backend: Backend,
    /// Whether each volume is held to its declared size.
    limited: bool,
    /// Size limits already applied, so they are set once and again only when they change.
    limits: HashMap<String, u64>,
    /// Space each volume's live data takes, in MB, as of its last measurement.
    used: HashMap<String, u64>,
}

/// How many of a volume's newest snapshots are named in its status.
const SNAPSHOTS_REPORTED: usize = 30;

fn run(program: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("running `{program}`"))?;
    if !out.status.success() {
        bail!("{program} {} failed: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn text(path: &Path) -> &str {
    path.to_str().unwrap_or_default()
}

/// Checks that a volume id is a single safe path segment (`[a-z0-9-]`, max 64 chars).
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn require_id(id: &str) -> Result<()> {
    if !valid_id(id) {
        bail!("invalid volume id {id:?}");
    }
    Ok(())
}

/// Deterministic btrfs level-1 parent qgroup id covering a volume's live data and snapshots.
fn parent_qgroup(id: &str) -> String {
    let n = (fyrtal_spec::hash::fnv1a(id.as_bytes()) & 0x7fff_ffff).max(1);
    format!("1/{n}")
}

fn subvol_id(path: &Path) -> Option<String> {
    let out = run("btrfs", &["subvolume", "show", text(path)]).ok()?;
    for line in out.lines() {
        if let Some(rest) = line.trim().strip_prefix("Subvolume ID:") {
            let num = rest.trim();
            if !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) {
                return Some(format!("0/{num}"));
            }
        }
    }
    None
}

fn assign_to_parent(pool: &Path, subvol: &Path, parent: &str) {
    if let Some(child) = subvol_id(subvol) {
        let _ = run("btrfs", &["qgroup", "assign", "--no-rescan", &child, parent, text(pool)])
            .or_else(|_| run("btrfs", &["qgroup", "assign", &child, parent, text(pool)]));
    }
}

/// A snapshot name is the time it was taken, in Unix milliseconds.
fn parse_snapshot_name(name: &str) -> Option<u64> {
    (name.len() >= 13 && name.bytes().all(|b| b.is_ascii_digit()))
        .then(|| name.parse().ok())
        .flatten()
}

/// The snapshots to delete so that the newest `keep` remain. `names` in any order.
fn to_prune(mut names: Vec<u64>, keep: usize) -> Vec<u64> {
    names.sort_unstable();
    let excess = names.len().saturating_sub(keep);
    names.truncate(excess);
    names
}

impl Volumes {
    /// Opens the pool, checking that its filesystem can do what volumes need.
    ///
    /// With `limited`, the pool must be able to hold each volume to its declared
    /// size, and opening fails if it cannot. Without it a volume can grow until
    /// the pool is full, taking space from every other project on the host.
    pub fn open(pool: &Path, limited: bool) -> Result<Self> {
        let kind = run("stat", &["-f", "-c", "%T", text(pool)])
            .with_context(|| format!("looking at the volume pool {}", pool.display()))?;
        let backend = match kind.trim() {
            "btrfs" => Backend::Btrfs,
            other => bail!(
                "the volume pool {} is on {other}, which cannot take atomic snapshots; btrfs is supported",
                pool.display()
            ),
        };
        if limited {
            // Size limits per volume need quota accounting switched on for the pool.
            run("btrfs", &["quota", "enable", text(pool)]).context(
                "enabling size limits on the volume pool; a host that cannot limit volumes \
                 must be started with --unlimited-volumes, which is unsafe with more than one tenant",
            )?;
        } else {
            eprintln!("fyrtal-agent: WARNING: volumes are not limited in size; one project can fill the pool for all");
        }
        Ok(Self {
            pool: pool.to_path_buf(),
            backend,
            limited,
            limits: HashMap::new(),
            used: HashMap::new(),
        })
    }

    /// Size of the pool in MB.
    pub fn pool_mb(&self) -> u64 {
        run("stat", &["-f", "-c", "%b %S", text(&self.pool)])
            .ok()
            .and_then(|out| {
                let mut parts = out.split_whitespace().map(|p| p.parse::<u64>().ok());
                Some(parts.next()?? * parts.next()?? / (1024 * 1024))
            })
            .unwrap_or(0)
    }

    fn data(&self, id: &str) -> PathBuf {
        fyrtal_spec::pod::volume_data_dir(&self.pool, id)
    }

    fn snaps(&self, id: &str) -> PathBuf {
        self.pool.join(id).join("snaps")
    }

    /// Creates the volume if it does not exist and applies its size limit.
    /// An existing volume's data is never touched.
    pub fn ensure(&mut self, id: &str, size_mb: u64, uid: Option<u32>, gid: Option<u32>) -> Result<()> {
        require_id(id)?;
        let data = self.data(id);
        if !data.is_dir() {
            fs::create_dir_all(self.snaps(id))?;
            match self.backend {
                Backend::Btrfs => run("btrfs", &["subvolume", "create", text(&data)])?,
            };
            if uid.is_some() || gid.is_some() {
                let owner = match (uid, gid) {
                    (Some(u), Some(g)) => format!("{u}:{g}"),
                    (Some(u), None) => format!("{u}"),
                    (None, Some(g)) => format!(":{g}"),
                    (None, None) => unreachable!(),
                };
                if let Err(e) = run("chown", &[&owner, text(&data)]) {
                    eprintln!("fyrtal-agent: warning: cannot chown volume {id} to {owner}: {e:#}");
                }
            }
            eprintln!("fyrtal-agent: created volume {id}");
        }
        fs::create_dir_all(self.snaps(id))?;
        if self.limited && self.limits.get(id) != Some(&size_mb) && size_mb > 0 {
            match self.backend {
                Backend::Btrfs => {
                    let parent = parent_qgroup(id);
                    let _ = run("btrfs", &["qgroup", "create", &parent, text(&self.pool)]);
                    assign_to_parent(&self.pool, &data, &parent);
                    for ts in self.snapshot_times(id) {
                        assign_to_parent(&self.pool, &self.snaps(id).join(ts.to_string()), &parent);
                    }
                    // Apply limit to the parent qgroup (covering live data + snapshots) and the live subvol.
                    let limit = format!("{size_mb}M");
                    let _ = run("btrfs", &["qgroup", "limit", &limit, &parent, text(&self.pool)]);
                    run("btrfs", &["qgroup", "limit", &limit, text(&data)])?;
                }
            };
            self.limits.insert(id.to_string(), size_mb);
        }
        Ok(())
    }

    fn snapshot_times(&self, id: &str) -> Vec<u64> {
        if !valid_id(id) {
            return Vec::new();
        }
        let Ok(entries) = fs::read_dir(self.snaps(id)) else {
            return Vec::new();
        };
        entries
            .filter_map(|e| e.ok())
            .filter_map(|e| parse_snapshot_name(&e.file_name().to_string_lossy()))
            .collect()
    }

    /// Takes a read-only snapshot of the volume as it is at this instant.
    pub fn snapshot(&self, id: &str) -> Result<u64> {
        require_id(id)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
        let target = self.snaps(id).join(now.to_string());
        match self.backend {
            Backend::Btrfs => {
                run("btrfs", &["subvolume", "snapshot", "-r", text(&self.data(id)), text(&target)])?;
                if self.limited {
                    assign_to_parent(&self.pool, &target, &parent_qgroup(id));
                }
            }
        };
        Ok(now)
    }

    fn restored_file(&self, id: &str) -> PathBuf {
        self.pool.join(id).join("restored.json")
    }

    /// The number of the last restore carried out, or attempted, on this volume.
    pub fn restored(&self, id: &str) -> u64 {
        if !valid_id(id) {
            return 0;
        }
        self.restore_record(id)["id"].as_u64().unwrap_or(0)
    }

    fn restore_record(&self, id: &str) -> Value {
        if !valid_id(id) {
            return Value::Null;
        }
        fs::read(self.restored_file(id)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null)
    }

    /// Puts the volume back to what one of its snapshots holds. Nothing may be
    /// using the volume. The data as it was just before is kept as a snapshot
    /// of its own, so a restore to the wrong moment can itself be undone.
    ///
    /// The outcome is written down under the restore's number whether it
    /// worked or not, so a restore that cannot work is not tried forever.
    pub fn restore(&mut self, id: &str, restore: u64, snapshot_ms: u64) -> Result<()> {
        require_id(id)?;
        let done = self.swap_in(id, snapshot_ms);
        let record = json!({
            "id": restore,
            "snapshot_ms": snapshot_ms,
            "ok": done.is_ok(),
            "error": done.as_ref().err().map(|e| format!("{e:#}")),
            "at_ms": SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0),
        });
        fs::write(self.restored_file(id), serde_json::to_vec(&record)?)?;
        // The limit belonged to the directory that was replaced.
        self.limits.remove(id);
        done
    }

    fn swap_in(&self, id: &str, snapshot_ms: u64) -> Result<()> {
        let source = self.snaps(id).join(snapshot_ms.to_string());
        if !source.is_dir() {
            anyhow::bail!("the volume has no snapshot taken at {snapshot_ms}; it may have been deleted to make room for newer ones");
        }
        let data = self.data(id);
        let staging = self.pool.join(id).join("data.restore");
        let backup = self.pool.join(id).join("data.old");
        self.snapshot(id).context("keeping the data as it was before the restore")?;
        match self.backend {
            Backend::Btrfs => {
                // Clean any leftover staging subvolume from an interrupted restore.
                if staging.exists() {
                    let _ = run("btrfs", &["subvolume", "delete", text(&staging)]);
                }
                if backup.exists() {
                    let _ = run("btrfs", &["subvolume", "delete", text(&backup)]);
                }
                // Create the new writable subvolume BEFORE touching live `data`.
                run("btrfs", &["subvolume", "snapshot", text(&source), text(&staging)])?;
                fs::rename(&data, &backup).with_context(|| {
                    let _ = run("btrfs", &["subvolume", "delete", text(&staging)]);
                    "moving live data aside"
                })?;
                if let Err(e) = fs::rename(&staging, &data) {
                    // Roll back the rename so live `data` is never left missing.
                    let _ = fs::rename(&backup, &data);
                    let _ = run("btrfs", &["subvolume", "delete", text(&staging)]);
                    return Err(e).context("activating restored volume");
                }
                let _ = run("btrfs", &["subvolume", "delete", text(&backup)]);
            }
        };
        Ok(())
    }

    /// Measures how much space the volume's live data takes. Walking a large
    /// volume is slow, so this is done when a snapshot is taken, not on every report.
    pub fn measure(&mut self, id: &str) {
        if !valid_id(id) {
            return;
        }
        let measured = run("du", &["-sm", text(&self.data(id))])
            .ok()
            .and_then(|out| out.split_whitespace().next()?.parse().ok());
        if let Some(mb) = measured {
            self.used.insert(id.to_string(), mb);
        }
    }

    /// Deletes the oldest snapshots, leaving the newest `keep`.
    pub fn prune(&self, id: &str, keep: usize) -> Result<()> {
        require_id(id)?;
        for time in to_prune(self.snapshot_times(id), keep) {
            let path = self.snaps(id).join(time.to_string());
            match self.backend {
                Backend::Btrfs => run("btrfs", &["subvolume", "delete", text(&path)])?,
            };
        }
        Ok(())
    }

    /// Permanently removes a detached volume and all its snapshots from the pool.
    pub fn remove(&mut self, id: &str) -> Result<()> {
        require_id(id)?;
        let root = self.pool.join(id);
        if !root.exists() {
            self.limits.remove(id);
            self.used.remove(id);
            return Ok(());
        }
        match self.backend {
            Backend::Btrfs => {
                for time in self.snapshot_times(id) {
                    let snap = self.snaps(id).join(time.to_string());
                    let _ = run("btrfs", &["subvolume", "delete", text(&snap)]);
                }
                for extra in ["data", "data.restore", "data.old"] {
                    let sub = root.join(extra);
                    if sub.exists() {
                        let _ = run("btrfs", &["subvolume", "delete", text(&sub)]);
                    }
                }
                if self.limited {
                    let _ = run("btrfs", &["qgroup", "destroy", &parent_qgroup(id), text(&self.pool)]);
                }
            }
        }
        let _ = fs::remove_dir_all(&root);
        self.limits.remove(id);
        self.used.remove(id);
        eprintln!("fyrtal-agent: removed detached volume {id}");
        Ok(())
    }

    /// Creates a new writable volume as an instant copy-on-write btrfs snapshot
    /// of an existing volume's live data subvolume.
    pub fn clone_from(&mut self, source_id: &str, target_id: &str, size_mb: u64, uid: Option<u32>, gid: Option<u32>) -> Result<()> {
        require_id(source_id)?;
        require_id(target_id)?;
        if source_id == target_id {
            bail!("cannot clone volume {source_id:?} onto itself");
        }
        let src = self.data(source_id);
        if !src.is_dir() {
            bail!("source volume {source_id:?} does not exist on this host");
        }
        let dst = self.data(target_id);
        if dst.exists() {
            bail!("target volume {target_id:?} already exists on this host");
        }
        fs::create_dir_all(self.snaps(target_id))?;
        match self.backend {
            Backend::Btrfs => {
                run("btrfs", &["subvolume", "snapshot", text(&src), text(&dst)])
                    .with_context(|| format!("cloning btrfs subvolume {source_id} -> {target_id}"))?;
            }
        }
        // Remove stale PostgreSQL PID lockfile if the source was running at snapshot time;
        // Postgres recovers cleanly from its WAL journal on first boot of the clone.
        let _ = fs::remove_file(dst.join("pgdata").join("postmaster.pid"));
        // Also remove any standby.signal in case the source was ever in standby mode.
        let _ = fs::remove_file(dst.join("pgdata").join("standby.signal"));
        if uid.is_some() || gid.is_some() {
            let owner = match (uid, gid) {
                (Some(u), Some(g)) => format!("{u}:{g}"),
                (Some(u), None) => format!("{u}"),
                (None, Some(g)) => format!(":{g}"),
                (None, None) => unreachable!(),
            };
            let _ = run("chown", &[&owner, text(&dst)]);
        }
        if self.limited && size_mb > 0 {
            match self.backend {
                Backend::Btrfs => {
                    let parent = parent_qgroup(target_id);
                    let _ = run("btrfs", &["qgroup", "create", &parent, text(&self.pool)]);
                    assign_to_parent(&self.pool, &dst, &parent);
                    let limit = format!("{size_mb}M");
                    let _ = run("btrfs", &["qgroup", "limit", &limit, &parent, text(&self.pool)]);
                    run("btrfs", &["qgroup", "limit", &limit, text(&dst)])?;
                }
            }
            self.limits.insert(target_id.to_string(), size_mb);
        }
        eprintln!("fyrtal-agent: cloned volume {source_id} -> {target_id} (btrfs CoW)");
        Ok(())
    }

    /// What the control plane is told about a volume.
    pub fn status(&self, id: &str) -> Value {
        let mut times = self.snapshot_times(id);
        times.sort_unstable_by(|a, b| b.cmp(a));
        json!({
            "id": id,
            "exists": self.data(id).is_dir(),
            "limited": self.limited,
            "used_mb": self.used.get(id),
            "snapshots": times.len(),
            "latest_snapshot_ms": times.first(),
            "oldest_snapshot_ms": times.last(),
            // Newest first.
            "snapshot_times_ms": times.iter().take(SNAPSHOTS_REPORTED).collect::<Vec<_>>(),
            // The last restore here and how it went; null if there was none.
            "restored": self.restore_record(id),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_names_are_millisecond_timestamps() {
        assert_eq!(parse_snapshot_name("1795632597816"), Some(1795632597816));
        for bad in ["", "123", "17956325978xx", "latest", "1795632597816.tmp"] {
            assert_eq!(parse_snapshot_name(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn pruning_keeps_the_newest() {
        assert_eq!(to_prune(vec![30, 10, 20, 40], 2), [10, 20]);
        assert_eq!(to_prune(vec![30, 10], 2), Vec::<u64>::new());
        assert_eq!(to_prune(vec![30, 10], 5), Vec::<u64>::new());
        assert_eq!(to_prune(vec![30, 10, 20], 0), [10, 20, 30]);
        assert_eq!(to_prune(vec![], 3), Vec::<u64>::new());
    }
}
