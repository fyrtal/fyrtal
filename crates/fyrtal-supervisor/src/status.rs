//! The pod's observed state, written to `status.json` for the agent to read.

use std::fs;
use std::io;
use std::path::Path;

use serde::Serialize;

use crate::logs::now_ms;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    /// Downloading the image.
    Pulling,
    Starting,
    Running,
    /// The container exited and will be started again after a delay.
    Restarting,
    /// The supervisor is done: the pod was stopped, or a job finished.
    Exited,
    /// The supervisor could not run the pod at all.
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum HealthState {
    /// A health check is configured but has not passed or failed enough times yet.
    Unknown,
    Healthy,
    Unhealthy,
}

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub id: String,
    pub phase: Phase,
    pub health: HealthState,
    pub address: String,
    pub image: String,
    pub restarts: u32,
    pub health_failures: u32,
    pub started_at_ms: Option<u64>,
    pub last_exit_code: Option<i32>,
    /// Why the container last ended, when the kernel or the runtime knows:
    /// for example that it ran out of memory.
    pub last_exit_reason: Option<String>,
    pub error: Option<String>,
    /// CPU and memory the container uses; absent until first measured.
    pub usage: Option<crate::stats::Usage>,
    /// Connections and bytes through the pod's listeners.
    pub traffic: Option<crate::stats::TrafficReport>,
    pub updated_at_ms: u64,
}

impl Status {
    pub fn new(id: &str, address: String, image: &str) -> Self {
        Self {
            id: id.to_string(),
            phase: Phase::Starting,
            health: HealthState::Unknown,
            address,
            image: image.to_string(),
            restarts: 0,
            health_failures: 0,
            started_at_ms: None,
            last_exit_code: None,
            last_exit_reason: None,
            error: None,
            usage: None,
            traffic: None,
            updated_at_ms: now_ms(),
        }
    }

    /// Writes to a temporary file and renames it, so a reader never sees half a file.
    pub fn write(&mut self, path: &Path) -> io::Result<()> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        self.updated_at_ms = now_ms();
        let tmp = path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(self)?;
        let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(&bytes)?;
        fs::rename(&tmp, path)
    }
}
