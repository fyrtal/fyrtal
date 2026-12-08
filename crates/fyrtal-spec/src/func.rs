//! The Wasm function specification handed by `fyrtal-agent` to `fyrtal-wasm`.
//!
//! Unlike container pods (which each get their own network namespace and
//! supervisor process), all functions on a host share one `fyrtal-wasm` daemon
//! listening on a single reserved IPv6 address inside the host's `/64` prefix.

use std::collections::BTreeMap;
use std::net::Ipv6Addr;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::pod::{PublicRoute, Upstream};

/// Interface ID reserved inside a host's `/64` pod prefix for `fyrtal-wasm`.
///
/// Pod IPv6 addresses start from `::1` and increment sequentially; placing the
/// shared Wasm runtime at `::f000:1` keeps it cleanly separated from pod IDs.
pub const WASM_HOST_SUFFIX: u128 = 0x0000_0000_f000_0001;

/// Computes the host's `fyrtal-wasm` IPv6 address from its `/64` pod prefix.
pub fn wasm_host_address(prefix: Ipv6Addr) -> Ipv6Addr {
    let hi = u128::from(prefix) & 0xffff_ffff_ffff_ffff_0000_0000_0000_0000;
    Ipv6Addr::from(hi | WASM_HOST_SUFFIX)
}

/// Default per-invocation linear memory ceiling (32 MiB).
pub const DEFAULT_FUNCTION_MEMORY_MB: u64 = 32;
pub const MIN_FUNCTION_MEMORY_MB: u64 = 4;
pub const MAX_FUNCTION_MEMORY_MB: u64 = 256;

/// Default per-invocation wall-clock / epoch timeout (5 seconds).
pub const DEFAULT_FUNCTION_TIMEOUT_MS: u64 = 5_000;
pub const MIN_FUNCTION_TIMEOUT_MS: u64 = 100;
pub const MAX_FUNCTION_TIMEOUT_MS: u64 = 30_000;

/// Default maximum concurrent invocations per function per host.
pub const DEFAULT_FUNCTION_CONCURRENCY: u32 = 64;
pub const MAX_FUNCTION_CONCURRENCY: u32 = 1024;

/// Database host binding granted to a Wasm function via `uses:` (exposed to the
/// guest through the `fyrtal:data/postgres` or `fyrtal:data/redis` WIT interfaces).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseBinding {
    /// Target name as declared in `uses:` (e.g. `"main"`, `"main-read"`, `"main-pooler"`, `"cache"`).
    pub name: String,
    /// Database engine: `"postgres"` or `"redis"`.
    pub engine: String,
    /// mTLS identity of the target database/replica/pooler pod.
    pub identity: String,
    /// Name of the secret entry holding the database password.
    pub password_secret: String,
    /// PostgreSQL username (empty for Redis).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user: String,
    /// PostgreSQL database name (empty for Redis).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub database: String,
}

/// Compiled Wasm function spec sent to a host's `fyrtal-wasm` daemon.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionSpec {
    /// Deterministic identifier unique per project/revision (e.g. `fn-webhooks-a1b2c3d4e5`).
    pub id: String,
    pub project: String,
    pub name: String,
    pub environment: String,
    /// OCI Wasm / Spin registry image reference.
    pub image: String,
    /// Plain environment variables visible via `wasi:cli/environment`.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Secret names delivered out-of-band (memory-backed tmpfs), never stored here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<String>,
    /// Maximum Wasm linear memory per invocation, in MiB.
    #[serde(default = "default_memory_mb")]
    pub max_memory_mb: u64,
    /// Maximum invocation duration before epoch interruption kills the guest.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Maximum concurrent invocations allowed on this host for this function.
    #[serde(default = "default_concurrency")]
    pub max_concurrency: u32,
    /// Explicit outbound HTTPS/HTTP origins allowed from `wasi:http/outgoing-handler`.
    /// Empty means no external internet access is permitted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egress: Vec<String>,
    /// Whether this function accepts public HTTPS requests on `PUBLIC_PORT`.
    #[serde(default)]
    pub public: bool,
    /// Path-prefix routes owned by this function when it is the primary owner of a `spec.routes` hostname.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<PublicRoute>,
    /// This function's mTLS identity (`<fn>.<env>.<project>.fyrtal.internal`).
    pub identity: String,
    /// Project services/functions/databases this function connects to over project mTLS.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uses: Vec<Upstream>,
    /// Direct Postgres/Redis WIT host bindings derived from database entries in `uses:`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub databases: Vec<DatabaseBinding>,
    /// Optional 5-field UTC cron schedule (e.g. `"*/5 * * * *"`). Triggered by `fyrtal-core`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<String>,
}

fn default_memory_mb() -> u64 {
    DEFAULT_FUNCTION_MEMORY_MB
}
fn default_timeout_ms() -> u64 {
    DEFAULT_FUNCTION_TIMEOUT_MS
}
fn default_concurrency() -> u32 {
    DEFAULT_FUNCTION_CONCURRENCY
}

impl FunctionSpec {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let spec: Self = serde_json::from_str(&raw).with_context(|| format!("parsing {}", path.display()))?;
        spec.validate()?;
        Ok(spec)
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.is_empty() || self.id.len() > 48 {
            bail!("function id {:?} must be 1..=48 characters", self.id);
        }
        if self.image.trim().is_empty() || self.image.contains("://") {
            bail!("function {} image {:?} must be an OCI registry reference", self.id, self.image);
        }
        if self.identity.trim().is_empty() {
            bail!("function {} identity must not be empty", self.id);
        }
        if !(MIN_FUNCTION_MEMORY_MB..=MAX_FUNCTION_MEMORY_MB).contains(&self.max_memory_mb) {
            bail!(
                "function {} max_memory_mb ({}) must be between {} and {}",
                self.id,
                self.max_memory_mb,
                MIN_FUNCTION_MEMORY_MB,
                MAX_FUNCTION_MEMORY_MB
            );
        }
        if !(MIN_FUNCTION_TIMEOUT_MS..=MAX_FUNCTION_TIMEOUT_MS).contains(&self.timeout_ms) {
            bail!(
                "function {} timeout_ms ({}) must be between {} and {}",
                self.id,
                self.timeout_ms,
                MIN_FUNCTION_TIMEOUT_MS,
                MAX_FUNCTION_TIMEOUT_MS
            );
        }
        if self.max_concurrency == 0 || self.max_concurrency > MAX_FUNCTION_CONCURRENCY {
            bail!(
                "function {} max_concurrency ({}) must be between 1 and {}",
                self.id,
                self.max_concurrency,
                MAX_FUNCTION_CONCURRENCY
            );
        }
        if let Some(sched) = &self.schedule {
            crate::cron::Schedule::parse(sched)
                .map_err(|e| anyhow::anyhow!("function {} invalid schedule {:?}: {e}", self.id, sched))?;
        }
        for db in &self.databases {
            if !matches!(db.engine.as_str(), "postgres" | "redis") {
                bail!("function {} database {} has unsupported engine {:?}", self.id, db.name, db.engine);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_host_address_uses_prefix_high_bits() {
        let prefix: Ipv6Addr = "fd00:1234:5678:9abc::".parse().unwrap();
        assert_eq!(wasm_host_address(prefix), "fd00:1234:5678:9abc::f000:1".parse::<Ipv6Addr>().unwrap());
    }
}
