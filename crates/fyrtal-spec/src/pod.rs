//! The pod specification the agent hands to a supervisor.

use std::collections::BTreeMap;
use std::net::Ipv6Addr;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PodSpec {
    /// Unique on the host. Used in the names of the network namespace and the container.
    pub id: String,
    pub image: String,
    /// Replaces the image's default command when not empty.
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Names of the secrets the pod needs. The values are not part of the spec:
    /// they reach the supervisor separately and it refuses to start without them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<String>,
    pub network: Network,
    /// Persistent volumes mounted into the container. The agent creates them;
    /// the supervisor only mounts what already exists.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<VolumeMount>,
    /// Read-only files written by the supervisor into tmpfs and bind-mounted into the container.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<FileMount>,
    #[serde(default)]
    pub resources: Resources,
    #[serde(default)]
    pub health: Option<Health>,
    #[serde(default)]
    pub restart: Restart,
    /// Seconds the container gets to stop after SIGTERM before it is killed.
    #[serde(default = "default_stop_grace")]
    pub stop_grace_secs: u64,
    /// Encrypted connections to and from other services. Without it the pod is
    /// reachable by nobody and reaches no other service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh: Option<Mesh>,
    /// Whether the supervisor mounts Fyrtal's database tool read-only at [`DBTOOL_PATH`]:
    /// for backup and restore jobs, and for a database that archives its write-ahead log.
    #[serde(default, skip_serializing_if = "is_false")]
    pub tools: bool,
}

/// Where a pod with `tools` finds `fyrtal-dbtool`.
pub const DBTOOL_PATH: &str = "/usr/local/bin/fyrtal-dbtool";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeMount {
    /// The volume's id on the host. It outlives the pods that mount it.
    pub id: String,
    /// Absolute path inside the container.
    pub path: String,
}

/// A read-only file mounted into the container from memory-backed runtime storage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileMount {
    /// Absolute file path inside the container.
    pub path: String,
    /// Inline file content (for non-secret config files). Mutually exclusive with `secret`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// Name of a secret (listed in `secrets`) whose value is written to this file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
}

/// Maximum combined size of inline `files` content per pod (256 KiB).
pub const MAX_INLINE_FILES_BYTES: usize = 256 * 1024;

/// Where a volume's live data is on a host, given the host's volume pool.
/// Snapshots of the volume live next to it, under `snaps`.
pub fn volume_data_dir(pool: &Path, volume_id: &str) -> std::path::PathBuf {
    pool.join(volume_id).join("data")
}

/// Canonical registry name used for credential matching:
/// `index.docker.io` and `registry-1.docker.io` normalize to `docker.io`.
pub fn canonical_registry(server: &str) -> &str {
    match server {
        "index.docker.io" | "registry-1.docker.io" | "docker.io" => "docker.io",
        other => other,
    }
}

/// The canonical registry an image reference names: `ghcr.io` for `ghcr.io/acme/shop:v1`,
/// `docker.io` for `postgres:17`, `library/postgres`, `index.docker.io/library/postgres`.
pub fn image_registry(image: &str) -> &str {
    let trimmed = image.trim();
    match trimmed.split_once('/') {
        Some((first, _)) if first.contains('.') || first.contains(':') || first == "localhost" => {
            canonical_registry(first)
        }
        _ => "docker.io",
    }
}

/// Parsed OCI image reference (`registry/repository:tag` or `@sha256:...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedImageRef {
    /// Host used for HTTP requests (`registry-1.docker.io` for Docker Hub).
    pub registry_host: String,
    /// Canonical registry key used to match credentials (`docker.io` for Docker Hub).
    pub auth_server: String,
    pub repository: String,
    /// Tag (`v1`, `latest`) or immutable digest (`sha256:...`).
    pub reference: String,
}

impl ParsedImageRef {
    pub fn parse(raw: &str) -> Result<Self> {
        let raw = raw.trim();
        if raw.is_empty() {
            bail!("empty image reference");
        }
        if raw.contains("://") {
            bail!("image reference {raw:?} must not contain a URL scheme");
        }
        if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
            bail!("image reference {raw:?} contains invalid whitespace or control characters");
        }
        // Split digest (`@sha256:...`) or tag (`:v1`), careful not to split a registry port.
        // Also supports `repo:tag@sha256:...` (digest takes precedence over tag, per OCI/Docker).
        let (name_part, reference) = if let Some((left, digest)) = raw.split_once('@') {
            let last_slash = left.rfind('/');
            let stripped = match left.rfind(':') {
                Some(colon) if last_slash.is_none_or(|s| colon > s) => &left[..colon],
                _ => left,
            };
            (stripped, digest.to_string())
        } else {
            let last_slash = raw.rfind('/');
            match raw.rfind(':') {
                Some(colon) if last_slash.is_none_or(|s| colon > s) => {
                    (&raw[..colon], raw[colon + 1..].to_string())
                }
                _ => (raw, "latest".to_string()),
            }
        };
        if name_part.is_empty() || reference.is_empty() {
            bail!("invalid image reference {raw:?}");
        }
        let (auth_server, registry_host, repository) = match name_part.split_once('/') {
            Some((first, rest))
                if first.contains('.') || first.contains(':') || first == "localhost" =>
            {
                let auth = canonical_registry(first).to_string();
                let host = if auth == "docker.io" {
                    "registry-1.docker.io".to_string()
                } else {
                    first.to_string()
                };
                let repo = if auth == "docker.io" && !rest.contains('/') {
                    format!("library/{rest}")
                } else {
                    rest.to_string()
                };
                (auth, host, repo)
            }
            Some(_) => (
                "docker.io".to_string(),
                "registry-1.docker.io".to_string(),
                name_part.to_string(),
            ),
            None => (
                "docker.io".to_string(),
                "registry-1.docker.io".to_string(),
                format!("library/{name_part}"),
            ),
        };
        if repository.is_empty() || repository.starts_with('/') || repository.ends_with('/') {
            bail!("invalid image repository in {raw:?}");
        }
        Ok(Self {
            registry_host,
            auth_server,
            repository,
            reference,
        })
    }

    pub fn is_digest(&self) -> bool {
        self.reference.starts_with("sha256:")
    }

    pub fn is_local_host(&self) -> bool {
        self.registry_host == "localhost"
            || self.registry_host.starts_with("localhost:")
            || self.registry_host.starts_with("127.0.0.1")
            || self.registry_host.starts_with("[::1]")
    }

    pub fn base_url(&self) -> String {
        let scheme = if self.is_local_host() { "http" } else { "https" };
        format!("{scheme}://{}", self.registry_host)
    }
}

/// Parses `registry=https://mirror.example.com` entries into `(canonical_registry, mirror_base_url)`.
/// A bare URL without `=` applies as a mirror for `docker.io`.
pub fn parse_registry_mirrors(entries: &[String]) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for raw in entries {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (reg, url) = match trimmed.split_once('=') {
            Some((r, u)) => (canonical_registry(r.trim()).to_string(), u.trim().trim_end_matches('/').to_string()),
            None => ("docker.io".to_string(), trimmed.trim_end_matches('/').to_string()),
        };
        if reg.is_empty() || (!url.starts_with("https://") && !url.starts_with("http://")) {
            bail!("invalid registry mirror {raw:?} (expected `docker.io=https://mirror.example.com`)");
        }
        out.push((reg, url));
    }
    Ok(out)
}

/// Default port for host-to-host content-addressed OCI blob peer cache over Platform CA mTLS.
pub const BLOB_PEER_PORT: u16 = 7446;

/// Port on a pod's service address where its supervisor accepts mutual TLS.
pub const MESH_PORT: u16 = 7443;
/// A dependency that names no port of its own gets the first free one from here up.
pub const LOCAL_PORT_FIRST: u16 = 10000;
/// Port on a pod's service address where its supervisor hands the pod's metrics
/// to the project's scrapers, over mutual TLS.
pub const METRICS_PORT: u16 = 7444;
/// Port on a scraper's own `localhost` where its supervisor serves the list of
/// pods to scrape and each pod's metrics.
pub const SCRAPE_PORT: u16 = 9900;
/// Port on a pod's service address where its supervisor accepts connections
/// from the public edge: TLS with the hostname's public certificate, no client
/// certificate.
pub const PUBLIC_PORT: u16 = 8443;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mesh {
    /// This pod's identity, the DNS name in its certificate.
    pub identity: String,
    /// The application's plain port inside the pod. Inbound connections are
    /// decrypted and forwarded here; without it the pod accepts none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_port: Option<u16>,
    /// The services this pod connects to.
    #[serde(default)]
    pub uses: Vec<Upstream>,
    /// Whether the pod is reachable from the internet through the edge. Its
    /// supervisor then also listens on [`PUBLIC_PORT`], once the agent has
    /// stored a public certificate for it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub public: bool,
    /// Where the application serves metrics in the Prometheus text format. The
    /// supervisor then also listens on [`METRICS_PORT`] and passes requests from
    /// the project's scrapers on to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics: Option<Metrics>,
    /// Whether this pod collects the metrics of the project's other pods. Its
    /// supervisor then listens on [`SCRAPE_PORT`] of the pod's `localhost`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub scrapes: bool,
    /// When true, the application speaks cleartext HTTP/2 (h2c / gRPC) on `app_port`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub h2c: bool,
    /// Path-based public routes served by this pod's public listener (when one hostname
    /// dispatches across multiple services of the same project over mTLS).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<PublicRoute>,
}

/// One path-prefix route handled by a public supervisor listener.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicRoute {
    pub hostname: String,
    /// Path prefix starting with `/`, matched by longest segment prefix.
    pub path: String,
    /// Target service name in the same project.
    pub service: String,
    /// Target service's mTLS identity.
    pub identity: String,
    /// Whether the target service speaks cleartext HTTP/2 (h2c / gRPC).
    #[serde(default, skip_serializing_if = "is_false")]
    pub h2c: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metrics {
    /// The application's plain port for metrics inside the pod.
    pub port: u16,
    pub path: String,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    /// Name of the dependency in the application spec.
    pub name: String,
    /// Identity the other side must present.
    pub identity: String,
    /// Port on the pod's own `localhost` where the application reaches it, in
    /// plain text. The pod's supervisor listens there, inside the pod's network
    /// namespace, so nothing but this pod can connect to it.
    pub local_port: u16,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    /// The pod's own routed IPv6 address, inside its network namespace. The
    /// application's outgoing traffic comes from it; nothing outside the host
    /// can open a connection to it.
    pub address: Ipv6Addr,
    /// Address on the host's side of the pod's link, where only the supervisor
    /// listens. Other services reach the pod through it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_address: Option<Ipv6Addr>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    /// Reserved vCPU, fractions allowed. Under contention the pod gets CPU time
    /// in proportion to it.
    pub cpu: Option<f64>,
    pub memory_mb: Option<u64>,
    /// The most vCPU the pod may use when the host has idle capacity. Without
    /// it the pod is capped at its reservation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_limit: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Health {
    /// Run inside the container; exit code 0 means healthy. Empty when the
    /// check is an HTTP request instead.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    /// An HTTP request the supervisor makes to the application; any answer
    /// below 400 means healthy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpCheck>,
    #[serde(default = "default_health_interval")]
    pub interval_secs: u64,
    #[serde(default = "default_health_timeout")]
    pub timeout_secs: u64,
    /// Consecutive failures before the pod is reported unhealthy.
    #[serde(default = "default_health_retries")]
    pub retries: u32,
    /// Delay before the first check.
    #[serde(default)]
    pub start_period_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpCheck {
    pub port: u16,
    /// Starts with `/`.
    pub path: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Restart {
    /// Services: start the container again whenever it exits.
    #[default]
    Always,
    /// Jobs: run once and report the exit code.
    Never,
}

fn default_stop_grace() -> u64 {
    10
}
fn default_health_interval() -> u64 {
    10
}
fn default_health_timeout() -> u64 {
    5
}
fn default_health_retries() -> u32 {
    3
}

impl PodSpec {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading pod spec {}", path.display()))?;
        let spec: PodSpec = serde_json::from_str(&text)
            .with_context(|| format!("parsing pod spec {}", path.display()))?;
        spec.validate()?;
        Ok(spec)
    }

    pub fn validate(&self) -> Result<()> {
        validate_id(&self.id)?;
        validate_image(&self.image)?;

        for (key, value) in &self.env {
            validate_env_key(key)?;
            // Values travel through an env file, which is one variable per line.
            if value.contains('\n') || value.contains('\r') || value.contains('\0') {
                bail!("env {key}: values containing newlines are not supported yet");
            }
        }

        for name in &self.secrets {
            validate_env_key(name)?;
            if self.env.contains_key(name) {
                bail!("{name} is both a secret and a plain environment variable");
            }
        }
        if (1..self.secrets.len()).any(|i| self.secrets[..i].contains(&self.secrets[i])) {
            bail!("a secret is listed twice");
        }

        for (i, v) in self.volumes.iter().enumerate() {
            validate_id(&v.id).with_context(|| "volume id")?;
            // The path becomes part of a `source:destination` argument to the runtime.
            let bad_path = !v.path.starts_with('/')
                || v.path.contains(':')
                || v.path.split('/').any(|part| part == "..")
                || v.path.chars().any(|c| c.is_whitespace() || c.is_control());
            if bad_path {
                bail!("volume {}: {:?} is not a usable mount path", v.id, v.path);
            }
            if self.volumes[..i].iter().any(|o| o.id == v.id || o.path == v.path) {
                bail!("volume {} or its path is listed twice", v.id);
            }
        }

        let mut inline_bytes: usize = 0;
        for (i, f) in self.files.iter().enumerate() {
            let bad_path = !f.path.starts_with('/')
                || f.path == "/"
                || f.path.ends_with('/')
                || f.path.len() > 255
                || f.path.contains(':')
                || f.path.split('/').any(|part| part == "..")
                || f.path.chars().any(|c| c.is_whitespace() || c.is_control());
            if bad_path {
                bail!("file mount {:?} is not a usable absolute file path", f.path);
            }
            if self.files[..i].iter().any(|o| o.path == f.path)
                || self.volumes.iter().any(|v| v.path == f.path)
            {
                bail!("file mount path {:?} is already mounted", f.path);
            }
            match (&f.content, &f.secret) {
                (Some(content), None) => {
                    inline_bytes = inline_bytes.saturating_add(content.len());
                    if inline_bytes > MAX_INLINE_FILES_BYTES {
                        bail!("inline file mounts exceed {MAX_INLINE_FILES_BYTES} bytes");
                    }
                }
                (None, Some(secret)) => {
                    validate_env_key(secret)?;
                    if !self.secrets.iter().any(|s| s == secret) {
                        bail!("file mount {:?} references secret {:?} which is not in pod secrets", f.path, secret);
                    }
                }
                _ => bail!("file mount {:?} must set exactly one of content or secret", f.path),
            }
        }

        let addr = self.network.address;
        if addr.is_unspecified() || addr.is_loopback() || addr.is_multicast() {
            bail!("network.address {addr} is not a usable pod address");
        }

        if let Some(cpu) = self.resources.cpu {
            if !cpu.is_finite() || cpu <= 0.0 {
                bail!("resources.cpu must be a positive number");
            }
        }
        if let Some(limit) = self.resources.cpu_limit {
            if !limit.is_finite() || limit < self.resources.cpu.unwrap_or(0.0) {
                bail!("resources.cpu_limit must not be below resources.cpu");
            }
        }
        if let Some(mem) = self.resources.memory_mb {
            if mem < 8 {
                bail!("resources.memory_mb must be at least 8");
            }
        }

        if let Some(service) = self.network.service_address {
            if service == addr || service.is_unspecified() || service.is_loopback() || service.is_multicast() {
                bail!("network.service_address {service} is not usable");
            }
        }
        if let Some(mesh) = &self.mesh {
            if self.network.service_address.is_none() {
                bail!("mesh needs network.service_address");
            }
            if mesh.identity.is_empty() || mesh.app_port == Some(0) {
                bail!("mesh.identity and mesh.app_port must be set properly");
            }
            if mesh.public && mesh.app_port.is_none() {
                bail!("a public pod needs mesh.app_port");
            }
            let mut ports = std::collections::BTreeSet::new();
            for up in &mesh.uses {
                if up.name.is_empty() || up.identity.is_empty() {
                    bail!("mesh.uses entries need a name and an identity");
                }
                if up.local_port == 0 {
                    bail!("mesh.uses {}: local_port must not be 0", up.name);
                }
                if Some(up.local_port) == mesh.app_port {
                    bail!("mesh.uses {}: local_port {} is the application's own port", up.name, up.local_port);
                }
                if !ports.insert(up.local_port) {
                    bail!("mesh.uses {}: local_port {} is used twice", up.name, up.local_port);
                }
            }
            if let Some(m) = &mesh.metrics {
                let bad = !m.path.starts_with('/') || m.path.chars().any(|c| c.is_whitespace() || c.is_control());
                if m.port == 0 || bad {
                    bail!("mesh.metrics needs a non-zero port and a path starting with /");
                }
                if ports.contains(&m.port) {
                    bail!("mesh.metrics port {} collides with a mesh.uses local_port", m.port);
                }
            }
            if mesh.scrapes
                && (mesh.app_port == Some(SCRAPE_PORT)
                    || ports.contains(&SCRAPE_PORT)
                    || mesh.metrics.as_ref().is_some_and(|m| m.port == SCRAPE_PORT))
            {
                bail!("mesh.scrapes uses port {SCRAPE_PORT}, which is already in use");
            }
            for route in &mesh.routes {
                let bad_path = !route.path.starts_with('/')
                    || route.path.contains('?')
                    || route.path.contains('#')
                    || route.path.chars().any(|c| c.is_whitespace() || c.is_control());
                if route.hostname.is_empty() || route.service.is_empty() || route.identity.is_empty() || bad_path {
                    bail!("mesh.routes entry for {:?} {:?} is invalid", route.hostname, route.path);
                }
            }
        }

        if let Some(h) = &self.health {
            match (&h.http, h.command.is_empty()) {
                (None, true) => bail!("health needs a command or an http check"),
                (Some(_), false) => bail!("health has both a command and an http check"),
                (Some(http), true) => {
                    let bad = !http.path.starts_with('/') || http.path.chars().any(|c| c.is_whitespace() || c.is_control());
                    if bad || http.port == 0 {
                        bail!("health.http needs a port and a path that starts with /");
                    }
                }
                (None, false) => {}
            }
            if h.interval_secs == 0 || h.timeout_secs == 0 || h.retries == 0 {
                bail!("health.interval_secs, timeout_secs and retries must be greater than zero");
            }
        }
        Ok(())
    }
}

fn validate_id(id: &str) -> Result<()> {
    let ok_chars = id
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    let ok_start = id
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    if id.is_empty() || id.len() > 40 || !ok_chars || !ok_start {
        bail!("id {id:?} must be 1-40 characters of a-z, 0-9 and '-', starting with a letter or digit");
    }
    Ok(())
}

fn validate_image(image: &str) -> Result<()> {
    if image.is_empty() {
        bail!("image must not be empty");
    }
    // The image is passed as an argument to the runtime; a leading '-' would be read as a flag.
    if image.starts_with('-') || image.chars().any(|c| c.is_whitespace() || c.is_control()) {
        bail!("image {image:?} is not a valid image reference");
    }
    Ok(())
}

fn validate_env_key(key: &str) -> Result<()> {
    let mut bytes = key.bytes();
    let ok_start = bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_');
    let ok_rest = bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !ok_start || !ok_rest {
        bail!("env key {key:?} must match [A-Za-z_][A-Za-z0-9_]*");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(json: &str) -> Result<PodSpec> {
        let spec: PodSpec = serde_json::from_str(json)?;
        spec.validate()?;
        Ok(spec)
    }

    const MINIMAL: &str = r#"{
        "id": "api-1",
        "image": "docker.io/library/busybox:1.36",
        "network": { "address": "fd00:f::10" }
    }"#;

    #[test]
    fn minimal_spec_gets_defaults() {
        let spec = parse(MINIMAL).unwrap();
        assert_eq!(spec.restart, Restart::Always);
        assert_eq!(spec.stop_grace_secs, 10);
        assert!(spec.command.is_empty());
        assert!(spec.health.is_none());
    }

    #[test]
    fn health_gets_defaults() {
        let spec = parse(
            r#"{
            "id": "api-1", "image": "busybox",
            "network": { "address": "fd00:f::10" },
            "health": { "command": ["true"] }
        }"#,
        )
        .unwrap();
        let h = spec.health.unwrap();
        assert_eq!((h.interval_secs, h.timeout_secs, h.retries), (10, 5, 3));
    }

    #[test]
    fn rejects_bad_ids() {
        for id in ["", "-api", "Api", "a b", "a/b", &"x".repeat(41)] {
            let json = MINIMAL.replace("api-1", id);
            assert!(parse(&json).is_err(), "id {id:?} should be rejected");
        }
    }

    #[test]
    fn rejects_image_that_looks_like_a_flag() {
        let json = MINIMAL.replace("docker.io/library/busybox:1.36", "--privileged");
        assert!(parse(&json).is_err());
    }

    #[test]
    fn rejects_unknown_fields() {
        let json = MINIMAL.replace(r#""id""#, r#""privileged": true, "id""#);
        assert!(parse(&json).is_err());
    }

    #[test]
    fn rejects_bad_env() {
        let bad_key = r#"{ "id": "a", "image": "busybox", "network": { "address": "fd00::1" },
            "env": { "1BAD": "x" } }"#;
        assert!(parse(bad_key).is_err());
        let newline = r#"{ "id": "a", "image": "busybox", "network": { "address": "fd00::1" },
            "env": { "KEY": "line1\nline2" } }"#;
        assert!(parse(newline).is_err());
    }

    #[test]
    fn mesh_needs_a_service_address_and_distinct_ports() {
        let with = |network: &str, uses: &str| {
            format!(
                r#"{{ "id": "a", "image": "busybox", "network": {network},
                     "mesh": {{ "identity": "a.production.p.fyrtal.internal", "app_port": 8080, "uses": {uses} }} }}"#
            )
        };
        let both = r#"{ "address": "fd00::10", "service_address": "fd00::11" }"#;
        let up = |port: u16| format!(r#"{{ "name": "db{port}", "identity": "db.production.p.fyrtal.internal", "local_port": {port} }}"#);

        assert!(parse(&with(both, &format!("[{}, {}]", up(10000), up(10001)))).is_ok());
        assert!(parse(&with(r#"{ "address": "fd00::10" }"#, "[]")).is_err(), "no service address");
        assert!(parse(&with(r#"{ "address": "fd00::10", "service_address": "fd00::10" }"#, "[]")).is_err(), "same address twice");
        assert!(parse(&with(both, &format!("[{}, {}]", up(10000), up(10000)))).is_err(), "port used twice");
        assert!(parse(&with(both, &format!("[{}]", up(80)))).is_ok(), "any port the application does not use itself");
        assert!(parse(&with(both, &format!("[{}]", up(8080)))).is_err(), "the application's own port");
        assert!(parse(&with(both, &format!("[{}]", up(0)))).is_err(), "port 0");
    }

    #[test]
    fn secrets_are_names_that_do_not_clash_with_env() {
        let with = |secrets: &str| {
            format!(
                r#"{{ "id": "a", "image": "busybox", "network": {{ "address": "fd00::1" }},
                     "env": {{ "PLAIN": "x" }}, "secrets": {secrets} }}"#
            )
        };
        assert_eq!(parse(&with(r#"["API_KEY", "DB_PASSWORD"]"#)).unwrap().secrets.len(), 2);
        assert!(parse(&with(r#"["PLAIN"]"#)).is_err(), "clashes with env");
        assert!(parse(&with(r#"["API_KEY", "API_KEY"]"#)).is_err(), "listed twice");
        assert!(parse(&with(r#"["not a name"]"#)).is_err());
    }

    #[test]
    fn volume_mounts_need_safe_paths() {
        let with = |path: &str| {
            format!(
                r#"{{ "id": "a", "image": "busybox", "network": {{ "address": "fd00::1" }},
                     "volumes": [{{ "id": "main-0123456789", "path": "{path}" }}] }}"#
            )
        };
        assert!(parse(&with("/var/lib/postgresql/data")).is_ok());
        for bad in ["relative/path", "/data:/etc", "/data/../etc", "/with space"] {
            assert!(parse(&with(bad)).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn rejects_unusable_addresses() {
        for addr in ["::", "::1", "ff02::1"] {
            let json = MINIMAL.replace("fd00:f::10", addr);
            assert!(parse(&json).is_err(), "address {addr} should be rejected");
        }
    }

    #[test]
    fn canonicalizes_and_parses_image_references() {
        assert_eq!(image_registry("postgres:17"), "docker.io");
        assert_eq!(image_registry("index.docker.io/library/postgres:17"), "docker.io");
        assert_eq!(image_registry("registry-1.docker.io/acme/web:1"), "docker.io");
        assert_eq!(image_registry("ghcr.io/acme/web:1"), "ghcr.io");
        assert_eq!(image_registry("localhost:5000/app:dev"), "localhost:5000");

        let digest_with_tag = ParsedImageRef::parse(
            "ghcr.io/acme/web:1.2@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap();
        assert_eq!(digest_with_tag.auth_server, "ghcr.io");
        assert_eq!(digest_with_tag.repository, "acme/web");
        assert!(digest_with_tag.is_digest());

        assert!(ParsedImageRef::parse("file:///etc/passwd").is_err());

        let mirrors = parse_registry_mirrors(&[
            "docker.io=https://mirror.gcr.io/".into(),
            "https://cache.internal:5000".into(),
        ])
        .unwrap();
        assert_eq!(
            mirrors,
            vec![
                ("docker.io".into(), "https://mirror.gcr.io".into()),
                ("docker.io".into(), "https://cache.internal:5000".into()),
            ]
        );
    }
}
