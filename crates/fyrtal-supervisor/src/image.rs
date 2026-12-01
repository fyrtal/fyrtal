//! Direct OCI image store and Registry v2 puller.
//!
//! Replaces Podman's image storage for direct OCI (`crun`/`youki`) runs:
//! - Downloads manifests and blobs over HTTPS using the Docker Registry HTTP API v2
//!   (supporting Docker Hub `Bearer` token exchange, Basic auth, and multi-arch
//!   manifest lists / OCI image indexes).
//! - Verifies SHA-256 digests on every config and layer blob before committing.
//! - Unpacks layers once per content digest into read-only directories under
//!   `<store>/layers/<hex>` so every pod sharing a base layer shares the same
//!   overlayfs lowerdirs on disk.
//! - Tracks `last_used_ms` on manifests so `fyrtal-agent` can garbage-collect
//!   unused images, layers, and blobs.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use reqwest::header::{ACCEPT, AUTHORIZATION, WWW_AUTHENTICATE};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinSet;

use crate::logs::{note, Log};
use crate::supervisor::RegistryAuth;

/// Maximum number of OCI layers downloaded and unpacked concurrently.
const MAX_CONCURRENT_LAYERS: usize = 4;

const ACCEPT_MANIFESTS: &str = concat!(
    "application/vnd.oci.image.index.v1+json, ",
    "application/vnd.docker.distribution.manifest.list.v2+json, ",
    "application/vnd.oci.image.manifest.v1+json, ",
    "application/vnd.docker.distribution.manifest.v2+json"
);

/// Parsed OCI image reference (`registry/repository:tag` or `@sha256:...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRef {
    /// Host used for HTTP requests (`registry-1.docker.io` for Docker Hub).
    pub registry_host: String,
    /// Logical registry key used to match credentials (`docker.io` for Docker Hub).
    pub auth_server: String,
    pub repository: String,
    /// Tag or `sha256:...` digest.
    pub reference: String,
}

impl ImageRef {
    pub fn parse(raw: &str) -> Result<Self> {
        let raw = raw.trim();
        if raw.is_empty() {
            bail!("empty image reference");
        }
        // Split digest (`@sha256:...`) or tag (`:v1`), careful not to split a registry port.
        let (name_part, reference) = if let Some((left, digest)) = raw.split_once('@') {
            (left, digest.to_string())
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
                let host = if first == "docker.io" || first == "index.docker.io" {
                    "registry-1.docker.io".to_string()
                } else {
                    first.to_string()
                };
                let auth = if first == "index.docker.io" || first == "registry-1.docker.io" {
                    "docker.io".to_string()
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
        Ok(Self {
            registry_host,
            auth_server,
            repository,
            reference,
        })
    }

    fn base_url(&self) -> String {
        let scheme = if self.registry_host == "localhost"
            || self.registry_host.starts_with("localhost:")
            || self.registry_host.starts_with("127.0.0.1")
        {
            "http"
        } else {
            "https"
        };
        format!("{scheme}://{}", self.registry_host)
    }
}

/// Extracted OCI image config fields needed to build a container `config.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageConfig {
    #[serde(default)]
    pub entrypoint: Vec<String>,
    #[serde(default)]
    pub cmd: Vec<String>,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub working_dir: String,
    #[serde(default)]
    pub user: String,
}

/// Stored metadata for one pulled image.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredImage {
    pub image: String,
    pub digest: String,
    pub config_digest: String,
    pub config: ImageConfig,
    /// Layer digests in bottom-to-top order (as listed in the OCI manifest).
    pub layers: Vec<String>,
    pub pulled_at_ms: u64,
    pub last_used_ms: u64,
}

/// Content-addressed local OCI image store.
#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
}

impl Store {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn blobs_dir(&self) -> PathBuf {
        self.root.join("blobs").join("sha256")
    }

    pub fn layers_dir(&self) -> PathBuf {
        self.root.join("layers")
    }

    pub fn manifests_dir(&self) -> PathBuf {
        self.root.join("manifests")
    }

    pub fn manifest_path(&self, image: &str) -> PathBuf {
        let key = sha256_hex(image.as_bytes());
        self.manifests_dir().join(format!("{key}.json"))
    }

    pub fn blob_path(&self, digest: &str) -> Result<PathBuf> {
        let hex = strip_sha256(digest)?;
        Ok(self.blobs_dir().join(hex))
    }

    pub fn layer_dir(&self, digest: &str) -> Result<PathBuf> {
        let hex = strip_sha256(digest)?;
        Ok(self.layers_dir().join(hex))
    }

    /// Returns `true` when the image manifest and all unpacked layers exist on disk.
    pub fn exists(&self, image: &str) -> bool {
        let Ok(stored) = self.load(image) else {
            return false;
        };
        stored
            .layers
            .iter()
            .all(|d| self.layer_dir(d).is_ok_and(|p| p.is_dir()))
    }

    /// Loads stored metadata for `image` and updates its `last_used_ms` timestamp.
    pub fn load(&self, image: &str) -> Result<StoredImage> {
        let path = self.manifest_path(image);
        let bytes = fs::read(&path).with_context(|| format!("reading image manifest {}", path.display()))?;
        let stored: StoredImage = serde_json::from_slice(&bytes).context("parsing stored image manifest")?;
        Ok(stored)
    }

    /// Updates `last_used_ms` so GC knows this image is actively in use.
    pub fn touch(&self, image: &str) {
        if let Ok(mut stored) = self.load(image) {
            stored.last_used_ms = now_ms();
            let _ = self.save_manifest(&stored);
        }
    }

    /// Returns overlayfs lowerdirs in **top-to-bottom** order (as Linux overlayfs expects).
    pub fn lowerdirs(&self, stored: &StoredImage) -> Result<Vec<PathBuf>> {
        let mut dirs = Vec::with_capacity(stored.layers.len());
        for digest in stored.layers.iter().rev() {
            let dir = self.layer_dir(digest)?;
            if !dir.is_dir() {
                bail!("layer {digest} is missing from image store");
            }
            dirs.push(dir);
        }
        Ok(dirs)
    }

    fn save_manifest(&self, stored: &StoredImage) -> Result<()> {
        fs::create_dir_all(self.manifests_dir())?;
        let path = self.manifest_path(&stored.image);
        let tmp = path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(stored)?;
        fs::write(&tmp, &bytes)?;
        fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// Downloads `image` from its registry, verifies digests, and unpacks all layers.
    pub async fn pull(
        &self,
        image: &str,
        auth: Option<&RegistryAuth>,
        log: &Log,
    ) -> Result<StoredImage> {
        fs::create_dir_all(self.blobs_dir())?;
        fs::create_dir_all(self.layers_dir())?;
        fs::create_dir_all(self.manifests_dir())?;

        let parsed = ImageRef::parse(image)?;
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(300))
            .user_agent("fyrtal-supervisor/0.1")
            .build()
            .context("building registry HTTP client")?;

        let matched_auth = auth.filter(|a| {
            a.server == parsed.auth_server
                || a.server == parsed.registry_host
                || (parsed.auth_server == "docker.io"
                    && matches!(a.server.as_str(), "docker.io" | "index.docker.io" | "registry-1.docker.io"))
        });

        let mut token: Option<String> = None;
        let (manifest_digest, manifest) = self
            .fetch_manifest(&client, &parsed, matched_auth, &mut token, &parsed.reference)
            .await?;

        // Resolve multi-arch manifest list / OCI index for linux/<current arch>.
        let (resolved_digest, resolved) = if let Some(manifests) = manifest["manifests"].as_array() {
            let arch = target_arch();
            let chosen = manifests
                .iter()
                .find(|m| {
                    m["platform"]["os"].as_str() == Some("linux")
                        && m["platform"]["architecture"].as_str() == Some(arch)
                })
                .ok_or_else(|| anyhow!("image {image} has no linux/{arch} manifest"))?;
            let digest = chosen["digest"]
                .as_str()
                .ok_or_else(|| anyhow!("manifest list entry has no digest"))?;
            self.fetch_manifest(&client, &parsed, matched_auth, &mut token, digest)
                .await?
        } else {
            (manifest_digest, manifest)
        };

        let config_digest = resolved["config"]["digest"]
            .as_str()
            .ok_or_else(|| anyhow!("manifest for {image} has no config digest"))?
            .to_string();
        let config_bytes = self
            .fetch_blob_bytes(&client, &parsed, matched_auth, &mut token, &config_digest)
            .await
            .context("downloading image config")?;
        let config = parse_image_config(&config_bytes)?;

        let raw_layers = resolved["layers"]
            .as_array()
            .ok_or_else(|| anyhow!("manifest for {image} has no layers"))?;
        let total = raw_layers.len();
        let mut layer_digests = Vec::with_capacity(total);
        let mut work_items: Vec<(usize, String, String)> = Vec::new();
        let mut scheduled: HashSet<String> = HashSet::new();
        for (i, layer) in raw_layers.iter().enumerate() {
            let digest = layer["digest"]
                .as_str()
                .ok_or_else(|| anyhow!("layer {i} has no digest"))?
                .to_string();
            let media_type = layer["mediaType"].as_str().unwrap_or_default().to_string();
            layer_digests.push(digest.clone());
            if scheduled.insert(digest.clone()) {
                work_items.push((i, digest, media_type));
            }
        }

        // Download and unpack missing layers concurrently (bounded by MAX_CONCURRENT_LAYERS).
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_LAYERS));
        let shared_token = Arc::new(Mutex::new(token));
        let owned_auth = matched_auth.cloned();
        let mut tasks = JoinSet::new();
        for (i, digest, media_type) in work_items {
            let unpacked = self.layer_dir(&digest)?;
            if unpacked.is_dir() {
                continue;
            }
            let blob = self.blob_path(&digest)?;
            let store = self.clone();
            let client = client.clone();
            let parsed = parsed.clone();
            let auth = owned_auth.clone();
            let shared_token = shared_token.clone();
            let log = log.clone();
            let sem = sem.clone();
            tasks.spawn(async move {
                let _permit = sem
                    .acquire_owned()
                    .await
                    .map_err(|_| anyhow!("layer download semaphore closed"))?;
                if unpacked.is_dir() {
                    return Ok(());
                }
                if !blob.is_file() {
                    note(
                        &log,
                        "runtime",
                        &format!(
                            "downloading layer {}/{total} ({})",
                            i + 1,
                            &digest[..digest.len().min(19)]
                        ),
                    );
                    let mut local_token = shared_token.lock().await.clone();
                    let prev = local_token.clone();
                    store
                        .fetch_blob_to_file(&client, &parsed, auth.as_ref(), &mut local_token, &digest, &blob)
                        .await
                        .with_context(|| format!("downloading layer {digest}"))?;
                    if local_token != prev {
                        *shared_token.lock().await = local_token;
                    }
                }
                unpack_layer(&blob, &unpacked, &media_type)
                    .await
                    .with_context(|| format!("unpacking layer {digest}"))?;
                Ok::<_, anyhow::Error>(())
            });
        }
        while let Some(res) = tasks.join_next().await {
            res.context("layer pull task panicked")??;
        }

        let now = now_ms();
        let stored = StoredImage {
            image: image.to_string(),
            digest: resolved_digest,
            config_digest,
            config,
            layers: layer_digests,
            pulled_at_ms: now,
            last_used_ms: now,
        };
        self.save_manifest(&stored)?;
        note(log, "runtime", &format!("pulled {image} ({} layers)", stored.layers.len()));
        Ok(stored)
    }

    async fn authed_get(
        &self,
        client: &reqwest::Client,
        url: &str,
        accept: Option<&str>,
        auth: Option<&RegistryAuth>,
        token: &mut Option<String>,
    ) -> Result<reqwest::Response> {
        for attempt in 0..2 {
            let mut req = client.get(url);
            if let Some(a) = accept {
                req = req.header(ACCEPT, a);
            }
            if let Some(t) = token.as_deref() {
                req = req.header(AUTHORIZATION, format!("Bearer {t}"));
            } else if attempt == 0 {
                if let Some(creds) = auth {
                    req = req.basic_auth(&creds.username, Some(&creds.password));
                }
            }
            let resp = req.send().await.with_context(|| format!("GET {url}"))?;
            if resp.status() == StatusCode::UNAUTHORIZED && attempt == 0 {
                if let Some(hdr) = resp.headers().get(WWW_AUTHENTICATE).and_then(|v| v.to_str().ok()) {
                    if let Some(new_token) = exchange_bearer_token(client, hdr, auth).await? {
                        *token = Some(new_token);
                        continue;
                    }
                }
            }
            return Ok(resp);
        }
        bail!("registry authentication failed for {url}")
    }

    async fn fetch_manifest(
        &self,
        client: &reqwest::Client,
        parsed: &ImageRef,
        auth: Option<&RegistryAuth>,
        token: &mut Option<String>,
        reference: &str,
    ) -> Result<(String, Value)> {
        let url = format!("{}/v2/{}/manifests/{reference}", parsed.base_url(), parsed.repository);
        let resp = self
            .authed_get(client, &url, Some(ACCEPT_MANIFESTS), auth, token)
            .await?;
        if !resp.status().is_success() {
            bail!("registry returned {} for manifest {reference}", resp.status());
        }
        let header_digest = resp
            .headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let bytes = resp.bytes().await?;
        let computed = format!("sha256:{}", sha256_hex(&bytes));
        if reference.starts_with("sha256:") && computed != reference {
            bail!("manifest digest mismatch: expected {reference}, got {computed}");
        }
        let manifest: Value = serde_json::from_slice(&bytes).context("parsing OCI manifest JSON")?;
        Ok((header_digest.unwrap_or(computed), manifest))
    }

    async fn fetch_blob_bytes(
        &self,
        client: &reqwest::Client,
        parsed: &ImageRef,
        auth: Option<&RegistryAuth>,
        token: &mut Option<String>,
        digest: &str,
    ) -> Result<Vec<u8>> {
        let path = self.blob_path(digest)?;
        if path.is_file() {
            let bytes = fs::read(&path)?;
            if format!("sha256:{}", sha256_hex(&bytes)) == digest {
                return Ok(bytes);
            }
        }
        self.fetch_blob_to_file(client, parsed, auth, token, digest, &path).await?;
        Ok(fs::read(&path)?)
    }

    async fn fetch_blob_to_file(
        &self,
        client: &reqwest::Client,
        parsed: &ImageRef,
        auth: Option<&RegistryAuth>,
        token: &mut Option<String>,
        digest: &str,
        dest: &Path,
    ) -> Result<()> {
        let url = format!("{}/v2/{}/blobs/{digest}", parsed.base_url(), parsed.repository);
        let mut resp = self.authed_get(client, &url, None, auth, token).await?;
        if !resp.status().is_success() {
            bail!("registry returned {} for blob {digest}", resp.status());
        }
        let tmp = dest.with_extension(format!("tmp.{}", std::process::id()));
        let mut file = fs::File::create(&tmp)?;
        let mut hasher = ring::digest::Context::new(&ring::digest::SHA256);
        while let Some(chunk) = resp.chunk().await? {
            hasher.update(&chunk);
            file.write_all(&chunk)?;
        }
        file.flush()?;
        drop(file);
        let got = format!("sha256:{}", hex_encode(hasher.finish().as_ref()));
        if got != digest {
            let _ = fs::remove_file(&tmp);
            bail!("blob digest mismatch: expected {digest}, got {got}");
        }
        fs::rename(&tmp, dest)?;
        Ok(())
    }

    /// Removes stored manifests, unpacked layers, and blobs not referenced by any
    /// image in `active_images` and untouched for at least `min_age`.
    /// Returns `(manifests_removed, layers_removed, blobs_removed)`.
    #[allow(dead_code)]
    pub fn prune_unused(&self, active_images: &HashSet<String>, min_age: Duration) -> (usize, usize, usize) {
        let cutoff = now_ms().saturating_sub(min_age.as_millis() as u64);
        let mut keep_layers: HashSet<String> = HashSet::new();
        let mut keep_blobs: HashSet<String> = HashSet::new();
        let mut removed_manifests = 0usize;

        if let Ok(entries) = fs::read_dir(self.manifests_dir()) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                let Ok(bytes) = fs::read(&path) else { continue };
                let Ok(stored) = serde_json::from_slice::<StoredImage>(&bytes) else {
                    let _ = fs::remove_file(&path);
                    removed_manifests += 1;
                    continue;
                };
                let keep = active_images.contains(&stored.image) || stored.last_used_ms >= cutoff;
                if keep {
                    if let Ok(hex) = strip_sha256(&stored.config_digest) {
                        keep_blobs.insert(hex.to_string());
                    }
                    for d in &stored.layers {
                        if let Ok(hex) = strip_sha256(d) {
                            keep_layers.insert(hex.to_string());
                            keep_blobs.insert(hex.to_string());
                        }
                    }
                } else if fs::remove_file(&path).is_ok() {
                    removed_manifests += 1;
                }
            }
        }

        let mut removed_layers = 0usize;
        if let Ok(entries) = fs::read_dir(self.layers_dir()) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.ends_with(".tmp") || keep_layers.contains(&name) {
                    continue;
                }
                if fs::remove_dir_all(entry.path()).is_ok() {
                    removed_layers += 1;
                }
            }
        }

        let mut removed_blobs = 0usize;
        if let Ok(entries) = fs::read_dir(self.blobs_dir()) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.contains(".tmp.") || keep_blobs.contains(&name) {
                    continue;
                }
                if fs::remove_file(entry.path()).is_ok() {
                    removed_blobs += 1;
                }
            }
        }

        (removed_manifests, removed_layers, removed_blobs)
    }
}

/// Parses an OCI/Docker image config JSON into [`ImageConfig`].
pub fn parse_image_config(bytes: &[u8]) -> Result<ImageConfig> {
    let v: Value = serde_json::from_slice(bytes).context("parsing OCI image config")?;
    let cfg = &v["config"];
    let strings = |key: &str| -> Vec<String> {
        cfg[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect()
    };
    Ok(ImageConfig {
        entrypoint: strings("Entrypoint"),
        cmd: strings("Cmd"),
        env: strings("Env"),
        working_dir: cfg["WorkingDir"].as_str().unwrap_or_default().to_string(),
        user: cfg["User"].as_str().unwrap_or_default().to_string(),
    })
}

/// Parses a `WWW-Authenticate: Bearer realm="...",service="...",scope="..."` header.
pub fn parse_bearer_challenge(header: &str) -> Option<HashMap<String, String>> {
    let rest = header.trim().strip_prefix("Bearer ").or_else(|| header.trim().strip_prefix("bearer "))?;
    let mut map = HashMap::new();
    let mut s = rest.trim();
    while !s.is_empty() {
        let eq = s.find('=')?;
        let key = s[..eq].trim().to_ascii_lowercase();
        s = &s[eq + 1..];
        let val = if let Some(after_quote) = s.strip_prefix('"') {
            let end = after_quote.find('"')?;
            let v = after_quote[..end].to_string();
            s = after_quote[end + 1..].trim_start_matches(|c: char| c == ',' || c.is_whitespace());
            v
        } else {
            let end = s.find(',').unwrap_or(s.len());
            let v = s[..end].trim().to_string();
            s = s[end..].trim_start_matches(|c: char| c == ',' || c.is_whitespace());
            v
        };
        map.insert(key, val);
    }
    map.contains_key("realm").then_some(map)
}

async fn exchange_bearer_token(
    client: &reqwest::Client,
    header: &str,
    auth: Option<&RegistryAuth>,
) -> Result<Option<String>> {
    let Some(params) = parse_bearer_challenge(header) else {
        return Ok(None);
    };
    let realm = &params["realm"];
    let mut query: Vec<(&str, &str)> = Vec::new();
    if let Some(service) = params.get("service") {
        query.push(("service", service));
    }
    if let Some(scope) = params.get("scope") {
        query.push(("scope", scope));
    }
    let mut req = client.get(realm).query(&query);
    if let Some(creds) = auth {
        req = req.basic_auth(&creds.username, Some(&creds.password));
    }
    let resp = req.send().await.with_context(|| format!("token request to {realm}"))?;
    if !resp.status().is_success() {
        bail!("registry token server returned {}", resp.status());
    }
    let body: Value = resp.json().await.context("parsing registry bearer token")?;
    let token = body["token"]
        .as_str()
        .or_else(|| body["access_token"].as_str())
        .map(str::to_string);
    Ok(token)
}

/// Unpacks a layer tarball (`tar`, `tar+gzip`, `tar+zstd`) into `dest` atomically.
async fn unpack_layer(blob: &Path, dest: &Path, media_type: &str) -> Result<()> {
    let tmp = dest.with_extension(format!("tmp.{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp)?;
    let mut cmd = tokio::process::Command::new("tar");
    cmd.arg("--no-same-owner");
    if media_type.contains("zstd") {
        cmd.arg("--zstd");
    }
    let out = cmd
        .arg("-xf")
        .arg(blob)
        .arg("-C")
        .arg(&tmp)
        .stdin(Stdio::null())
        .output()
        .await
        .context("running `tar` to unpack OCI layer")?;
    if !out.status.success() {
        let _ = fs::remove_dir_all(&tmp);
        bail!("tar failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    // Ensure directories are traversable for overlayfs lowerdir mounts.
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755));
    if let Err(e) = fs::rename(&tmp, dest) {
        // Another concurrent pull may have won the race and unpacked the identical digest.
        let _ = fs::remove_dir_all(&tmp);
        if !dest.is_dir() {
            return Err(e).context("committing unpacked layer");
        }
    }
    Ok(())
}

fn strip_sha256(digest: &str) -> Result<&str> {
    let hex = digest
        .strip_prefix("sha256:")
        .ok_or_else(|| anyhow!("unsupported digest format {digest:?}"))?;
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid sha256 digest {digest:?}");
    }
    Ok(hex)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, bytes);
    hex_encode(d.as_ref())
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn target_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        other => other,
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_docker_and_custom_registry_references() {
        let a = ImageRef::parse("busybox:1.36").unwrap();
        assert_eq!((a.auth_server.as_str(), a.registry_host.as_str(), a.repository.as_str(), a.reference.as_str()),
            ("docker.io", "registry-1.docker.io", "library/busybox", "1.36"));

        let b = ImageRef::parse("docker.io/library/postgres:17").unwrap();
        assert_eq!((b.auth_server.as_str(), b.registry_host.as_str(), b.repository.as_str(), b.reference.as_str()),
            ("docker.io", "registry-1.docker.io", "library/postgres", "17"));

        let c = ImageRef::parse("ghcr.io/acme/web@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef").unwrap();
        assert_eq!(c.registry_host, "ghcr.io");
        assert_eq!(c.repository, "acme/web");
        assert!(c.reference.starts_with("sha256:"));

        let d = ImageRef::parse("localhost:5000/app:v2").unwrap();
        assert_eq!(d.registry_host, "localhost:5000");
        assert_eq!(d.repository, "app");
        assert_eq!(d.reference, "v2");
        assert_eq!(d.base_url(), "http://localhost:5000");
    }

    #[test]
    fn parses_bearer_www_authenticate_header() {
        let hdr = r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/busybox:pull""#;
        let parsed = parse_bearer_challenge(hdr).unwrap();
        assert_eq!(parsed["realm"], "https://auth.docker.io/token");
        assert_eq!(parsed["service"], "registry.docker.io");
        assert_eq!(parsed["scope"], "repository:library/busybox:pull");
        assert!(parse_bearer_challenge("Basic realm=\"x\"").is_none());
    }

    #[test]
    fn prunes_unused_images_layers_and_blobs_while_keeping_active_ones() {
        let root = std::env::temp_dir().join(format!("fyrtal-imgstore-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let store = Store::new(root.clone());
        fs::create_dir_all(store.blobs_dir()).unwrap();
        fs::create_dir_all(store.layers_dir()).unwrap();
        fs::create_dir_all(store.manifests_dir()).unwrap();

        let shared_layer = format!("sha256:{}", "a".repeat(64));
        let stale_layer = format!("sha256:{}", "b".repeat(64));
        let active_cfg = format!("sha256:{}", "c".repeat(64));
        let stale_cfg = format!("sha256:{}", "d".repeat(64));

        for d in [&shared_layer, &stale_layer] {
            fs::create_dir_all(store.layer_dir(d).unwrap()).unwrap();
            fs::write(store.blob_path(d).unwrap(), b"layer").unwrap();
        }
        for d in [&active_cfg, &stale_cfg] {
            fs::write(store.blob_path(d).unwrap(), b"{}").unwrap();
        }

        let old_ts = now_ms().saturating_sub(48 * 3600 * 1000);
        store.save_manifest(&StoredImage {
            image: "ghcr.io/acme/active:1".into(),
            digest: active_cfg.clone(),
            config_digest: active_cfg.clone(),
            config: ImageConfig::default(),
            layers: vec![shared_layer.clone()],
            pulled_at_ms: old_ts,
            last_used_ms: old_ts,
        }).unwrap();
        store.save_manifest(&StoredImage {
            image: "ghcr.io/acme/old:1".into(),
            digest: stale_cfg.clone(),
            config_digest: stale_cfg.clone(),
            config: ImageConfig::default(),
            layers: vec![shared_layer.clone(), stale_layer.clone()],
            pulled_at_ms: old_ts,
            last_used_ms: old_ts,
        }).unwrap();

        let active: HashSet<String> = ["ghcr.io/acme/active:1".to_string()].into();
        let (m, l, b) = store.prune_unused(&active, Duration::from_secs(24 * 3600));
        assert_eq!((m, l, b), (1, 1, 2));
        assert!(store.exists("ghcr.io/acme/active:1"));
        assert!(!store.exists("ghcr.io/acme/old:1"));
        assert!(store.layer_dir(&shared_layer).unwrap().is_dir());
        assert!(!store.layer_dir(&stale_layer).unwrap().is_dir());
        let _ = fs::remove_dir_all(&root);
    }
}
