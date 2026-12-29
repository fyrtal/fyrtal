//! Direct OCI image store and hardened Registry v2 puller.
//!
//! Replaces Podman's image storage for direct OCI (`crun`/`youki`) runs:
//! - Downloads manifests and blobs over HTTPS using the Docker/OCI Distribution
//!   HTTP API v2 (Bearer token exchange, Basic auth, multi-arch OCI image
//!   indexes / Docker manifest lists).
//! - Hardened against SSRF (validates registry, `WWW-Authenticate` `realm`, and
//!   redirect targets), credential leakage across cross-origin redirects,
//!   path traversal, and decompression bombs.
//! - Resilient transfers: idle read timeouts, exponential backoff with
//!   `Retry-After` on 429/5xx, and HTTP `Range` resume for interrupted blobs.
//! - Fast & bandwidth-efficient:
//!   - Cross-process `flock` singleflight locking per layer digest so concurrent
//!     pods on the same host never download or unpack the same layer twice.
//!   - Peer-to-peer LAN blob cache over Platform CA mTLS (fetched strictly by
//!     content `sha256` digest AFTER upstream manifest authorization).
//!   - Registry pull-through mirrors (`docker.io=https://mirror.gcr.io`) with
//!     automatic fallback to upstream.
//!   - Zero-byte cache hits when an immutable digest or unchanged tag already
//!     has all layers unpacked locally.
//! - Full OCI layer semantics: preserves ownership (when root), converts
//!   `.wh.<name>` and `.wh..wh..opq` whiteouts into Linux `overlayfs` whiteout
//!   char devices and `trusted.overlay.opaque` xattrs.
//! - Tracks `last_used_ms` and layer sizes for both age-based and LRU disk-budget
//!   garbage collection.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use fyrtal_spec::pod::ParsedImageRef;
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_LENGTH, LOCATION, RANGE, RETRY_AFTER, WWW_AUTHENTICATE};
use reqwest::{StatusCode, Url};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinSet;

use crate::logs::{note, Log};
use crate::supervisor::RegistryAuth;

/// Re-export canonical image reference parser from `fyrtal-spec`.
pub type ImageRef = ParsedImageRef;

/// Maximum number of OCI layers downloaded and unpacked concurrently.
const MAX_CONCURRENT_LAYERS: usize = 4;
/// Maximum HTTP redirect hops followed for manifest/blob requests.
const MAX_REDIRECTS: usize = 5;
/// Maximum retry attempts on transient network / 429 / 5xx failures.
const MAX_ATTEMPTS: usize = 4;
/// Default maximum OCI manifest or image config size (4 MiB).
pub const DEFAULT_MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum single compressed layer blob size (2 GiB).
pub const DEFAULT_MAX_BLOB_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Default maximum unpacked layer size on disk (4 GiB, guards decompression bombs).
pub const DEFAULT_MAX_UNPACKED_LAYER_BYTES: u64 = 4 * 1024 * 1024 * 1024;

const ACCEPT_MANIFESTS: &str = concat!(
    "application/vnd.oci.image.index.v1+json, ",
    "application/vnd.docker.distribution.manifest.list.v2+json, ",
    "application/vnd.oci.image.manifest.v1+json, ",
    "application/vnd.docker.distribution.manifest.v2+json"
);

/// Pull policy and acceleration settings for [`Store`].
#[derive(Debug, Clone)]
pub struct StoreOptions {
    /// Registry pull-through mirrors: `(canonical_registry, base_url)`.
    /// Used for public images before falling back to upstream.
    pub mirrors: Vec<(String, String)>,
    /// Optional peer host blob cache base URLs (e.g. `https://[fd00::2]:7446`),
    /// queried by content `sha256` digest after upstream manifest auth succeeds.
    pub peer_urls: Vec<String>,
    /// Platform CA PEM path for mTLS peer blob requests.
    pub peer_ca_pem: Option<PathBuf>,
    /// Host client certificate PEM path for mTLS peer blob requests.
    pub peer_cert_pem: Option<PathBuf>,
    /// Host client private key PEM path for mTLS peer blob requests.
    pub peer_key_pem: Option<PathBuf>,
    /// Allow private/loopback registry hosts and `WWW-Authenticate` realms (dev only).
    pub allow_private_registries: bool,
    /// Maximum compressed blob size in bytes.
    pub max_blob_bytes: u64,
    /// Maximum unpacked layer size in bytes (guards gzip/zstd bombs).
    pub max_unpacked_layer_bytes: u64,
    /// Maximum manifest or config JSON size in bytes.
    pub max_manifest_bytes: usize,
}

impl Default for StoreOptions {
    fn default() -> Self {
        Self {
            mirrors: Vec::new(),
            peer_urls: Vec::new(),
            peer_ca_pem: None,
            peer_cert_pem: None,
            peer_key_pem: None,
            allow_private_registries: false,
            max_blob_bytes: DEFAULT_MAX_BLOB_BYTES,
            max_unpacked_layer_bytes: DEFAULT_MAX_UNPACKED_LAYER_BYTES,
            max_manifest_bytes: DEFAULT_MAX_MANIFEST_BYTES,
        }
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

/// Summary returned by [`Store::prune_unused_with_budget`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PruneReport {
    pub removed_manifests: usize,
    pub removed_layers: usize,
    pub removed_blobs: usize,
    pub removed_images: Vec<String>,
    pub remaining_bytes: u64,
}

#[derive(Default)]
struct PullStats {
    cached: AtomicUsize,
    peer: AtomicUsize,
    mirror: AtomicUsize,
    upstream: AtomicUsize,
    bytes: AtomicU64,
}

/// Content-addressed local OCI image store.
#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
    opts: StoreOptions,
}

impl Store {
    #[allow(dead_code)]
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            opts: StoreOptions::default(),
        }
    }

    pub fn with_options(root: PathBuf, opts: StoreOptions) -> Self {
        Self { root, opts }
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

    pub fn locks_dir(&self) -> PathBuf {
        self.root.join("locks")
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

    fn lock_path(&self, key: &str) -> PathBuf {
        self.locks_dir().join(format!("{key}.lock"))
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

    /// Loads stored metadata for `image`.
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
        let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
        let bytes = serde_json::to_vec_pretty(stored)?;
        fs::write(&tmp, &bytes)?;
        fs::rename(&tmp, &path)?;
        Ok(())
    }

    fn mirrors_for(&self, auth_server: &str) -> Vec<String> {
        self.opts
            .mirrors
            .iter()
            .filter(|(reg, _)| reg == auth_server)
            .map(|(_, url)| url.clone())
            .collect()
    }

    fn build_http_client(&self) -> Result<reqwest::Client> {
        // Redirects are handled manually so we strip Authorization across origins
        // and enforce SSRF validation on every redirect hop.
        reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .read_timeout(Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("fyrtal-oci/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("building registry HTTP client")
    }

    fn build_peer_client(&self) -> Option<reqwest::Client> {
        if self.opts.peer_urls.is_empty() {
            return None;
        }
        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(2))
            .read_timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("fyrtal-peer/", env!("CARGO_PKG_VERSION")));
        if let Some(ca_path) = &self.opts.peer_ca_pem {
            let ca_bytes = fs::read(ca_path).ok()?;
            let cert = reqwest::Certificate::from_pem(&ca_bytes).ok()?;
            builder = builder
                .https_only(true)
                .tls_built_in_root_certs(false)
                .add_root_certificate(cert);
        }
        if let Some(cert_path) = &self.opts.peer_cert_pem {
            let mut pem = fs::read(cert_path).ok()?;
            if let Some(key_path) = &self.opts.peer_key_pem {
                if key_path != cert_path {
                    pem.push(b'\n');
                    pem.extend_from_slice(&fs::read(key_path).ok()?);
                }
            }
            let identity = reqwest::Identity::from_pem(&pem).ok()?;
            builder = builder.identity(identity);
        }
        builder.build().ok()
    }

    /// Downloads `image` from its registry (using peers/mirrors when safe),
    /// verifies every SHA-256 digest, converts OCI whiteouts, and unpacks all layers.
    pub async fn pull(
        &self,
        image: &str,
        auth: Option<&RegistryAuth>,
        log: &Log,
    ) -> Result<StoredImage> {
        let started = Instant::now();
        fs::create_dir_all(self.blobs_dir())?;
        fs::create_dir_all(self.layers_dir())?;
        fs::create_dir_all(self.manifests_dir())?;
        fs::create_dir_all(self.locks_dir())?;

        let parsed = ImageRef::parse(image)?;
        let client = self.build_http_client()?;
        let peer_client = self.build_peer_client();

        let matched_auth = auth.filter(|a| {
            let canon = fyrtal_spec::pod::canonical_registry(&a.server);
            canon == parsed.auth_server || a.server == parsed.registry_host
        });

        // For public images without credentials, try configured pull-through mirrors first
        // (avoids Docker Hub anonymous rate limits and accelerates pulls). Private images
        // always authenticate directly against their upstream registry.
        let mirrors = self.mirrors_for(&parsed.auth_server);
        let (active_base, manifest_auth, mut token, manifest_digest, manifest) =
            self.fetch_manifest_with_mirrors(&client, &parsed, matched_auth, &mirrors, log).await?;

        // Resolve multi-arch manifest list / OCI image index for linux/<current arch>.
        let (resolved_digest, resolved) = if let Some(manifests) = manifest["manifests"].as_array() {
            let arch = target_arch();
            let chosen = manifests
                .iter()
                .find(|m| {
                    m["platform"]["os"].as_str() == Some("linux")
                        && m["platform"]["architecture"].as_str() == Some(arch)
                })
                .ok_or_else(|| {
                    let available: Vec<String> = manifests
                        .iter()
                        .filter_map(|m| {
                            let os = m["platform"]["os"].as_str()?;
                            let a = m["platform"]["architecture"].as_str()?;
                            (os != "unknown").then(|| format!("{os}/{a}"))
                        })
                        .collect();
                    if available.is_empty() {
                        anyhow!("image {image} has no linux/{arch} manifest")
                    } else {
                        anyhow!(
                            "image {image} has no linux/{arch} manifest (available: {})",
                            available.join(", ")
                        )
                    }
                })?;
            let digest = chosen["digest"]
                .as_str()
                .ok_or_else(|| anyhow!("manifest list entry has no digest"))?;
            self.fetch_manifest(
                &client,
                &active_base,
                &parsed,
                manifest_auth,
                &mut token,
                digest,
                active_base != parsed.base_url(),
            )
            .await?
        } else {
            (manifest_digest, manifest)
        };

        // Fast-path: if we already have this exact manifest digest stored and all its
        // layers exist on disk, we proved registry authorization above and can skip
        // every blob download (0 bytes transferred).
        if let Ok(mut existing) = self.load(image) {
            if existing.digest == resolved_digest
                && existing.layers.iter().all(|d| self.layer_dir(d).is_ok_and(|p| p.is_dir()))
            {
                existing.last_used_ms = now_ms();
                self.save_manifest(&existing)?;
                note(
                    log,
                    "runtime",
                    &format!(
                        "image {image} up to date ({}, {} layers cached, {}ms)",
                        short_digest(&resolved_digest),
                        existing.layers.len(),
                        started.elapsed().as_millis()
                    ),
                );
                return Ok(existing);
            }
        }

        let config_digest = resolved["config"]["digest"]
            .as_str()
            .ok_or_else(|| anyhow!("manifest for {image} has no config digest"))?
            .to_string();
        let config_bytes = self
            .fetch_blob_bytes(
                &client,
                peer_client.as_ref(),
                &active_base,
                &parsed,
                manifest_auth,
                &mut token,
                &config_digest,
                active_base != parsed.base_url(),
            )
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

        // Download and unpack missing layers concurrently (bounded by MAX_CONCURRENT_LAYERS),
        // deduplicated across processes on this host with per-digest advisory flock.
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_LAYERS));
        let shared_token = Arc::new(Mutex::new(token));
        let stats = Arc::new(PullStats::default());
        let owned_auth = manifest_auth.cloned();
        let using_mirror = active_base != parsed.base_url();
        let mut tasks = JoinSet::new();
        for (i, digest, media_type) in work_items {
            let unpacked = self.layer_dir(&digest)?;
            if unpacked.is_dir() {
                stats.cached.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let blob = self.blob_path(&digest)?;
            let hex = strip_sha256(&digest)?.to_string();
            let lock_file = self.lock_path(&format!("layer-{hex}"));
            let store = self.clone();
            let client = client.clone();
            let peer_client = peer_client.clone();
            let active_base = active_base.clone();
            let parsed = parsed.clone();
            let auth = owned_auth.clone();
            let shared_token = shared_token.clone();
            let log = log.clone();
            let sem = sem.clone();
            let stats = stats.clone();
            tasks.spawn(async move {
                let _permit = sem
                    .acquire_owned()
                    .await
                    .map_err(|_| anyhow!("layer download semaphore closed"))?;

                // Singleflight across all supervisors on this host for this exact digest.
                let _guard = acquire_file_lock(&lock_file).await?;
                if unpacked.is_dir() {
                    stats.cached.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }

                if !blob.is_file() {
                    let source = store
                        .fetch_layer_blob(
                            &client,
                            peer_client.as_ref(),
                            &active_base,
                            &parsed,
                            auth.as_ref(),
                            &shared_token,
                            &digest,
                            &blob,
                            using_mirror,
                            i,
                            total,
                            &log,
                        )
                        .await
                        .with_context(|| format!("downloading layer {digest}"))?;
                    let size = fs::metadata(&blob).map(|m| m.len()).unwrap_or(0);
                    stats.bytes.fetch_add(size, Ordering::Relaxed);
                    match source {
                        BlobSource::Peer => stats.peer.fetch_add(1, Ordering::Relaxed),
                        BlobSource::Mirror => stats.mirror.fetch_add(1, Ordering::Relaxed),
                        BlobSource::Upstream => stats.upstream.fetch_add(1, Ordering::Relaxed),
                    };
                } else {
                    stats.cached.fetch_add(1, Ordering::Relaxed);
                }

                unpack_layer(
                    &blob,
                    &unpacked,
                    &media_type,
                    store.opts.max_unpacked_layer_bytes,
                )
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
        let manifest_lock = self.lock_path(&format!("manifest-{}", sha256_hex(image.as_bytes())));
        let _mguard = acquire_file_lock(&manifest_lock).await?;
        self.save_manifest(&stored)?;

        let cached = stats.cached.load(Ordering::Relaxed);
        let peer = stats.peer.load(Ordering::Relaxed);
        let mirror = stats.mirror.load(Ordering::Relaxed);
        let upstream = stats.upstream.load(Ordering::Relaxed);
        let bytes = stats.bytes.load(Ordering::Relaxed);
        note(
            log,
            "runtime",
            &format!(
                "pulled {image} ({} layers: {cached} cached, {peer} peer, {mirror} mirror, {upstream} upstream, {}, {}ms)",
                stored.layers.len(),
                format_bytes(bytes),
                started.elapsed().as_millis()
            ),
        );
        Ok(stored)
    }

    async fn fetch_manifest_with_mirrors<'a>(
        &self,
        client: &reqwest::Client,
        parsed: &ImageRef,
        auth: Option<&'a RegistryAuth>,
        mirrors: &[String],
        log: &Log,
    ) -> Result<(String, Option<&'a RegistryAuth>, Option<String>, String, Value)> {
        if auth.is_none() {
            for mirror in mirrors {
                let mut mirror_token = None;
                match self
                    .fetch_manifest(client, mirror, parsed, None, &mut mirror_token, &parsed.reference, true)
                    .await
                {
                    Ok((digest, manifest)) => {
                        return Ok((mirror.clone(), None, mirror_token, digest, manifest));
                    }
                    Err(e) => {
                        note(
                            log,
                            "runtime",
                            &format!("mirror {mirror} missed for {}, falling back to upstream: {e}", parsed.repository),
                        );
                    }
                }
            }
        }
        let upstream = parsed.base_url();
        let mut token = None;
        let (digest, manifest) = self
            .fetch_manifest(client, &upstream, parsed, auth, &mut token, &parsed.reference, false)
            .await?;
        Ok((upstream, auth, token, digest, manifest))
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_layer_blob(
        &self,
        client: &reqwest::Client,
        peer_client: Option<&reqwest::Client>,
        active_base: &str,
        parsed: &ImageRef,
        auth: Option<&RegistryAuth>,
        shared_token: &Arc<Mutex<Option<String>>>,
        digest: &str,
        dest: &Path,
        using_mirror: bool,
        index: usize,
        total: usize,
        log: &Log,
    ) -> Result<BlobSource> {
        // 1. Try LAN/zone peer hosts first (post-auth content-addressed sha256 fetch).
        if let Some(pclient) = peer_client {
            for peer in &self.opts.peer_urls {
                if self.try_fetch_from_peer(pclient, peer, digest, dest).await {
                    note(
                        log,
                        "runtime",
                        &format!(
                            "layer {}/{total} ({}) fetched from peer cache",
                            index + 1,
                            short_digest(digest)
                        ),
                    );
                    return Ok(BlobSource::Peer);
                }
            }
        }

        // 2. Fetch from active base (mirror if selected for public image, else upstream).
        note(
            log,
            "runtime",
            &format!(
                "downloading layer {}/{total} ({})",
                index + 1,
                short_digest(digest)
            ),
        );
        let mut local_token = shared_token.lock().await.clone();
        let prev = local_token.clone();
        let primary = self
            .fetch_blob_to_file(client, active_base, parsed, auth, &mut local_token, digest, dest, using_mirror)
            .await;
        if local_token != prev {
            *shared_token.lock().await = local_token;
        }
        match primary {
            Ok(()) => Ok(if using_mirror {
                BlobSource::Mirror
            } else {
                BlobSource::Upstream
            }),
            Err(mirror_err) if using_mirror => {
                note(
                    log,
                    "runtime",
                    &format!(
                        "mirror blob fetch failed for {}, retrying upstream: {mirror_err}",
                        short_digest(digest)
                    ),
                );
                let mut upstream_token = None;
                self.fetch_blob_to_file(
                    client,
                    &parsed.base_url(),
                    parsed,
                    auth,
                    &mut upstream_token,
                    digest,
                    dest,
                    false,
                )
                .await?;
                Ok(BlobSource::Upstream)
            }
            Err(e) => Err(e),
        }
    }

    async fn try_fetch_from_peer(
        &self,
        peer_client: &reqwest::Client,
        peer_base: &str,
        digest: &str,
        dest: &Path,
    ) -> bool {
        let url = format!("{}/v2/blobs/{digest}", peer_base.trim_end_matches('/'));
        let Ok(mut resp) = peer_client.get(&url).send().await else {
            return false;
        };
        if resp.status() != StatusCode::OK {
            return false;
        }
        if resp
            .content_length()
            .is_some_and(|len| len > self.opts.max_blob_bytes)
        {
            return false;
        }
        let tmp = dest.with_extension(format!("peer.tmp.{}", std::process::id()));
        let Ok(mut file) = File::create(&tmp) else {
            return false;
        };
        let mut hasher = ring::digest::Context::new(&ring::digest::SHA256);
        let mut total = 0u64;
        while let Ok(Some(chunk)) = resp.chunk().await {
            total = total.saturating_add(chunk.len() as u64);
            if total > self.opts.max_blob_bytes || file.write_all(&chunk).is_err() {
                let _ = fs::remove_file(&tmp);
                return false;
            }
            hasher.update(&chunk);
        }
        if file.flush().is_err() {
            let _ = fs::remove_file(&tmp);
            return false;
        }
        drop(file);
        let got = format!("sha256:{}", hex_encode(hasher.finish().as_ref()));
        if got != digest {
            let _ = fs::remove_file(&tmp);
            return false;
        }
        fs::rename(&tmp, dest).is_ok()
    }

    /// Performs an authenticated GET with:
    /// - SSRF validation on every hop
    /// - Safe cross-origin redirect handling (never leaks `Authorization` to S3/CDN)
    /// - Bearer token exchange on 401
    /// - Exponential backoff + `Retry-After` on transient 429/5xx/network errors
    #[allow(clippy::too_many_arguments)]
    async fn authed_get(
        &self,
        client: &reqwest::Client,
        url: &str,
        accept: Option<&str>,
        range_from: Option<u64>,
        auth: Option<&RegistryAuth>,
        token: &mut Option<String>,
        trust_configured_host: bool,
    ) -> Result<reqwest::Response> {
        let initial_allow_private = self.opts.allow_private_registries || trust_configured_host;
        validate_outbound_url(url, initial_allow_private).await?;

        let mut last_err: Option<anyhow::Error> = None;
        for retry in 0..MAX_ATTEMPTS {
            match self
                .authed_get_once(client, url, accept, range_from, auth, token, initial_allow_private)
                .await
            {
                Ok(resp) => {
                    let status = resp.status();
                    if is_retryable_status(status) && retry + 1 < MAX_ATTEMPTS {
                        let wait = retry_delay(retry, resp.headers().get(RETRY_AFTER));
                        tokio::time::sleep(wait).await;
                        continue;
                    }
                    return Ok(resp);
                }
                Err(e) => {
                    last_err = Some(e);
                    if retry + 1 < MAX_ATTEMPTS {
                        tokio::time::sleep(retry_delay(retry, None)).await;
                        continue;
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("request failed for {url}")))
    }

    #[allow(clippy::too_many_arguments)]
    async fn authed_get_once(
        &self,
        client: &reqwest::Client,
        url: &str,
        accept: Option<&str>,
        range_from: Option<u64>,
        auth: Option<&RegistryAuth>,
        token: &mut Option<String>,
        initial_allow_private: bool,
    ) -> Result<reqwest::Response> {
        let initial_origin = url_origin(url)?;
        for auth_attempt in 0..2 {
            let mut current_url = url.to_string();
            let mut hops = 0usize;
            loop {
                let same_origin = url_origin(&current_url).ok().as_ref() == Some(&initial_origin);
                let mut req = client.get(&current_url);
                if let Some(a) = accept {
                    if same_origin {
                        req = req.header(ACCEPT, a);
                    }
                }
                if let Some(offset) = range_from {
                    req = req.header(RANGE, format!("bytes={offset}-"));
                }
                if same_origin {
                    if let Some(t) = token.as_deref() {
                        req = req.header(AUTHORIZATION, format!("Bearer {t}"));
                    } else if auth_attempt == 0 {
                        if let Some(creds) = auth {
                            req = req.basic_auth(&creds.username, Some(&creds.password));
                        }
                    }
                }

                let resp = req.send().await.with_context(|| format!("GET {current_url}"))?;
                if resp.status().is_redirection() {
                    if hops >= MAX_REDIRECTS {
                        bail!("too many redirects fetching {url}");
                    }
                    let loc = resp
                        .headers()
                        .get(LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .ok_or_else(|| anyhow!("redirect from {current_url} missing Location header"))?;
                    let next = resolve_redirect(&current_url, loc)?;
                    let next_same_origin = url_origin(&next).ok().as_ref() == Some(&initial_origin);
                    // Only honor operator-trusted private host on same-origin redirects.
                    let allow_priv =
                        self.opts.allow_private_registries || (initial_allow_private && next_same_origin);
                    validate_outbound_url(&next, allow_priv).await?;
                    current_url = next;
                    hops += 1;
                    continue;
                }

                if resp.status() == StatusCode::UNAUTHORIZED && auth_attempt == 0 && same_origin {
                    if let Some(hdr) = resp.headers().get(WWW_AUTHENTICATE).and_then(|v| v.to_str().ok()) {
                        if let Some(new_token) =
                            exchange_bearer_token(client, hdr, auth, initial_allow_private).await?
                        {
                            *token = Some(new_token);
                            break;
                        }
                    }
                }
                return Ok(resp);
            }
        }
        bail!("registry authentication failed for {url}")
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_manifest(
        &self,
        client: &reqwest::Client,
        base_url: &str,
        parsed: &ImageRef,
        auth: Option<&RegistryAuth>,
        token: &mut Option<String>,
        reference: &str,
        trust_configured_host: bool,
    ) -> Result<(String, Value)> {
        let url = format!(
            "{}/v2/{}/manifests/{reference}",
            base_url.trim_end_matches('/'),
            parsed.repository
        );
        let resp = self
            .authed_get(
                client,
                &url,
                Some(ACCEPT_MANIFESTS),
                None,
                auth,
                token,
                trust_configured_host,
            )
            .await?;
        if !resp.status().is_success() {
            bail!(
                "{}",
                format_registry_status(resp.status(), &parsed.auth_server, &parsed.repository, reference)
            );
        }
        let header_digest = resp
            .headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let bytes = read_bounded_bytes(resp, self.opts.max_manifest_bytes, "OCI manifest").await?;
        let computed = format!("sha256:{}", sha256_hex(&bytes));
        if reference.starts_with("sha256:") && computed != reference {
            bail!("manifest digest mismatch: expected {reference}, got {computed}");
        }
        let manifest: Value = serde_json::from_slice(&bytes).context("parsing OCI manifest JSON")?;
        Ok((header_digest.unwrap_or(computed), manifest))
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_blob_bytes(
        &self,
        client: &reqwest::Client,
        peer_client: Option<&reqwest::Client>,
        base_url: &str,
        parsed: &ImageRef,
        auth: Option<&RegistryAuth>,
        token: &mut Option<String>,
        digest: &str,
        trust_configured_host: bool,
    ) -> Result<Vec<u8>> {
        let path = self.blob_path(digest)?;
        if path.is_file() {
            let bytes = fs::read(&path)?;
            if bytes.len() <= self.opts.max_manifest_bytes
                && format!("sha256:{}", sha256_hex(&bytes)) == digest
            {
                return Ok(bytes);
            }
        }
        if let Some(pclient) = peer_client {
            for peer in &self.opts.peer_urls {
                if self.try_fetch_from_peer(pclient, peer, digest, &path).await {
                    let bytes = fs::read(&path)?;
                    if bytes.len() <= self.opts.max_manifest_bytes {
                        return Ok(bytes);
                    }
                }
            }
        }
        self.fetch_blob_to_file(client, base_url, parsed, auth, token, digest, &path, trust_configured_host)
            .await?;
        let bytes = fs::read(&path)?;
        if bytes.len() > self.opts.max_manifest_bytes {
            bail!("image config exceeds {} bytes", self.opts.max_manifest_bytes);
        }
        Ok(bytes)
    }

    /// Streams a blob to `dest` with SHA-256 verification, size bounds, and
    /// HTTP `Range` resume across transient disconnects.
    #[allow(clippy::too_many_arguments)]
    async fn fetch_blob_to_file(
        &self,
        client: &reqwest::Client,
        base_url: &str,
        parsed: &ImageRef,
        auth: Option<&RegistryAuth>,
        token: &mut Option<String>,
        digest: &str,
        dest: &Path,
        trust_configured_host: bool,
    ) -> Result<()> {
        let url = format!(
            "{}/v2/{}/blobs/{digest}",
            base_url.trim_end_matches('/'),
            parsed.repository
        );
        let part = dest.with_extension("part");
        let mut last_err: Option<anyhow::Error> = None;

        for attempt in 0..MAX_ATTEMPTS {
            let existing_len = fs::metadata(&part).map(|m| m.len()).unwrap_or(0);
            let range_from = (existing_len > 0 && existing_len < self.opts.max_blob_bytes)
                .then_some(existing_len);

            let resp = match self
                .authed_get(client, &url, None, range_from, auth, token, trust_configured_host)
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    last_err = Some(e);
                    if attempt + 1 < MAX_ATTEMPTS {
                        tokio::time::sleep(retry_delay(attempt, None)).await;
                        continue;
                    }
                    break;
                }
            };

            let status = resp.status();
            let resumed = status == StatusCode::PARTIAL_CONTENT && range_from.is_some();
            if status == StatusCode::RANGE_NOT_SATISFIABLE {
                let _ = fs::remove_file(&part);
                continue;
            }
            if !status.is_success() {
                let err = anyhow!("registry returned {status} for blob {digest}");
                if is_retryable_status(status) && attempt + 1 < MAX_ATTEMPTS {
                    let wait = retry_delay(attempt, resp.headers().get(RETRY_AFTER));
                    last_err = Some(err);
                    tokio::time::sleep(wait).await;
                    continue;
                }
                return Err(err);
            }

            let expected_extra = resp
                .headers()
                .get(CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok());
            let start_offset = if resumed { existing_len } else { 0 };
            if let Some(len) = expected_extra {
                if start_offset.saturating_add(len) > self.opts.max_blob_bytes {
                    let _ = fs::remove_file(&part);
                    bail!(
                        "blob {digest} ({}) exceeds max allowed blob size ({})",
                        format_bytes(start_offset.saturating_add(len)),
                        format_bytes(self.opts.max_blob_bytes)
                    );
                }
            }

            let mut file = if resumed {
                let mut f = OpenOptions::new().write(true).open(&part)?;
                f.seek(SeekFrom::End(0))?;
                f
            } else {
                File::create(&part)?
            };

            let mut downloaded = start_offset;
            let mut resp = resp;
            let mut stream_err: Option<anyhow::Error> = None;
            while let Some(chunk) = match resp.chunk().await {
                Ok(c) => c,
                Err(e) => {
                    stream_err = Some(e.into());
                    None
                }
            } {
                downloaded = downloaded.saturating_add(chunk.len() as u64);
                if downloaded > self.opts.max_blob_bytes {
                    drop(file);
                    let _ = fs::remove_file(&part);
                    bail!(
                        "blob {digest} exceeds max allowed blob size ({})",
                        format_bytes(self.opts.max_blob_bytes)
                    );
                }
                file.write_all(&chunk)?;
            }
            file.flush()?;
            drop(file);

            if let Some(e) = stream_err {
                last_err = Some(e);
                if attempt + 1 < MAX_ATTEMPTS {
                    tokio::time::sleep(retry_delay(attempt, None)).await;
                    continue;
                }
                break;
            }

            // Hash the full assembled blob to verify cryptographic integrity.
            let got = format!("sha256:{}", sha256_file(&part)?);
            if got != digest {
                let _ = fs::remove_file(&part);
                last_err = Some(anyhow!("blob digest mismatch: expected {digest}, got {got}"));
                if attempt + 1 < MAX_ATTEMPTS {
                    tokio::time::sleep(retry_delay(attempt, None)).await;
                    continue;
                }
                break;
            }
            fs::rename(&part, dest)?;
            return Ok(());
        }

        Err(last_err.unwrap_or_else(|| anyhow!("failed to download blob {digest}")))
    }

    /// Removes stored manifests, unpacked layers, and blobs not referenced by any
    /// image in `active_images` and untouched for at least `min_age`.
    #[allow(dead_code)]
    pub fn prune_unused(&self, active_images: &HashSet<String>, min_age: Duration) -> (usize, usize, usize) {
        let report = self.prune_unused_with_budget(active_images, min_age, 0);
        (report.removed_manifests, report.removed_layers, report.removed_blobs)
    }

    /// Age-based + LRU disk-budget garbage collection.
    ///
    /// 1. Removes unreferenced manifests untouched for at least `min_age`.
    /// 2. If `max_bytes > 0` and remaining store usage still exceeds `max_bytes`,
    ///    evicts additional unreferenced manifests in LRU order (`last_used_ms`
    ///    ascending) until within budget.
    /// 3. Sweeps orphaned unpacked layers, blobs, stale `.part`/`.tmp` files, and
    ///    returns every pruned image name so callers can clear `image-access` markers.
    #[allow(dead_code)]
    pub fn prune_unused_with_budget(
        &self,
        active_images: &HashSet<String>,
        min_age: Duration,
        max_bytes: u64,
    ) -> PruneReport {
        let cutoff = now_ms().saturating_sub(min_age.as_millis() as u64);
        let mut report = PruneReport::default();
        let mut kept: Vec<(PathBuf, StoredImage)> = Vec::new();

        if let Ok(entries) = fs::read_dir(self.manifests_dir()) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                let Ok(bytes) = fs::read(&path) else { continue };
                let Ok(stored) = serde_json::from_slice::<StoredImage>(&bytes) else {
                    let _ = fs::remove_file(&path);
                    report.removed_manifests += 1;
                    continue;
                };
                let active = active_images.contains(&stored.image);
                if active || stored.last_used_ms >= cutoff {
                    kept.push((path, stored));
                } else if fs::remove_file(&path).is_ok() {
                    report.removed_manifests += 1;
                    report.removed_images.push(stored.image);
                }
            }
        }

        // Enforce disk budget by evicting oldest inactive images first (LRU).
        if max_bytes > 0 {
            let mut layer_sizes: HashMap<String, u64> = HashMap::new();
            let mut blob_sizes: HashMap<String, u64> = HashMap::new();
            if let Ok(entries) = fs::read_dir(self.layers_dir()) {
                for e in entries.flatten() {
                    let name = e.file_name().to_string_lossy().to_string();
                    layer_sizes.insert(name, dir_size_bytes(&e.path()));
                }
            }
            if let Ok(entries) = fs::read_dir(self.blobs_dir()) {
                for e in entries.flatten() {
                    let name = e.file_name().to_string_lossy().to_string();
                    blob_sizes.insert(name, e.metadata().map(|m| m.len()).unwrap_or(0));
                }
            }

            // Sort candidates by last_used_ms ascending so LRU images are evicted first.
            kept.sort_by_key(|(_, s)| s.last_used_ms);
            loop {
                let usage = referenced_store_bytes(&kept, &layer_sizes, &blob_sizes);
                if usage <= max_bytes {
                    break;
                }
                let Some(idx) = kept.iter().position(|(_, s)| !active_images.contains(&s.image)) else {
                    break;
                };
                let (path, stored) = kept.remove(idx);
                if fs::remove_file(&path).is_ok() {
                    report.removed_manifests += 1;
                    report.removed_images.push(stored.image);
                }
            }
        }

        let mut keep_layers: HashSet<String> = HashSet::new();
        let mut keep_blobs: HashSet<String> = HashSet::new();
        for (_, stored) in &kept {
            if let Ok(hex) = strip_sha256(&stored.config_digest) {
                keep_blobs.insert(hex.to_string());
            }
            for d in &stored.layers {
                if let Ok(hex) = strip_sha256(d) {
                    keep_layers.insert(hex.to_string());
                    keep_blobs.insert(hex.to_string());
                }
            }
        }

        if let Ok(entries) = fs::read_dir(self.layers_dir()) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.contains(".tmp.") || keep_layers.contains(&name) {
                    continue;
                }
                if fs::remove_dir_all(entry.path()).is_ok() {
                    report.removed_layers += 1;
                }
            }
        }

        if let Ok(entries) = fs::read_dir(self.blobs_dir()) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.contains(".tmp.") || name.ends_with(".part") || keep_blobs.contains(&name) {
                    continue;
                }
                if fs::remove_file(entry.path()).is_ok() {
                    report.removed_blobs += 1;
                }
            }
        }

        report.remaining_bytes = dir_size_bytes(&self.layers_dir()) + dir_size_bytes(&self.blobs_dir());
        report
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlobSource {
    Peer,
    Mirror,
    Upstream,
}

fn referenced_store_bytes(
    kept: &[(PathBuf, StoredImage)],
    layer_sizes: &HashMap<String, u64>,
    blob_sizes: &HashMap<String, u64>,
) -> u64 {
    let mut layers = HashSet::new();
    let mut blobs = HashSet::new();
    for (_, s) in kept {
        if let Ok(hex) = strip_sha256(&s.config_digest) {
            blobs.insert(hex);
        }
        for d in &s.layers {
            if let Ok(hex) = strip_sha256(d) {
                layers.insert(hex);
                blobs.insert(hex);
            }
        }
    }
    let l: u64 = layers.into_iter().filter_map(|h| layer_sizes.get(h)).sum();
    let b: u64 = blobs.into_iter().filter_map(|h| blob_sizes.get(h)).sum();
    l.saturating_add(b)
}

fn dir_size_bytes(path: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else { continue };
        if meta.is_dir() {
            total = total.saturating_add(dir_size_bytes(&p));
        } else if meta.is_file() {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

/// Cross-process advisory lock guard (`flock(LOCK_EX)`). Released automatically on drop.
struct FileLock {
    _file: File,
}

async fn acquire_file_lock(path: &Path) -> Result<FileLock> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<FileLock> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .with_context(|| format!("opening lock {}", path.display()))?;
        // SAFETY: `file.as_raw_fd()` is a valid open descriptor; flock blocks until acquired.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("locking {}", path.display()));
        }
        Ok(FileLock { _file: file })
    })
    .await
    .context("lock task panicked")?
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
    let rest = header
        .trim()
        .strip_prefix("Bearer ")
        .or_else(|| header.trim().strip_prefix("bearer "))?;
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
    allow_private: bool,
) -> Result<Option<String>> {
    let Some(params) = parse_bearer_challenge(header) else {
        return Ok(None);
    };
    let realm = &params["realm"];
    validate_outbound_url(realm, allow_private)
        .await
        .with_context(|| format!("rejecting unsafe OCI auth realm {realm:?}"))?;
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
    let bytes = read_bounded_bytes(resp, 256 * 1024, "registry bearer token").await?;
    let body: Value = serde_json::from_slice(&bytes).context("parsing registry bearer token")?;
    let token = body["token"]
        .as_str()
        .or_else(|| body["access_token"].as_str())
        .map(str::to_string);
    Ok(token)
}

/// Validates a registry, `realm`, or redirect URL against SSRF rules.
///
/// Requires `https://` (unless `allow_private` or localhost), forbids embedded
/// credentials, and refuses private, loopback, link-local, CGNAT, and cloud
/// metadata IP addresses on DNS resolution.
pub async fn validate_outbound_url(raw: &str, allow_private: bool) -> Result<Url> {
    let url = Url::parse(raw).with_context(|| format!("invalid URL {raw:?}"))?;
    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("URL {raw:?} has no host"))?
        .trim_start_matches('[')
        .trim_end_matches(']');
    if !url.username().is_empty() || url.password().is_some() {
        bail!("URL {raw:?} must not embed credentials");
    }
    let is_loopback_name = host == "localhost" || host == "127.0.0.1" || host == "::1";
    if allow_private || is_loopback_name {
        if !matches!(url.scheme(), "http" | "https") {
            bail!("URL {raw:?} must use http or https");
        }
        return Ok(url);
    }
    if url.scheme() != "https" {
        bail!("URL {raw:?} must use https");
    }
    if host.ends_with(".localhost") || host.ends_with(".internal") || host.ends_with(".local") {
        bail!("URL host {host:?} points to a private/internal domain");
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_disallowed_ip(ip) {
            bail!("URL host {ip} is in a disallowed private or metadata address range");
        }
        return Ok(url);
    }
    let port = url.port_or_known_default().unwrap_or(443);
    let addrs: Vec<_> = tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("resolving {host}:{port}"))?
        .collect();
    if addrs.is_empty() {
        bail!("host {host} resolved to no addresses");
    }
    for sa in &addrs {
        if is_disallowed_ip(sa.ip()) {
            bail!("host {host} resolved to disallowed address {}", sa.ip());
        }
    }
    Ok(url)
}

pub fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || a == 0
                || (a == 100 && (64..128).contains(&b))
                || a >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_disallowed_ip(IpAddr::V4(v4));
            }
            let first = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
        }
    }
}

fn url_origin(raw: &str) -> Result<(String, String, u16)> {
    let url = Url::parse(raw)?;
    let scheme = url.scheme().to_ascii_lowercase();
    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("URL {raw:?} missing host"))?
        .to_ascii_lowercase();
    let port = url.port_or_known_default().unwrap_or(443);
    Ok((scheme, host, port))
}

fn resolve_redirect(base: &str, location: &str) -> Result<String> {
    let base_url = Url::parse(base)?;
    let resolved = base_url
        .join(location)
        .with_context(|| format!("invalid redirect Location {location:?}"))?;
    Ok(resolved.to_string())
}

fn is_retryable_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::TOO_MANY_REQUESTS
            | StatusCode::REQUEST_TIMEOUT
            | StatusCode::INTERNAL_SERVER_ERROR
            | StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT
    )
}

fn retry_delay(attempt: usize, retry_after: Option<&reqwest::header::HeaderValue>) -> Duration {
    if let Some(secs) = retry_after
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        return Duration::from_secs(secs.clamp(1, 30));
    }
    let ms = 500u64.saturating_mul(1u64 << attempt.min(4));
    Duration::from_millis(ms.min(10_000))
}

async fn read_bounded_bytes(mut resp: reqwest::Response, max: usize, label: &str) -> Result<Vec<u8>> {
    if resp.content_length().is_some_and(|len| len > max as u64) {
        bail!("{label} exceeds maximum allowed size ({max} bytes)");
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if out.len().saturating_add(chunk.len()) > max {
            bail!("{label} exceeds maximum allowed size ({max} bytes)");
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn format_registry_status(status: StatusCode, server: &str, repo: &str, reference: &str) -> String {
    match status {
        StatusCode::UNAUTHORIZED => format!(
            "registry {server} returned 401 Unauthorized for {repo}:{reference}; check project registry credentials"
        ),
        StatusCode::FORBIDDEN => format!(
            "registry {server} returned 403 Forbidden for {repo}:{reference}; token lacks pull permission"
        ),
        StatusCode::NOT_FOUND => format!(
            "image {server}/{repo}:{reference} was not found (404)"
        ),
        StatusCode::TOO_MANY_REQUESTS => format!(
            "registry {server} rate-limited pull of {repo}:{reference} (429); configure credentials or --registry-mirror"
        ),
        other => format!("registry {server} returned {other} for manifest {repo}:{reference}"),
    }
}

/// Validates every tar archive path before extraction to block path traversal (`..`).
fn is_safe_tar_path(path: &str) -> bool {
    let trimmed = path.trim_start_matches("./");
    if trimmed.is_empty() {
        return true;
    }
    let p = Path::new(trimmed);
    let mut depth = 0i32;
    for comp in p.components() {
        match comp {
            Component::Prefix(_) => return false,
            Component::RootDir => {}
            Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
        }
    }
    true
}

/// Unpacks a layer tarball (`tar`, `tar+gzip`, `tar+zstd`) into `dest` atomically,
/// enforcing tar path safety, unpacked size limits, ownership preservation (when root),
/// and OCI whiteout conversion (`.wh.<name>` / `.wh..wh..opq`) for Linux `overlayfs`.
async fn unpack_layer(
    blob: &Path,
    dest: &Path,
    media_type: &str,
    max_unpacked_bytes: u64,
) -> Result<()> {
    let zstd = media_type.contains("zstd");

    // Pre-flight check: reject path traversal (`..` escaping layer root) before touching disk.
    let mut list_cmd = tokio::process::Command::new("tar");
    if zstd {
        list_cmd.arg("--zstd");
    }
    let list_out = list_cmd
        .arg("-tf")
        .arg(blob)
        .stdin(Stdio::null())
        .output()
        .await
        .context("inspecting OCI layer tar entries")?;
    if !list_out.status.success() {
        bail!("tar listing failed: {}", String::from_utf8_lossy(&list_out.stderr).trim());
    }
    for line in String::from_utf8_lossy(&list_out.stdout).lines() {
        if !is_safe_tar_path(line) {
            bail!("unsafe path {line:?} inside OCI layer archive");
        }
    }

    let tmp = dest.with_extension(format!("tmp.{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp)?;

    let mut cmd = tokio::process::Command::new("tar");
    // Preserve numeric UID/GID from the image when running as root so services like
    // `postgres` (999) or `node` (1000) keep their real file ownership.
    // SAFETY: geteuid is a trivial read-only syscall.
    let is_root = unsafe { libc::geteuid() == 0 };
    if is_root {
        cmd.arg("--same-owner").arg("--numeric-owner");
    } else {
        cmd.arg("--no-same-owner");
    }
    if zstd {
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

    // Guard against gzip/zstd decompression bombs before committing layer.
    let tmp_check = tmp.clone();
    let unpacked_bytes = tokio::task::spawn_blocking(move || dir_size_bytes(&tmp_check))
        .await
        .unwrap_or(0);
    if max_unpacked_bytes > 0 && unpacked_bytes > max_unpacked_bytes {
        let _ = fs::remove_dir_all(&tmp);
        bail!(
            "unpacked OCI layer size ({}) exceeds limit ({})",
            format_bytes(unpacked_bytes),
            format_bytes(max_unpacked_bytes)
        );
    }

    // Convert OCI whiteout markers (`.wh.<name>` and `.wh..wh..opq`) into Linux
    // overlayfs whiteout char(0,0) devices and `trusted.overlay.opaque` xattrs.
    let tmp_wh = tmp.clone();
    tokio::task::spawn_blocking(move || convert_oci_whiteouts(&tmp_wh))
        .await
        .context("whiteout conversion panicked")??;

    // Ensure layer root is traversable for overlayfs lowerdir mounts.
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755));
    if let Err(e) = fs::rename(&tmp, dest) {
        let _ = fs::remove_dir_all(&tmp);
        if !dest.is_dir() {
            return Err(e).context("committing unpacked layer");
        }
    }
    Ok(())
}

/// Walks an unpacked OCI layer directory and converts OCI whiteout files into
/// Linux `overlayfs` primitives:
/// - `.wh..wh..opq` -> remove marker + set `trusted.overlay.opaque="y"` on parent dir
/// - `.wh.<name>`   -> remove marker + create `char(0, 0)` device node at `<name>`
pub fn convert_oci_whiteouts(root: &Path) -> Result<usize> {
    let mut converted = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        let mut children = Vec::new();
        for entry in entries.flatten() {
            children.push(entry.path());
        }
        for path in children {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name == ".wh..wh..opq" {
                let _ = fs::remove_file(&path);
                mark_overlay_opaque(&dir)?;
                converted += 1;
            } else if let Some(target_name) = name.strip_prefix(".wh.") {
                let _ = fs::remove_file(&path);
                if !target_name.is_empty() && !target_name.starts_with(".wh.") {
                    let target = dir.join(target_name);
                    if target.exists() || fs::symlink_metadata(&target).is_ok() {
                        let _ = fs::remove_file(&target).or_else(|_| fs::remove_dir_all(&target));
                    }
                    create_overlay_whiteout(&target)?;
                    converted += 1;
                }
            } else if let Ok(meta) = fs::symlink_metadata(&path) {
                if meta.is_dir() {
                    stack.push(path);
                }
            }
        }
    }
    Ok(converted)
}

#[cfg(target_os = "linux")]
fn mark_overlay_opaque(dir: &Path) -> Result<()> {
    use std::ffi::CString;
    let path_c = CString::new(dir.to_string_lossy().as_bytes())?;
    let name_c = CString::new("trusted.overlay.opaque")?;
    let val = b"y";
    // SAFETY: valid C strings and buffer passed to Linux lsetxattr(2).
    let rc = unsafe { libc::lsetxattr(path_c.as_ptr(), name_c.as_ptr(), val.as_ptr().cast(), val.len(), 0) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        // Best-effort when unprivileged (e.g. unit tests outside root/CAP_SYS_ADMIN).
        if err.raw_os_error() != Some(libc::EPERM) && err.raw_os_error() != Some(libc::EOPNOTSUPP) {
            return Err(err).with_context(|| format!("setting trusted.overlay.opaque on {}", dir.display()));
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn mark_overlay_opaque(_dir: &Path) -> Result<()> {
    Ok(())
}

#[cfg(target_os = "linux")]
fn create_overlay_whiteout(target: &Path) -> Result<()> {
    use std::ffi::CString;
    let path_c = CString::new(target.to_string_lossy().as_bytes())?;
    // SAFETY: valid NUL-terminated path passed to mknod(2) for char device 0:0.
    let rc = unsafe { libc::mknod(path_c.as_ptr(), libc::S_IFCHR | 0o000, 0) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EPERM) {
            return Err(err).with_context(|| format!("creating overlayfs whiteout {}", target.display()));
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn create_overlay_whiteout(_target: &Path) -> Result<()> {
    Ok(())
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
    }
    Ok(hex_encode(ctx.finish().as_ref()))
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

fn short_digest(digest: &str) -> &str {
    &digest[..digest.len().min(19)]
}

fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;
    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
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
        assert_eq!(
            (
                a.auth_server.as_str(),
                a.registry_host.as_str(),
                a.repository.as_str(),
                a.reference.as_str()
            ),
            ("docker.io", "registry-1.docker.io", "library/busybox", "1.36")
        );

        let b = ImageRef::parse("docker.io/library/postgres:17").unwrap();
        assert_eq!(
            (
                b.auth_server.as_str(),
                b.registry_host.as_str(),
                b.repository.as_str(),
                b.reference.as_str()
            ),
            ("docker.io", "registry-1.docker.io", "library/postgres", "17")
        );

        let c = ImageRef::parse(
            "ghcr.io/acme/web@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap();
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

    #[tokio::test]
    async fn blocks_ssrf_realms_and_private_urls() {
        for bad in [
            "http://auth.docker.io/token",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.5/token",
            "https://100.64.0.1/token",
            "https://[fd00::1]/token",
            "https://[::ffff:192.168.1.1]/token",
            "https://user:pass@auth.docker.io/token",
            "https://secret.fyrtal.internal/token",
        ] {
            assert!(
                validate_outbound_url(bad, false).await.is_err(),
                "{bad} should be blocked"
            );
        }
        // Localhost dev registry and explicit allow_private mode succeed.
        assert!(validate_outbound_url("http://localhost:5000/v2/", false).await.is_ok());
        assert!(validate_outbound_url("http://10.0.0.5:5000/v2/", true).await.is_ok());
    }

    #[test]
    fn rejects_tar_path_traversal() {
        assert!(is_safe_tar_path("etc/nginx/nginx.conf"));
        assert!(is_safe_tar_path("./usr/bin/app"));
        assert!(is_safe_tar_path("a/b/../c"));
        assert!(!is_safe_tar_path("../etc/passwd"));
        assert!(!is_safe_tar_path("a/../../etc/shadow"));
        assert!(!is_safe_tar_path("./../../escape"));
    }

    #[test]
    fn converts_oci_whiteout_markers() {
        let dir = std::env::temp_dir().join(format!("fyrtal-wh-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/conf.d")).unwrap();
        fs::write(dir.join("etc/conf.d/.wh..wh..opq"), b"").unwrap();
        fs::write(dir.join("etc/.wh.oldfile"), b"").unwrap();
        fs::write(dir.join("etc/keep"), b"ok").unwrap();

        let count = convert_oci_whiteouts(&dir).unwrap();
        assert_eq!(count, 2);
        assert!(!dir.join("etc/conf.d/.wh..wh..opq").exists());
        assert!(!dir.join("etc/.wh.oldfile").exists());
        assert!(dir.join("etc/keep").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prunes_unused_images_by_age_and_lru_disk_budget() {
        let root = std::env::temp_dir().join(format!("fyrtal-imgstore-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let store = Store::new(root.clone());
        fs::create_dir_all(store.blobs_dir()).unwrap();
        fs::create_dir_all(store.layers_dir()).unwrap();
        fs::create_dir_all(store.manifests_dir()).unwrap();

        let shared_layer = format!("sha256:{}", "a".repeat(64));
        let mid_layer = format!("sha256:{}", "e".repeat(64));
        let stale_layer = format!("sha256:{}", "b".repeat(64));
        let active_cfg = format!("sha256:{}", "c".repeat(64));
        let stale_cfg = format!("sha256:{}", "d".repeat(64));
        let mid_cfg = format!("sha256:{}", "f".repeat(64));

        for (d, sz) in [(&shared_layer, 100usize), (&mid_layer, 2000), (&stale_layer, 500)] {
            let ldir = store.layer_dir(d).unwrap();
            fs::create_dir_all(&ldir).unwrap();
            fs::write(ldir.join("data"), vec![b'x'; sz]).unwrap();
            fs::write(store.blob_path(d).unwrap(), vec![b'b'; sz]).unwrap();
        }
        for d in [&active_cfg, &stale_cfg, &mid_cfg] {
            fs::write(store.blob_path(d).unwrap(), b"{}").unwrap();
        }

        let now = now_ms();
        let old_ts = now.saturating_sub(48 * 3600 * 1000);
        let mid_ts = now.saturating_sub(60 * 1000);

        store
            .save_manifest(&StoredImage {
                image: "ghcr.io/acme/active:1".into(),
                digest: active_cfg.clone(),
                config_digest: active_cfg.clone(),
                config: ImageConfig::default(),
                layers: vec![shared_layer.clone()],
                pulled_at_ms: old_ts,
                last_used_ms: old_ts,
            })
            .unwrap();
        store
            .save_manifest(&StoredImage {
                image: "ghcr.io/acme/old:1".into(),
                digest: stale_cfg.clone(),
                config_digest: stale_cfg.clone(),
                config: ImageConfig::default(),
                layers: vec![shared_layer.clone(), stale_layer.clone()],
                pulled_at_ms: old_ts,
                last_used_ms: old_ts,
            })
            .unwrap();
        store
            .save_manifest(&StoredImage {
                image: "ghcr.io/acme/recent-big:1".into(),
                digest: mid_cfg.clone(),
                config_digest: mid_cfg.clone(),
                config: ImageConfig::default(),
                layers: vec![shared_layer.clone(), mid_layer.clone()],
                pulled_at_ms: mid_ts,
                last_used_ms: mid_ts,
            })
            .unwrap();

        let active: HashSet<String> = ["ghcr.io/acme/active:1".to_string()].into_iter().collect();

        // Budget of 500 bytes forces eviction of `recent-big:1` (LRU) in addition to age-expired `old:1`,
        // while always keeping `active:1` and its `shared_layer`.
        let report = store.prune_unused_with_budget(&active, Duration::from_secs(24 * 3600), 500);
        assert_eq!(report.removed_manifests, 2);
        assert_eq!(report.removed_layers, 2);
        assert_eq!(report.removed_blobs, 4);
        assert!(store.exists("ghcr.io/acme/active:1"));
        assert!(!store.exists("ghcr.io/acme/old:1"));
        assert!(!store.exists("ghcr.io/acme/recent-big:1"));

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn singleflight_file_lock_serializes_access() {
        let dir = std::env::temp_dir().join(format!("fyrtal-lock-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let lock_path = dir.join("layer.lock");
        let g1 = acquire_file_lock(&lock_path).await.unwrap();
        let lp = lock_path.clone();
        let waiter = tokio::spawn(async move { acquire_file_lock(&lp).await.unwrap() });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!waiter.is_finished(), "second waiter must block while lock is held");
        drop(g1);
        let _g2 = waiter.await.unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
