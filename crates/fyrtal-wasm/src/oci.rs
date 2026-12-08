//! Pulls Wasm components from OCI registries (including Fermyon Spin OCI artifacts).
//!
//! Supported layer media types:
//! - `application/vnd.wasm.content.layer.v1+wasm` (standard WASI OCI component)
//! - `application/vnd.wasm.content.layer.v1+wasm+gzip`
//! - `application/wasm`
//! - `application/vnd.fermyon.spin-application.v2+json` / Spin OCI layers (`.wasm` blob)
//! - `application/octet-stream` (fallback when first 4 bytes are `\0asm`)

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use flate2::read::GzDecoder;
use reqwest::header::{ACCEPT, AUTHORIZATION, WWW_AUTHENTICATE};
use serde::Deserialize;
use sha2::{Digest, Sha256};

const WASM_MAGIC: &[u8; 4] = b"\0asm";
/// Largest component accepted, as downloaded and again once decompressed.
const MAX_COMPONENT_BYTES: usize = 256 * 1024 * 1024;
/// Largest manifest or image index accepted.
const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Default, Deserialize)]
pub struct RegistryAuth {
    pub server: String,
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone)]
pub struct PulledComponent {
    /// Hex SHA-256 of the raw `.wasm` component bytes.
    pub sha256: String,
    /// Path on disk to the verified `.wasm` file.
    pub wasm_path: PathBuf,
}

/// Loads a local `.wasm` file directly into `cache_dir/blobs/<sha256>.wasm`.
///
/// Only intended for tests and explicit local tooling; `pull_wasm` refuses `file://`
/// references so untrusted specs cannot read host filesystem paths.
pub fn load_local_wasm(local_path: &Path, cache_dir: &Path) -> Result<PulledComponent> {
    let blobs_dir = cache_dir.join("blobs");
    fs::create_dir_all(&blobs_dir).with_context(|| format!("creating {}", blobs_dir.display()))?;
    let bytes = fs::read(local_path).with_context(|| format!("reading local wasm {}", local_path.display()))?;
    store_verified(&blobs_dir, &bytes)
}

/// Pulls `image` into `cache_dir/blobs/<sha256>.wasm`, verifying magic bytes and digest.
pub async fn pull_wasm(
    client: &reqwest::Client,
    image: &str,
    auth: Option<&RegistryAuth>,
    cache_dir: &Path,
) -> Result<PulledComponent> {
    if image.contains("://") {
        bail!("image reference {image:?} must not contain a URL scheme");
    }
    let blobs_dir = cache_dir.join("blobs");
    fs::create_dir_all(&blobs_dir).with_context(|| format!("creating {}", blobs_dir.display()))?;

    let (registry, repo, reference) = parse_image_ref(image)?;
    let api_host = if registry == "docker.io" {
        "registry-1.docker.io"
    } else {
        registry.as_str()
    };
    let manifest_url = format!("https://{api_host}/v2/{repo}/manifests/{reference}");
    let accept = [
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
        "application/vnd.fermyon.spin-application.v2+json",
    ]
    .join(", ");

    let token = fetch_manifest_or_auth(client, &manifest_url, &accept, auth).await?;
    let manifest_bytes =
        authed_get(client, &manifest_url, Some(&accept), token.as_deref(), auth, MAX_MANIFEST_BYTES).await?;
    let mut manifest: OciManifest =
        serde_json::from_slice(&manifest_bytes).context("parsing OCI manifest")?;

    // Handle multi-arch / OCI image index by selecting the first wasm or linux manifest.
    if !manifest.manifests.is_empty() {
        let chosen = manifest
            .manifests
            .iter()
            .find(|m| {
                m.platform
                    .as_ref()
                    .is_some_and(|p| p.os.as_deref() == Some("wasi") || p.architecture.as_deref() == Some("wasm"))
            })
            .or_else(|| manifest.manifests.first())
            .ok_or_else(|| anyhow!("OCI image index for {image} is empty"))?;
        let sub_url = format!("https://{api_host}/v2/{repo}/manifests/{}", chosen.digest);
        let sub_bytes =
            authed_get(client, &sub_url, Some(&accept), token.as_deref(), auth, MAX_MANIFEST_BYTES).await?;
        manifest = serde_json::from_slice(&sub_bytes).context("parsing nested OCI manifest")?;
    }

    let layer = pick_wasm_layer(&manifest.layers)
        .ok_or_else(|| anyhow!("OCI manifest for {image} contains no Wasm component layer"))?;

    let blob_url = format!("https://{api_host}/v2/{repo}/blobs/{}", layer.digest);
    let raw_blob = authed_get(client, &blob_url, None, token.as_deref(), auth, MAX_COMPONENT_BYTES).await?;

    // Verify expected OCI digest if sha256:...
    if let Some(expected_hex) = layer.digest.strip_prefix("sha256:") {
        let actual = hex::encode(Sha256::digest(&raw_blob));
        if !actual.eq_ignore_ascii_case(expected_hex) {
            bail!("digest mismatch for {image}: expected {expected_hex}, got {actual}");
        }
    }

    let wasm_bytes = if layer.media_type.ends_with("+gzip") || raw_blob.starts_with(&[0x1f, 0x8b]) {
        gunzip_limited(&raw_blob, MAX_COMPONENT_BYTES)?
    } else {
        raw_blob
    };

    store_verified(&blobs_dir, &wasm_bytes)
}

/// Decompresses `gz`, refusing output beyond `max` bytes: a small layer can expand without end.
fn gunzip_limited(gz: &[u8], max: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    GzDecoder::new(gz)
        .take(max as u64 + 1)
        .read_to_end(&mut out)
        .context("decompressing gzipped wasm layer")?;
    if out.len() > max {
        bail!("the component is larger than {max} bytes once decompressed");
    }
    Ok(out)
}

fn store_verified(blobs_dir: &Path, bytes: &[u8]) -> Result<PulledComponent> {
    if bytes.len() < 8 || &bytes[..4] != WASM_MAGIC {
        bail!("artifact is not a valid WebAssembly binary (missing \\0asm magic)");
    }
    let sha256 = hex::encode(Sha256::digest(bytes));
    let wasm_path = blobs_dir.join(format!("{sha256}.wasm"));
    if !wasm_path.exists() {
        let tmp = blobs_dir.join(format!("{sha256}.wasm.tmp"));
        fs::write(&tmp, bytes).with_context(|| format!("writing {}", tmp.display()))?;
        fs::rename(&tmp, &wasm_path).with_context(|| format!("renaming {}", wasm_path.display()))?;
    }
    Ok(PulledComponent { sha256, wasm_path })
}

#[derive(Deserialize)]
struct OciManifest {
    #[serde(default)]
    layers: Vec<OciDescriptor>,
    #[serde(default)]
    manifests: Vec<OciDescriptor>,
}

#[derive(Deserialize)]
struct OciDescriptor {
    #[serde(rename = "mediaType", default)]
    media_type: String,
    digest: String,
    #[serde(default)]
    annotations: Option<serde_json::Value>,
    #[serde(default)]
    platform: Option<OciPlatform>,
}

#[derive(Deserialize)]
struct OciPlatform {
    os: Option<String>,
    architecture: Option<String>,
}

fn pick_wasm_layer(layers: &[OciDescriptor]) -> Option<&OciDescriptor> {
    // 1. Explicit Wasm media type (standard OCI Wasm or Spin component layer).
    if let Some(l) = layers.iter().find(|l| {
        let mt = l.media_type.to_ascii_lowercase();
        mt.contains("wasm") && !mt.contains("config")
    }) {
        return Some(l);
    }
    // 2. Spin / OCI title annotation ending in `.wasm`.
    if let Some(l) = layers.iter().find(|l| {
        l.annotations
            .as_ref()
            .and_then(|a| a.get("org.opencontainers.image.title"))
            .and_then(|v| v.as_str())
            .is_some_and(|t| t.ends_with(".wasm"))
    }) {
        return Some(l);
    }
    // 3. Single octet-stream layer fallback.
    layers.iter().find(|l| l.media_type == "application/octet-stream")
}

/// Splits `ghcr.io/acme/hooks:1.2` or `acme/hooks@sha256:...` into `(registry, repo, reference)`.
pub fn parse_image_ref(image: &str) -> Result<(String, String, String)> {
    let trimmed = image.trim();
    if trimmed.is_empty() {
        bail!("empty image reference");
    }
    let (without_ref, reference) = if let Some((left, digest)) = trimmed.split_once('@') {
        (left, digest.to_string())
    } else if let Some((left, tag)) = trimmed.rsplit_once(':') {
        if !tag.contains('/') {
            (left, tag.to_string())
        } else {
            (trimmed, "latest".to_string())
        }
    } else {
        (trimmed, "latest".to_string())
    };
    let (registry, repo) = match without_ref.split_once('/') {
        Some((first, rest)) if first.contains('.') || first.contains(':') || first == "localhost" => {
            (first.to_string(), rest.to_string())
        }
        Some((user, rest)) => ("docker.io".to_string(), format!("{user}/{rest}")),
        None => ("docker.io".to_string(), format!("library/{without_ref}")),
    };
    Ok((registry, repo, reference))
}

async fn fetch_manifest_or_auth(
    client: &reqwest::Client,
    url: &str,
    accept: &str,
    auth: Option<&RegistryAuth>,
) -> Result<Option<String>> {
    let resp = client.head(url).header(ACCEPT, accept).send().await.context("probing OCI registry")?;
    if resp.status().is_success() {
        return Ok(None);
    }
    if resp.status() != reqwest::StatusCode::UNAUTHORIZED {
        return Ok(None);
    }
    let Some(hdr) = resp.headers().get(WWW_AUTHENTICATE).and_then(|v| v.to_str().ok()) else {
        return Ok(None);
    };
    let Some(bearer_params) = hdr.strip_prefix("Bearer ").or_else(|| hdr.strip_prefix("bearer ")) else {
        return Ok(None);
    };
    let mut realm = None;
    let mut service = None;
    let mut scope = None;
    for part in bearer_params.split(',') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            let v = v.trim_matches('"');
            match k.trim() {
                "realm" => realm = Some(v.to_string()),
                "service" => service = Some(v.to_string()),
                "scope" => scope = Some(v.to_string()),
                _ => {}
            }
        }
    }
    let Some(realm) = realm else { return Ok(None) };
    let realm_url = validate_realm_url(&realm).await?;
    let mut token_req = client.get(realm_url);
    let mut query: Vec<(&str, String)> = Vec::new();
    if let Some(s) = service {
        query.push(("service", s));
    }
    if let Some(sc) = scope {
        query.push(("scope", sc));
    }
    if !query.is_empty() {
        token_req = token_req.query(&query);
    }
    if let Some(creds) = auth {
        if !creds.username.is_empty() {
            let encoded = base64::engine::general_purpose::STANDARD
                .encode(format!("{}:{}", creds.username, creds.password));
            token_req = token_req.header(AUTHORIZATION, format!("Basic {encoded}"));
        }
    }
    let token_resp = token_req.send().await.context("requesting OCI bearer token")?;
    if !token_resp.status().is_success() {
        bail!("OCI token endpoint answered {}", token_resp.status());
    }
    let body: serde_json::Value = token_resp.json().await.context("decoding OCI bearer token")?;
    Ok(body["token"]
        .as_str()
        .or_else(|| body["access_token"].as_str())
        .map(str::to_string))
}

/// Validates an OCI `WWW-Authenticate` `realm` URL before contacting it or sending credentials:
/// requires `https://` and refuses loopback, private, metadata, and host-local IP addresses.
fn parse_https_realm(realm: &str) -> Result<(reqwest::Url, String, u16)> {
    let url = reqwest::Url::parse(realm).with_context(|| format!("invalid OCI auth realm {realm:?}"))?;
    if url.scheme() != "https" {
        bail!("OCI auth realm {realm:?} must use https");
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("OCI auth realm {realm:?} must not embed credentials");
    }
    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("OCI auth realm {realm:?} missing host"))?
        .to_string();
    let port = url.port_or_known_default().unwrap_or(443);
    Ok((url, host, port))
}

async fn validate_realm_url(realm: &str) -> Result<reqwest::Url> {
    let (url, host, port) = parse_https_realm(realm)?;
    let addrs: Vec<_> = tokio::net::lookup_host((host.as_str(), port))
        .await
        .with_context(|| format!("resolving OCI auth realm host {host}:{port}"))?
        .collect();
    if addrs.is_empty() {
        bail!("OCI auth realm host {host} resolved to no addresses");
    }
    for sa in &addrs {
        let ip = sa.ip();
        if crate::outbound::is_disallowed_external_ip(ip) || crate::outbound::is_local_address(ip) {
            bail!("OCI auth realm {realm:?} resolved to disallowed address {ip}");
        }
    }
    Ok(url)
}

async fn authed_get(
    client: &reqwest::Client,
    url: &str,
    accept: Option<&str>,
    bearer: Option<&str>,
    auth: Option<&RegistryAuth>,
    max: usize,
) -> Result<Vec<u8>> {
    let mut req = client.get(url);
    if let Some(a) = accept {
        req = req.header(ACCEPT, a);
    }
    if let Some(tok) = bearer {
        req = req.bearer_auth(tok);
    } else if let Some(creds) = auth {
        if !creds.username.is_empty() {
            let encoded = base64::engine::general_purpose::STANDARD
                .encode(format!("{}:{}", creds.username, creds.password));
            req = req.header(AUTHORIZATION, format!("Basic {encoded}"));
        }
    }
    let resp = req.send().await.with_context(|| format!("fetching {url}"))?;
    if !resp.status().is_success() {
        bail!("registry returned {} for {url}", resp.status());
    }
    let mut resp = resp;
    if resp.content_length().is_some_and(|len| len > max as u64) {
        bail!("{url} is larger than {max} bytes");
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.with_context(|| format!("reading {url}"))? {
        if out.len() + chunk.len() > max {
            bail!("{url} is larger than {max} bytes");
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

mod hex {
    pub fn encode(bytes: impl AsRef<[u8]>) -> String {
        let mut s = String::with_capacity(bytes.as_ref().len() * 2);
        for b in bytes.as_ref() {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gunzip_stops_at_the_limit() {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gz.write_all(&vec![0u8; 1024 * 1024]).unwrap();
        let gz = gz.finish().unwrap();
        assert!(gz.len() < 4096, "a megabyte of zeroes compresses to almost nothing");
        assert_eq!(gunzip_limited(&gz, 1024 * 1024).unwrap().len(), 1024 * 1024);
        assert!(gunzip_limited(&gz, 64 * 1024).is_err());
    }

    #[test]
    fn parses_standard_and_short_image_refs() {
        assert_eq!(
            parse_image_ref("ghcr.io/acme/hooks:1.2").unwrap(),
            ("ghcr.io".into(), "acme/hooks".into(), "1.2".into())
        );
        assert_eq!(
            parse_image_ref("acme/hooks").unwrap(),
            ("docker.io".into(), "acme/hooks".into(), "latest".into())
        );
        assert_eq!(
            parse_image_ref("ghcr.io/acme/hooks@sha256:abcd").unwrap(),
            ("ghcr.io".into(), "acme/hooks".into(), "sha256:abcd".into())
        );
    }

    #[tokio::test]
    async fn pull_wasm_rejects_file_scheme() {
        let tmp = tempfile::tempdir().unwrap();
        let client = reqwest::Client::new();
        let err = pull_wasm(&client, "file:///etc/passwd", None, tmp.path())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("URL scheme"));
    }

    #[test]
    fn parse_https_realm_rejects_http_and_embedded_creds() {
        assert!(parse_https_realm("http://auth.example.com/token").is_err());
        assert!(parse_https_realm("https://user:pass@auth.example.com/token").is_err());
        assert!(parse_https_realm("file:///etc/passwd").is_err());
        assert!(parse_https_realm("https://ghcr.io/token").is_ok());
    }
}
