//! Just enough S3 for backups: put (whole or in parts), get, list, delete, with
//! AWS Signature Version 4. It speaks to AWS S3, Cloudflare R2, Hetzner, Backblaze
//! B2, Scaleway, Garage and MinIO alike.
//!
//! Configured from the variables a pod that uses one bucket gets:
//! `AWS_ENDPOINT_URL_S3`, `AWS_REGION`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
//! `S3_BUCKET` and `AWS_S3_FORCE_PATH_STYLE`.

use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use ring::hmac;
use sha2::{Digest, Sha256};

/// Objects larger than this go up in parts of this size: up to 10 000 parts, so 160 GB.
pub const PART: usize = 16 * 1024 * 1024;
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const ATTEMPTS: u32 = 4;

pub struct S3 {
    scheme: String,
    host: String,
    region: String,
    access_key: String,
    secret_key: String,
    bucket: String,
    path_style: bool,
    http: reqwest::Client,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Object {
    pub key: String,
    pub last_modified: i64,
    pub size: u64,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hmac_sha256(key: &[u8], data: &str) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data.as_bytes()).as_ref().to_vec()
}

/// Percent-encodes as SigV4 wants: everything but `A-Za-z0-9-._~`, and `/` too unless it separates a path.
pub fn uri_encode(text: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') || (keep_slash && b == b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The `Authorization` header for a request. `headers` are the signed ones, by lower-case name.
#[allow(clippy::too_many_arguments)]
pub fn authorization(
    access_key: &str,
    secret_key: &str,
    region: &str,
    method: &str,
    path: &str,
    query: &[(String, String)],
    headers: &[(String, String)],
    payload_hash: &str,
    amz_date: &str,
) -> String {
    let mut q: Vec<(String, String)> = query.iter().map(|(k, v)| (uri_encode(k, false), uri_encode(v, false))).collect();
    q.sort();
    let canonical_query = q.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&");
    let mut h: Vec<(String, String)> = headers.iter().map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_string())).collect();
    h.sort();
    let canonical_headers: String = h.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_headers = h.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(";");
    let canonical = format!("{method}\n{path}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let date = &amz_date[..8];
    let scope = format!("{date}/{region}/s3/aws4_request");
    let to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}", sha256_hex(canonical.as_bytes()));
    let k_date = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date);
    let k_region = hmac_sha256(&k_date, region);
    let k_service = hmac_sha256(&k_region, "s3");
    let k_signing = hmac_sha256(&k_service, "aws4_request");
    let signature = hex(&hmac_sha256(&k_signing, &to_sign));
    format!("AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}")
}

/// The text of the first `<tag>` in `xml`, with the five standard entities undone.
pub fn tag(xml: &str, name: &str) -> Option<String> {
    let open = format!("<{name}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&format!("</{name}>"))? + start;
    Some(unescape(&xml[start..end]))
}

fn unescape(text: &str) -> String {
    text.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

/// The objects in one page of a ListObjectsV2 answer, and the token for the next page.
pub fn parse_list(xml: &str) -> (Vec<Object>, Option<String>) {
    let mut objects = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<Contents>") {
        let Some(end) = rest[start..].find("</Contents>") else { break };
        let block = &rest[start..start + end];
        if let Some(key) = tag(block, "Key") {
            objects.push(Object {
                key,
                last_modified: tag(block, "LastModified").and_then(|t| crate::time::parse(&t)).unwrap_or(0),
                size: tag(block, "Size").and_then(|s| s.parse().ok()).unwrap_or(0),
            });
        }
        rest = &rest[start + end..];
    }
    let next = (tag(xml, "IsTruncated").as_deref() == Some("true")).then(|| tag(xml, "NextContinuationToken")).flatten();
    (objects, next)
}

fn env(name: &str) -> Result<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty()).with_context(|| format!("{name} is not set; the database's backup names a bucket"))
}

/// The HTTP client, trusting also the authority in `AWS_CA_BUNDLE` if there is one:
/// an S3 on premises behind a private CA, as the AWS SDKs do with the same variable.
fn client() -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder().connect_timeout(Duration::from_secs(15));
    if let Some(path) = std::env::var("AWS_CA_BUNDLE").ok().filter(|p| !p.is_empty()) {
        let pem = std::fs::read(&path).with_context(|| format!("reading AWS_CA_BUNDLE {path}"))?;
        let certs = reqwest::Certificate::from_pem_bundle(&pem).with_context(|| format!("{path} holds no certificate"))?;
        if certs.is_empty() {
            bail!("{path} holds no certificate");
        }
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }
    Ok(builder.build()?)
}

impl S3 {
    pub fn from_env() -> Result<Self> {
        let endpoint = env("AWS_ENDPOINT_URL_S3")?;
        let (scheme, rest) = endpoint.split_once("://").ok_or_else(|| anyhow!("AWS_ENDPOINT_URL_S3 {endpoint:?} has no scheme"))?;
        let host = rest.split('/').next().unwrap_or_default().to_string();
        if !matches!(scheme, "http" | "https") || host.is_empty() {
            bail!("AWS_ENDPOINT_URL_S3 {endpoint:?} is not an http(s) address");
        }
        Ok(Self {
            scheme: scheme.to_string(),
            host,
            region: std::env::var("AWS_REGION").ok().filter(|r| !r.is_empty()).unwrap_or_else(|| "auto".into()),
            access_key: env("AWS_ACCESS_KEY_ID")?,
            secret_key: env("AWS_SECRET_ACCESS_KEY")?,
            bucket: env("S3_BUCKET")?,
            path_style: std::env::var("AWS_S3_FORCE_PATH_STYLE").is_ok_and(|v| v == "true" || v == "1"),
            http: client()?,
        })
    }

    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    /// Host and path of an object, as signed and as requested.
    fn locate(&self, key: &str) -> (String, String) {
        let key = uri_encode(key.trim_start_matches('/'), true);
        if self.path_style {
            (self.host.clone(), format!("/{}/{key}", uri_encode(&self.bucket, false)))
        } else {
            (format!("{}.{}", self.bucket, self.host), format!("/{key}"))
        }
    }

    async fn send(&self, method: &str, key: &str, query: &[(&str, &str)], body: Vec<u8>) -> Result<reqwest::Response> {
        let (host, path) = self.locate(key);
        let query: Vec<(String, String)> = query.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let payload_hash = if body.is_empty() { EMPTY_SHA256.to_string() } else { sha256_hex(&body) };
        let mut last_error = anyhow!("not sent");
        for attempt in 0..ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(500 << attempt)).await;
            }
            let amz_date = crate::time::compact(crate::time::now());
            let headers = vec![
                ("host".to_string(), host.clone()),
                ("x-amz-content-sha256".to_string(), payload_hash.clone()),
                ("x-amz-date".to_string(), amz_date.clone()),
            ];
            let auth = authorization(&self.access_key, &self.secret_key, &self.region, method, &path, &query, &headers, &payload_hash, &amz_date);
            let mut url = format!("{}://{host}{path}", self.scheme);
            if !query.is_empty() {
                let q: Vec<String> = query.iter().map(|(k, v)| if v.is_empty() && k == "uploads" { k.clone() } else { format!("{}={}", uri_encode(k, false), uri_encode(v, false)) }).collect();
                url = format!("{url}?{}", q.join("&"));
            }
            let request = self
                .http
                .request(method.parse().map_err(|_| anyhow!("bad method"))?, &url)
                .header("x-amz-content-sha256", &payload_hash)
                .header("x-amz-date", &amz_date)
                .header("authorization", auth)
                .body(body.clone());
            match request.send().await {
                Ok(r) if r.status().is_server_error() || r.status().as_u16() == 429 => last_error = anyhow!("the bucket answered {}", r.status()),
                Ok(r) => return Ok(r),
                Err(e) => last_error = anyhow!("cannot reach the bucket: {e}"),
            }
        }
        Err(last_error)
    }

    async fn ok(&self, method: &str, key: &str, query: &[(&str, &str)], body: Vec<u8>) -> Result<reqwest::Response> {
        let r = self.send(method, key, query, body).await?;
        if r.status().is_success() {
            return Ok(r);
        }
        let status = r.status();
        let text = r.text().await.unwrap_or_default();
        let why = tag(&text, "Message").or_else(|| tag(&text, "Code")).unwrap_or_default();
        bail!("{method} {key}: the bucket answered {status} {why}")
    }

    pub async fn put(&self, key: &str, body: Vec<u8>) -> Result<()> {
        self.ok("PUT", key, &[], body).await.map(|_| ())
    }

    /// The object's body to read from, or `None` when there is no such object.
    pub async fn get(&self, key: &str) -> Result<Option<reqwest::Response>> {
        let r = self.send("GET", key, &[], Vec::new()).await?;
        if r.status().as_u16() == 404 {
            return Ok(None);
        }
        if !r.status().is_success() {
            let status = r.status();
            let text = r.text().await.unwrap_or_default();
            bail!("GET {key}: the bucket answered {status} {}", tag(&text, "Message").unwrap_or_default());
        }
        Ok(Some(r))
    }

    pub async fn delete(&self, key: &str) -> Result<()> {
        self.ok("DELETE", key, &[], Vec::new()).await.map(|_| ())
    }

    /// Every object under `prefix`, in the order the bucket gives: by key.
    pub async fn list(&self, prefix: &str) -> Result<Vec<Object>> {
        let mut all = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut query = vec![("list-type", "2"), ("prefix", prefix)];
            if let Some(t) = &token {
                query.push(("continuation-token", t.as_str()));
            }
            let text = self.ok("GET", "", &query, Vec::new()).await?.text().await?;
            let (objects, next) = parse_list(&text);
            all.extend(objects);
            match next {
                Some(next) => token = Some(next),
                None => return Ok(all),
            }
        }
    }

    async fn start_parts(&self, key: &str) -> Result<String> {
        let text = self.ok("POST", key, &[("uploads", "")], Vec::new()).await?.text().await?;
        tag(&text, "UploadId").ok_or_else(|| anyhow!("the bucket gave no upload id"))
    }

    async fn put_part(&self, key: &str, upload: &str, number: u32, body: Vec<u8>) -> Result<String> {
        let n = number.to_string();
        let r = self.ok("PUT", key, &[("partNumber", &n), ("uploadId", upload)], body).await?;
        r.headers().get("etag").and_then(|e| e.to_str().ok()).map(str::to_string).ok_or_else(|| anyhow!("the bucket gave no ETag for part {number}"))
    }

    async fn finish_parts(&self, key: &str, upload: &str, parts: &[(u32, String)]) -> Result<()> {
        let mut xml = String::from("<CompleteMultipartUpload>");
        for (n, etag) in parts {
            xml.push_str(&format!("<Part><PartNumber>{n}</PartNumber><ETag>{etag}</ETag></Part>"));
        }
        xml.push_str("</CompleteMultipartUpload>");
        let text = self.ok("POST", key, &[("uploadId", upload)], xml.into_bytes()).await?.text().await?;
        // Some stores answer 200 with an error in the body.
        if text.contains("<Error>") {
            bail!("the bucket refused to put {key} together: {}", tag(&text, "Message").unwrap_or_default());
        }
        Ok(())
    }

    async fn abort_parts(&self, key: &str, upload: &str) {
        let _ = self.ok("DELETE", key, &[("uploadId", upload)], Vec::new()).await;
    }
}

/// Writes one object of unknown length: whole if it is small, in parts otherwise.
pub struct Upload<'a> {
    s3: &'a S3,
    key: String,
    buffer: Vec<u8>,
    upload: Option<String>,
    parts: Vec<(u32, String)>,
    pub written: u64,
}

impl<'a> Upload<'a> {
    pub fn new(s3: &'a S3, key: &str) -> Self {
        Self { s3, key: key.to_string(), buffer: Vec::new(), upload: None, parts: Vec::new(), written: 0 }
    }

    pub async fn write(&mut self, bytes: &[u8]) -> Result<()> {
        self.buffer.extend_from_slice(bytes);
        self.written += bytes.len() as u64;
        while self.buffer.len() >= PART {
            let rest = self.buffer.split_off(PART);
            let part = std::mem::replace(&mut self.buffer, rest);
            let upload = match &self.upload {
                Some(u) => u.clone(),
                None => {
                    let u = self.s3.start_parts(&self.key).await?;
                    self.upload = Some(u.clone());
                    u
                }
            };
            let number = self.parts.len() as u32 + 1;
            match self.s3.put_part(&self.key, &upload, number, part).await {
                Ok(etag) => self.parts.push((number, etag)),
                Err(e) => {
                    self.s3.abort_parts(&self.key, &upload).await;
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    pub async fn finish(mut self) -> Result<u64> {
        let Some(upload) = self.upload.clone() else {
            self.s3.put(&self.key, std::mem::take(&mut self.buffer)).await?;
            return Ok(self.written);
        };
        let done: Result<()> = async {
            if !self.buffer.is_empty() || self.parts.is_empty() {
                let number = self.parts.len() as u32 + 1;
                let etag = self.s3.put_part(&self.key, &upload, number, std::mem::take(&mut self.buffer)).await?;
                self.parts.push((number, etag));
            }
            self.s3.finish_parts(&self.key, &upload, &self.parts).await
        }
        .await;
        if done.is_err() {
            self.s3.abort_parts(&self.key, &upload).await;
        }
        done.map(|_| self.written)
    }

    /// Gives the object up: nothing of it stays in the bucket.
    pub async fn abort(self) {
        if let Some(upload) = &self.upload {
            self.s3.abort_parts(&self.key, upload).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_as_aws_documents_it() {
        // The example "GET Object" request from the AWS Signature Version 4 documentation for S3.
        let headers = vec![
            ("host".to_string(), "examplebucket.s3.amazonaws.com".to_string()),
            ("range".to_string(), "bytes=0-9".to_string()),
            ("x-amz-content-sha256".to_string(), EMPTY_SHA256.to_string()),
            ("x-amz-date".to_string(), "20130524T000000Z".to_string()),
        ];
        let auth = authorization(
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "us-east-1",
            "GET",
            "/test.txt",
            &[],
            &headers,
            EMPTY_SHA256,
            "20130524T000000Z",
        );
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
             SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, \
             Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
    }

    #[test]
    fn keys_are_encoded_but_keep_their_slashes() {
        assert_eq!(uri_encode("shop/main/dumps/a b+c.enc", true), "shop/main/dumps/a%20b%2Bc.enc");
        assert_eq!(uri_encode("shop/main/", false), "shop%2Fmain%2F");
    }

    #[test]
    fn a_listing_is_read_with_its_continuation() {
        let xml = r#"<?xml version="1.0"?><ListBucketResult><IsTruncated>true</IsTruncated>
            <Contents><Key>shop/main/dumps/20261128T020000Z.pgdump.enc</Key><LastModified>2026-11-28T02:00:05.000Z</LastModified><Size>1234</Size></Contents>
            <Contents><Key>shop/main/a&amp;b</Key><LastModified>2026-11-28T03:00:00Z</LastModified><Size>5</Size></Contents>
            <NextContinuationToken>abc==</NextContinuationToken></ListBucketResult>"#;
        let (objects, next) = parse_list(xml);
        assert_eq!(objects.len(), 2);
        assert_eq!(objects[0].size, 1234);
        assert_eq!(objects[0].last_modified, crate::time::parse("2026-11-28T02:00:05Z").unwrap());
        assert_eq!(objects[1].key, "shop/main/a&b");
        assert_eq!(next.as_deref(), Some("abc=="));
        assert_eq!(parse_list("<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>"), (vec![], None));
    }
}
