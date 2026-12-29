//! Fyrtal public certificates.
//!
//! Services inside a project trust the project's own CA (see `fyrtal-pki`). A
//! browser does not, so anything reachable from the internet needs a certificate
//! from a public authority. This crate obtains one from Let's Encrypt, or any
//! other server speaking ACME (RFC 8555), using the HTTP-01 challenge: the
//! authority asks for a file under `/.well-known/acme-challenge/` on port 80 of
//! the hostname, and finding the right content there is the proof of control.
//!
//! The crate speaks the protocol and nothing else. Serving the challenge file is
//! the caller's job, through [`Solver`]; so is creating the certificate key and
//! the signing request, and storing the account.

use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use reqwest::header::{HeaderMap, CONTENT_TYPE, LOCATION, RETRY_AFTER};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::time::Instant;

/// Says who is asking, as RFC 8555 section 6.1 requires. No contact details: the
/// account's contact address, if any, is given to the server at registration.
const USER_AGENT: &str = concat!("fyrtal-acme/", env!("CARGO_PKG_VERSION"));
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// How long one authorization, and one order, may take to settle.
const POLL_DEADLINE: Duration = Duration::from_secs(120);
/// A server answering `Retry-After: 0` must not turn polling into a busy loop.
const POLL_FLOOR: Duration = Duration::from_millis(100);
/// A nonce can go stale for reasons that are nobody's fault (the server
/// restarted, another request used it), so a refusal is retried a few times.
const BAD_NONCE_RETRIES: u32 = 3;
const BAD_NONCE: &str = "urn:ietf:params:acme:error:badNonce";
/// Maximum response body accepted from an ACME server (2 MiB).
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

const PKCS8_LABEL: &str = "PRIVATE KEY";

/// What must be kept to use the same ACME account again. The caller stores it encrypted.
#[derive(Clone, Serialize, Deserialize)]
pub struct Account {
    pub key_pkcs8_pem: String,
    pub url: String,
}

/// Written by hand so the key cannot end up in a log line or an error message
/// by way of `{:?}`.
impl std::fmt::Debug for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Account")
            .field("key_pkcs8_pem", &"<hidden>")
            .field("url", &self.url)
            .finish()
    }
}

/// Which ACME validation method to use for an authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeKind {
    /// Serve the key authorization over HTTP on port 80 (`/.well-known/acme-challenge/<token>`).
    Http01,
    /// Serve `base64url(SHA-256(key_authorization))` as a DNS TXT record at `_acme-challenge.<hostname>`.
    Dns01,
}

impl ChallengeKind {
    fn as_acme(self) -> &'static str {
        match self {
            ChallengeKind::Http01 => "http-01",
            ChallengeKind::Dns01 => "dns-01",
        }
    }
}

/// Computes the DNS-01 TXT record value for `key_authorization` per RFC 8555 section 8.4:
/// `base64url(SHA-256(key_authorization))` with no padding.
pub fn dns01_txt_value(key_authorization: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, key_authorization.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Makes a challenge answer reachable and takes it away again.
pub trait Solver: Send + Sync {
    /// Returns once `http://<hostname>/.well-known/acme-challenge/<token>` answers with `key_authorization`.
    fn present<'a>(
        &'a self,
        hostname: &'a str,
        token: &'a str,
        key_authorization: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;

    /// Called once for every `present`, whether the challenge succeeded or not,
    /// and also when `present` itself failed.
    fn cleanup<'a>(&'a self, token: &'a str) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

    /// Which challenge type this solver prefers for `hostname`. Defaults to [`ChallengeKind::Http01`].
    fn preferred_kind<'a>(
        &'a self,
        _hostname: &'a str,
    ) -> Pin<Box<dyn Future<Output = ChallengeKind> + Send + 'a>> {
        Box::pin(async { ChallengeKind::Http01 })
    }

    /// Presents a DNS-01 TXT value (from [`dns01_txt_value`]) for `_acme-challenge.<hostname>`.
    fn present_dns01<'a>(
        &'a self,
        _hostname: &'a str,
        _txt_value: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async { bail!("dns-01 challenge is not supported by this solver") })
    }

    /// Called once for every `present_dns01`, whether the challenge succeeded or not,
    /// and also when `present_dns01` itself failed.
    fn cleanup_dns01<'a>(
        &'a self,
        _hostname: &'a str,
        _txt_value: &'a str,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async {})
    }
}

/// A connection to one ACME server.
pub struct Client {
    http: reqwest::Client,
    directory_url: String,
    /// The directory does not change while the server runs, so it is fetched once.
    directory: Mutex<Option<Directory>>,
    /// The nonce from the latest response. Every request spends one and every
    /// response brings a new one, so normally none has to be asked for.
    nonce: Mutex<Option<String>>,
}

impl Client {
    /// `extra_root_pem`: an additional CA to trust for the ACME server itself (test servers such as Pebble).
    pub fn new(directory_url: &str, extra_root_pem: Option<&[u8]>) -> Result<Client> {
        check_url(directory_url)?;
        let mut builder = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT);
        if let Some(pem) = extra_root_pem {
            let root = reqwest::Certificate::from_pem(pem)
                .context("reading the extra root certificate for the ACME server")?;
            builder = builder.add_root_certificate(root);
        }
        Ok(Client {
            http: builder.build().context("building the HTTP client")?,
            directory_url: directory_url.to_string(),
            directory: Mutex::new(None),
            nonce: Mutex::new(None),
        })
    }

    /// Creates an account with a fresh ES256 key, agreeing to the terms of service.
    pub async fn register(&self, contact_email: Option<&str>) -> Result<Account> {
        let (key, key_pkcs8_pem) = AccountKey::generate()?;
        let directory = self.directory().await?;
        let mut payload = json!({ "termsOfServiceAgreed": true });
        if let Some(email) = contact_email {
            payload["contact"] = json!([format!("mailto:{email}")]);
        }
        // The server does not know this key yet, so the request carries the
        // public key itself instead of an account URL.
        let signer = Signer {
            key: &key,
            kid: None,
        };
        let reply = self
            .post(
                &signer,
                &directory.new_account,
                &serde_json::to_vec(&payload)?,
                "creating the account",
            )
            .await?;
        let url = reply
            .location
            .context("the ACME server created the account but did not say where it is")?;
        Ok(Account { key_pkcs8_pem, url })
    }

    /// Runs one order to the end and returns the certificate chain as PEM (leaf first).
    /// `csr_der` is a DER PKCS#10 request for exactly `hostnames`.
    ///
    /// The request's subject should have no common name, or one of `hostnames`:
    /// servers count the common name as one more name to certify.
    pub async fn order(
        &self,
        account: &Account,
        hostnames: &[String],
        solver: &dyn Solver,
        csr_der: &[u8],
    ) -> Result<String> {
        if hostnames.is_empty() {
            bail!("an order needs at least one hostname");
        }
        let key = AccountKey::from_pem(&account.key_pkcs8_pem)?;
        let signer = Signer {
            key: &key,
            kid: Some(&account.url),
        };
        let directory = self.directory().await?;

        let identifiers: Vec<Value> = hostnames
            .iter()
            .map(|name| json!({ "type": "dns", "value": name }))
            .collect();
        let reply = self
            .post(
                &signer,
                &directory.new_order,
                &serde_json::to_vec(&json!({ "identifiers": identifiers }))?,
                "creating the order",
            )
            .await?;
        let order: Order = reply.json("the new order")?;
        let order_url = reply
            .location
            .context("the ACME server created the order but did not say where it is")?;

        for authorization_url in &order.authorizations {
            self.authorize(&signer, authorization_url, hostnames, solver)
                .await?;
        }

        // The server may need a moment to notice that every authorization is
        // valid, and it refuses the request before the order says "ready".
        let deadline = Instant::now() + POLL_DEADLINE;
        let order = self.wait_order(&signer, &order_url, true, deadline).await?;
        let order = if order.status == "ready" {
            let payload = json!({ "csr": URL_SAFE_NO_PAD.encode(csr_der) });
            self.post(
                &signer,
                &order.finalize,
                &serde_json::to_vec(&payload)?,
                "sending the certificate request",
            )
            .await?;
            self.wait_order(&signer, &order_url, false, deadline)
                .await?
        } else {
            order
        };

        let certificate_url = order.certificate.context(
            "the order is valid but the ACME server did not say where the certificate is",
        )?;
        let reply = self
            .post(
                &signer,
                &certificate_url,
                b"",
                "downloading the certificate",
            )
            .await?;
        let chain = String::from_utf8(reply.body)
            .ok()
            .filter(|text| text.contains("-----BEGIN CERTIFICATE-----"))
            .context(
                "the ACME server answered the certificate download with something that is not PEM",
            )?;
        Ok(chain)
    }

    /// Proves control of the one hostname an authorization is about.
    async fn authorize(
        &self,
        signer: &Signer<'_>,
        url: &str,
        hostnames: &[String],
        solver: &dyn Solver,
    ) -> Result<()> {
        let authorization: Authorization = self
            .post(signer, url, b"", "reading an authorization")
            .await?
            .json("an authorization")?;
        let hostname = authorization.identifier.value.as_str();
        if !authorization.identifier.kind.is_empty() && authorization.identifier.kind != "dns" {
            bail!(
                "the ACME server returned a non-dns identifier {:?} for {hostname:?}",
                authorization.identifier.kind
            );
        }
        match authorization.status.as_str() {
            // Proven earlier with the same account; the server remembers.
            "valid" => return Ok(()),
            "pending" | "processing" => {}
            other => bail!(
                "the authorization for {hostname:?} is {other:?}{}",
                authorization.failure()
            ),
        }
        // The hostname reaches the solver, so it must be one the caller named.
        // RFC 8555 section 7.1.3: wildcard orders return the base domain with `"wildcard": true`.
        let matches_order = hostnames.iter().any(|h| {
            if authorization.wildcard {
                h.strip_prefix("*.").is_some_and(|base| base.eq_ignore_ascii_case(hostname))
            } else {
                h.eq_ignore_ascii_case(hostname)
            }
        });
        if !matches_order {
            bail!(
                "the ACME server asked to prove control of {hostname:?}, which is not in the order"
            );
        }
        let preferred = if authorization.wildcard {
            ChallengeKind::Dns01
        } else {
            solver.preferred_kind(hostname).await
        };
        let (kind, challenge) = match preferred {
            ChallengeKind::Dns01 => match authorization.challenges.iter().find(|c| c.kind == "dns-01") {
                Some(ch) => (ChallengeKind::Dns01, ch),
                None if !authorization.wildcard => {
                    let ch = authorization
                        .challenges
                        .iter()
                        .find(|c| c.kind == "http-01")
                        .with_context(|| {
                            format!("the ACME server offers neither dns-01 nor http-01 challenge for {hostname:?}")
                        })?;
                    (ChallengeKind::Http01, ch)
                }
                None => bail!("the ACME server offers no dns-01 challenge for wildcard {hostname:?}"),
            },
            ChallengeKind::Http01 => {
                let ch = authorization
                    .challenges
                    .iter()
                    .find(|c| c.kind == "http-01")
                    .with_context(|| {
                        format!("the ACME server offers no http-01 challenge for {hostname:?}")
                    })?;
                (ChallengeKind::Http01, ch)
            }
        };
        if challenge.status == "invalid" {
            bail!(
                "the {} challenge for {hostname:?} is already invalid{}",
                kind.as_acme(),
                authorization.failure()
            );
        }
        check_token(&challenge.token)?;
        let key_authorization = key_authorization(&challenge.token, &signer.key.thumbprint());

        match kind {
            ChallengeKind::Http01 => {
                let result = self
                    .solve(signer, url, hostname, kind, challenge, &key_authorization, solver)
                    .await;
                solver.cleanup(&challenge.token).await;
                result
            }
            ChallengeKind::Dns01 => {
                let txt = dns01_txt_value(&key_authorization);
                let result = self
                    .solve(signer, url, hostname, kind, challenge, &txt, solver)
                    .await;
                solver.cleanup_dns01(hostname, &txt).await;
                result
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn solve(
        &self,
        signer: &Signer<'_>,
        authorization_url: &str,
        hostname: &str,
        kind: ChallengeKind,
        challenge: &Challenge,
        value: &str,
        solver: &dyn Solver,
    ) -> Result<()> {
        match kind {
            ChallengeKind::Http01 => {
                solver
                    .present(hostname, &challenge.token, value)
                    .await
                    .with_context(|| format!("making the challenge answer for {hostname:?} reachable"))?;
            }
            ChallengeKind::Dns01 => {
                solver
                    .present_dns01(hostname, value)
                    .await
                    .with_context(|| format!("making the DNS-01 challenge answer for {hostname:?} reachable"))?;
            }
        }
        // An empty object means "go and look now". A challenge that is already
        // being checked must not be started a second time.
        if challenge.status == "pending" {
            self.post(signer, &challenge.url, b"{}", "starting the challenge")
                .await?;
        }

        let deadline = Instant::now() + POLL_DEADLINE;
        let mut step = 0;
        loop {
            let reply = self
                .post(signer, authorization_url, b"", "reading an authorization")
                .await?;
            let authorization: Authorization = reply.json("an authorization")?;
            match authorization.status.as_str() {
                "valid" => return Ok(()),
                "pending" | "processing" => {
                    if let Some(ch) = authorization.challenges.iter().find(|c| c.kind == kind.as_acme()) {
                        if ch.status == "invalid" {
                            bail!(
                                "the {} challenge for {hostname:?} failed{}",
                                kind.as_acme(),
                                authorization.failure()
                            );
                        }
                    }
                }
                other => bail!(
                    "the authorization for {hostname:?} is {other:?}{}",
                    authorization.failure()
                ),
            }
            let wait = poll_delay(step, reply.retry_after);
            step += 1;
            if Instant::now() + wait > deadline {
                bail!(
                    "the ACME server did not finish checking {hostname:?} within {} s",
                    POLL_DEADLINE.as_secs()
                );
            }
            tokio::time::sleep(wait).await;
        }
    }

    /// Reads the order until it is `valid`, or, with `stop_at_ready`, until it is
    /// ready to receive the certificate request.
    async fn wait_order(
        &self,
        signer: &Signer<'_>,
        url: &str,
        stop_at_ready: bool,
        deadline: Instant,
    ) -> Result<Order> {
        let mut step = 0;
        loop {
            let reply = self.post(signer, url, b"", "reading the order").await?;
            let order: Order = reply.json("the order")?;
            match order.status.as_str() {
                "valid" => return Ok(order),
                "ready" if stop_at_ready => return Ok(order),
                "pending" | "ready" | "processing" => {}
                other => bail!(
                    "the order is {other:?}{}",
                    order
                        .error
                        .as_ref()
                        .map(|problem| format!(" ({problem})"))
                        .unwrap_or_default()
                ),
            }
            let wait = poll_delay(step, reply.retry_after);
            step += 1;
            if Instant::now() + wait > deadline {
                bail!(
                    "the ACME server did not finish the order within {} s (last status {:?})",
                    POLL_DEADLINE.as_secs(),
                    order.status
                );
            }
            tokio::time::sleep(wait).await;
        }
    }

    async fn directory(&self) -> Result<Directory> {
        if let Some(directory) = lock(&self.directory).clone() {
            return Ok(directory);
        }
        let response = self
            .http
            .get(&self.directory_url)
            .send()
            .await
            .with_context(|| format!("fetching the ACME directory {}", self.directory_url))?;
        let status = response.status();
        let body = read_bounded(response, "reading the ACME directory").await?;
        if !status.is_success() {
            bail!(
                "fetching the ACME directory {}: HTTP {}: {}",
                self.directory_url,
                status.as_u16(),
                Problem::parse(&body)
            );
        }
        let directory: Directory = serde_json::from_slice(&body)
            .with_context(|| format!("{} is not an ACME directory", self.directory_url))?;
        *lock(&self.directory) = Some(directory.clone());
        Ok(directory)
    }

    /// A nonce to spend: the one kept from the latest response, or a new one.
    async fn take_nonce(&self) -> Result<String> {
        if let Some(nonce) = lock(&self.nonce).take() {
            return Ok(nonce);
        }
        let directory = self.directory().await?;
        check_url(&directory.new_nonce)?;
        let response = self
            .http
            .head(&directory.new_nonce)
            .send()
            .await
            .context("asking the ACME server for a nonce")?;
        if !response.status().is_success() {
            bail!("asking the ACME server for a nonce: HTTP {}", response.status().as_u16());
        }
        replay_nonce(response.headers())
            .context("the ACME server answered a nonce request without a nonce")
    }

    /// Sends one signed request. An empty `payload` is "POST-as-GET": a read that
    /// is signed like everything else, since ACME has no unauthenticated reads
    /// beyond the directory. `what` names the step in error messages.
    async fn post(
        &self,
        signer: &Signer<'_>,
        url: &str,
        payload: &[u8],
        what: &str,
    ) -> Result<Reply> {
        // The account key signs this request, so it must not go out in the clear
        // because a server response named a plain http URL.
        check_url(url)?;
        let mut refused = 0;
        loop {
            let nonce = self.take_nonce().await?;
            let body = jws(signer, &nonce, url, payload)?;
            let response = self
                .http
                .post(url)
                .header(CONTENT_TYPE, "application/jose+json")
                .body(serde_json::to_vec(&body)?)
                .send()
                .await
                .with_context(|| format!("{what}: sending the request to {url}"))?;
            if let Some(nonce) = replay_nonce(response.headers()) {
                *lock(&self.nonce) = Some(nonce);
            }
            let status = response.status();
            let location = header_text(response.headers(), LOCATION.as_str());
            let retry_after = header_text(response.headers(), RETRY_AFTER.as_str())
                .and_then(|value| value.trim().parse::<u64>().ok())
                .map(Duration::from_secs);
            let body = read_bounded(response, &format!("{what}: reading the answer from {url}")).await?;
            if status.is_success() {
                return Ok(Reply {
                    location,
                    retry_after,
                    body,
                });
            }
            let problem = Problem::parse(&body);
            if problem.kind == BAD_NONCE && refused < BAD_NONCE_RETRIES {
                refused += 1;
                continue;
            }
            bail!("{what}: HTTP {}: {problem}", status.as_u16());
        }
    }
}

/// What a signed request is signed with: the key, and the account URL once the
/// server has given one.
struct Signer<'a> {
    key: &'a AccountKey,
    kid: Option<&'a str>,
}

/// The parts of a response the protocol uses.
struct Reply {
    location: Option<String>,
    retry_after: Option<Duration>,
    body: Vec<u8>,
}

impl Reply {
    fn json<T: DeserializeOwned>(&self, what: &str) -> Result<T> {
        serde_json::from_slice(&self.body)
            .with_context(|| format!("the ACME server sent {what} that cannot be read"))
    }
}

#[derive(Clone, Deserialize)]
struct Directory {
    #[serde(rename = "newNonce")]
    new_nonce: String,
    #[serde(rename = "newAccount")]
    new_account: String,
    #[serde(rename = "newOrder")]
    new_order: String,
}

#[derive(Deserialize)]
struct Order {
    #[serde(default)]
    status: String,
    #[serde(default)]
    authorizations: Vec<String>,
    #[serde(default)]
    finalize: String,
    certificate: Option<String>,
    error: Option<Problem>,
}

#[derive(Deserialize)]
struct Authorization {
    #[serde(default)]
    status: String,
    #[serde(default)]
    identifier: Identifier,
    #[serde(default)]
    wildcard: bool,
    #[serde(default)]
    challenges: Vec<Challenge>,
}

impl Authorization {
    /// Why the server turned the authorization down, ready to append to an
    /// error message. The reason sits on the challenge that was tried.
    fn failure(&self) -> String {
        self.challenges
            .iter()
            .find_map(|challenge| challenge.error.as_ref())
            .map(|problem| format!(" ({problem})"))
            .unwrap_or_default()
    }
}

async fn read_bounded(mut response: reqwest::Response, context: &str) -> Result<Vec<u8>> {
    if response.content_length().is_some_and(|len| len > MAX_RESPONSE_BYTES as u64) {
        bail!("{context}: response exceeds {MAX_RESPONSE_BYTES} bytes");
    }
    let mut out = Vec::new();
    while let Some(chunk) = response.chunk().await.with_context(|| context.to_string())? {
        if out.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            bail!("{context}: response exceeds {MAX_RESPONSE_BYTES} bytes");
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

#[derive(Default, Deserialize)]
struct Identifier {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    value: String,
}

#[derive(Deserialize)]
struct Challenge {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    token: String,
    #[serde(default)]
    status: String,
    error: Option<Problem>,
}

/// An RFC 7807 problem document, the form of every ACME error.
#[derive(Debug, Default, Deserialize)]
struct Problem {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    detail: String,
}

impl Problem {
    /// Never fails: an error answer that is not a problem document (a proxy's
    /// HTML page, say) is still worth showing, shortened.
    fn parse(body: &[u8]) -> Problem {
        serde_json::from_slice(body).unwrap_or_else(|_| Problem {
            kind: String::new(),
            detail: String::from_utf8_lossy(body).chars().take(200).collect(),
        })
    }
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.kind.is_empty(), self.detail.is_empty()) {
            (false, false) => write!(f, "{}: {}", self.kind, self.detail),
            (false, true) => write!(f, "{}", self.kind),
            (true, false) => write!(f, "{}", self.detail),
            (true, true) => write!(f, "no explanation given"),
        }
    }
}

/// The account's ES256 key.
struct AccountKey {
    pair: EcdsaKeyPair,
    rng: SystemRandom,
}

impl AccountKey {
    /// A new key, and its PKCS#8 PEM form for the caller to keep.
    fn generate() -> Result<(AccountKey, String)> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| anyhow!("generating the account key failed"))?;
        let pem = pem_encode(PKCS8_LABEL, pkcs8.as_ref());
        Ok((AccountKey::from_pem(&pem)?, pem))
    }

    /// Errors here say what is wrong with the key but never quote it.
    fn from_pem(pem: &str) -> Result<AccountKey> {
        let der = pem_decode(PKCS8_LABEL, pem)
            .context("the account key is not a PKCS#8 PEM private key")?;
        let rng = SystemRandom::new();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der, &rng)
            .map_err(|_| anyhow!("the account key is not an ECDSA P-256 private key"))?;
        Ok(AccountKey { pair, rng })
    }

    /// The public key's two coordinates, base64url. ring gives the point
    /// uncompressed: one byte 0x04, then 32 bytes of x, then 32 bytes of y.
    fn coordinates(&self) -> (String, String) {
        let point = &self.pair.public_key().as_ref()[1..];
        let (x, y) = point.split_at(point.len() / 2);
        (URL_SAFE_NO_PAD.encode(x), URL_SAFE_NO_PAD.encode(y))
    }

    fn jwk(&self) -> Value {
        let (x, y) = self.coordinates();
        json!({ "crv": "P-256", "kty": "EC", "x": x, "y": y })
    }

    /// RFC 7638: the required members only, in alphabetical order, with no
    /// whitespace. Written out by hand because the exact bytes are what gets
    /// hashed, and a JSON library's member order is a build setting.
    fn thumbprint_input(&self) -> String {
        let (x, y) = self.coordinates();
        format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#)
    }

    fn thumbprint(&self) -> String {
        let digest =
            ring::digest::digest(&ring::digest::SHA256, self.thumbprint_input().as_bytes());
        URL_SAFE_NO_PAD.encode(digest)
    }

    /// A signature as JWS wants it: r and s, 32 bytes each, one after the other.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let signature = self
            .pair
            .sign(&self.rng, message)
            .map_err(|_| anyhow!("signing with the account key failed"))?;
        Ok(signature.as_ref().to_vec())
    }
}

/// What the challenge file must contain: the token, and proof of which account
/// asked, so that one account's file cannot answer another account's challenge.
fn key_authorization(token: &str, thumbprint: &str) -> String {
    format!("{token}.{thumbprint}")
}

/// A signed request body: flattened JWS JSON serialization (RFC 7515 section 7.2.2).
fn jws(signer: &Signer<'_>, nonce: &str, url: &str, payload: &[u8]) -> Result<Value> {
    let mut header = json!({ "alg": "ES256", "nonce": nonce, "url": url });
    match signer.kid {
        Some(kid) => header["kid"] = json!(kid),
        None => header["jwk"] = signer.key.jwk(),
    }
    let protected = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
    let payload = URL_SAFE_NO_PAD.encode(payload);
    let signature = signer
        .key
        .sign(format!("{protected}.{payload}").as_bytes())?;
    Ok(json!({
        "protected": protected,
        "payload": payload,
        "signature": URL_SAFE_NO_PAD.encode(signature),
    }))
}

/// Refuses URLs that would send signed requests unencrypted. Plain http is
/// allowed only towards this machine, which is where test servers run.
fn check_url(url: &str) -> Result<()> {
    let parsed = reqwest::Url::parse(url).with_context(|| format!("{url:?} is not a URL"))?;
    let local = matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    match parsed.scheme() {
        "https" => Ok(()),
        "http" if local => Ok(()),
        _ => bail!("the ACME URL {url:?} must use https"),
    }
}

/// The token becomes part of a URL path, and of a file name in some solvers.
/// RFC 8555 limits it to the base64url alphabet; anything else is refused
/// before it can reach a solver.
fn check_token(token: &str) -> Result<()> {
    let fine = !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !fine {
        bail!("the ACME server sent a challenge token with characters outside base64url");
    }
    Ok(())
}

/// How long to wait before asking again: what the server asks for, otherwise
/// 1 s growing to 5 s.
fn poll_delay(step: u32, retry_after: Option<Duration>) -> Duration {
    match retry_after {
        Some(asked) => asked.max(POLL_FLOOR),
        None => Duration::from_secs(u64::from(step.min(4)) + 1),
    }
}

fn header_text(headers: &HeaderMap, name: &str) -> Option<String> {
    Some(headers.get(name)?.to_str().ok()?.to_string())
}

fn replay_nonce(headers: &HeaderMap) -> Option<String> {
    header_text(headers, "replay-nonce").filter(|nonce| !nonce.is_empty())
}

/// The values behind these locks are replaced whole, so a panic elsewhere
/// cannot leave one half-written; a poisoned lock is still good.
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn pem_encode(label: &str, der: &[u8]) -> String {
    let encoded = STANDARD.encode(der);
    let mut pem = format!("-----BEGIN {label}-----\n");
    let mut rest = encoded.as_str();
    while !rest.is_empty() {
        let (line, tail) = rest.split_at(rest.len().min(64));
        pem.push_str(line);
        pem.push('\n');
        rest = tail;
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem
}

fn pem_decode(label: &str, pem: &str) -> Result<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut lines = pem.lines().map(str::trim).skip_while(|line| *line != begin);
    if lines.next().is_none() {
        bail!("no {begin} line");
    }
    let mut encoded = String::new();
    for line in lines {
        if line == end {
            return STANDARD
                .decode(&encoded)
                .map_err(|_| anyhow!("the text between the PEM lines is not base64"));
        }
        encoded.push_str(line);
    }
    bail!("no {end} line")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::sync::Arc;

    use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_FIXED};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    fn b64(data: impl AsRef<[u8]>) -> String {
        URL_SAFE_NO_PAD.encode(data)
    }

    fn unb64(text: &str) -> Vec<u8> {
        URL_SAFE_NO_PAD.decode(text).unwrap()
    }

    /// Checks a flattened JWS against an uncompressed P-256 public point.
    fn verifies(public_point: &[u8], jws: &Value) -> bool {
        let signed = format!(
            "{}.{}",
            jws["protected"].as_str().unwrap(),
            jws["payload"].as_str().unwrap()
        );
        let signature = unb64(jws["signature"].as_str().unwrap());
        signature.len() == 64
            && UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public_point)
                .verify(signed.as_bytes(), &signature)
                .is_ok()
    }

    #[test]
    fn base64url_has_no_padding_and_the_url_alphabet() {
        // RFC 4648 section 10, without the padding.
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg"),
            ("fo", "Zm8"),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg"),
            ("fooba", "Zm9vYmE"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(b64(plain), encoded);
            assert_eq!(unb64(encoded), plain.as_bytes());
        }
        // Standard base64 would give "+/8=" here.
        assert_eq!(b64([0xfb, 0xff]), "-_8");
        assert_eq!(b64([0xfb, 0xef, 0xbe]), "----");
    }

    #[test]
    fn thumbprint_follows_rfc_7638() {
        let (key, _) = AccountKey::generate().unwrap();
        let point = key.pair.public_key().as_ref().to_vec();
        assert_eq!(point.len(), 65);
        assert_eq!(point[0], 4);
        let x = b64(&point[1..33]);
        let y = b64(&point[33..65]);

        let canonical = key.thumbprint_input();
        assert_eq!(
            canonical,
            [
                "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"",
                &x,
                "\",\"y\":\"",
                &y,
                "\"}"
            ]
            .concat()
        );
        // The same members as the key sent to the server.
        assert_eq!(
            serde_json::from_str::<Value>(&canonical).unwrap(),
            key.jwk()
        );

        let expected = b64(ring::digest::digest(
            &ring::digest::SHA256,
            canonical.as_bytes(),
        ));
        let thumbprint = key.thumbprint();
        assert_eq!(thumbprint, expected);
        assert_eq!(thumbprint.len(), 43);
        assert!(
            check_token(&thumbprint).is_ok(),
            "base64url characters only"
        );
        assert_eq!(thumbprint, key.thumbprint());
    }

    #[test]
    fn jws_verifies_and_carries_the_right_header() {
        let (key, _) = AccountKey::generate().unwrap();
        let point = key.pair.public_key().as_ref().to_vec();

        let new_account = jws(
            &Signer {
                key: &key,
                kid: None,
            },
            "nonce-1",
            "https://acme.example/new-acct",
            br#"{"termsOfServiceAgreed":true}"#,
        )
        .unwrap();
        assert!(verifies(&point, &new_account));
        let header: Value =
            serde_json::from_slice(&unb64(new_account["protected"].as_str().unwrap())).unwrap();
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["nonce"], "nonce-1");
        assert_eq!(header["url"], "https://acme.example/new-acct");
        assert_eq!(header["jwk"], key.jwk());
        assert!(header.get("kid").is_none());
        assert_eq!(
            unb64(new_account["payload"].as_str().unwrap()),
            br#"{"termsOfServiceAgreed":true}"#
        );

        // With an account URL the key itself is left out, and POST-as-GET has
        // an empty payload.
        let read = jws(
            &Signer {
                key: &key,
                kid: Some("https://acme.example/acct/1"),
            },
            "nonce-2",
            "https://acme.example/order/1",
            b"",
        )
        .unwrap();
        assert!(verifies(&point, &read));
        assert_eq!(read["payload"], "");
        let header: Value =
            serde_json::from_slice(&unb64(read["protected"].as_str().unwrap())).unwrap();
        assert_eq!(header["kid"], "https://acme.example/acct/1");
        assert!(header.get("jwk").is_none());

        // A changed payload must not verify.
        let mut forged = read.clone();
        forged["payload"] = json!(b64("{}"));
        assert!(!verifies(&point, &forged));
    }

    #[test]
    fn key_authorization_is_token_dot_thumbprint() {
        let (key, _) = AccountKey::generate().unwrap();
        let value = key_authorization(
            "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA",
            &key.thumbprint(),
        );
        let (token, thumbprint) = value.split_once('.').unwrap();
        assert_eq!(token, "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA");
        assert_eq!(thumbprint, key.thumbprint());
        assert_eq!(value.matches('.').count(), 1);
    }

    #[test]
    fn account_survives_serde_and_signs_the_same_way() {
        let (key, pem) = AccountKey::generate().unwrap();
        let account = Account {
            key_pkcs8_pem: pem,
            url: "https://acme.example/acct/7".into(),
        };
        let stored = serde_json::to_string(&account).unwrap();
        let restored: Account = serde_json::from_str(&stored).unwrap();
        assert_eq!(restored.url, account.url);
        assert_eq!(restored.key_pkcs8_pem, account.key_pkcs8_pem);

        let restored_key = AccountKey::from_pem(&restored.key_pkcs8_pem).unwrap();
        assert_eq!(restored_key.thumbprint(), key.thumbprint());
        // ECDSA signatures differ every time, so "the same way" means: what
        // the restored key signs verifies with the original public key.
        let signed = jws(
            &Signer {
                key: &restored_key,
                kid: Some(&restored.url),
            },
            "n",
            "https://acme.example/x",
            b"{}",
        )
        .unwrap();
        assert!(verifies(key.pair.public_key().as_ref(), &signed));
    }

    #[test]
    fn account_key_stays_out_of_debug_output_and_errors() {
        let (_, pem) = AccountKey::generate().unwrap();
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let account = Account {
            key_pkcs8_pem: pem.clone(),
            url: "u".into(),
        };
        assert!(!format!("{account:?}").contains(&body[..20]));

        // A damaged key is reported without quoting it.
        let damaged = pem.replace(&body[..8], "AAAAAAAA");
        let error = format!("{:#}", AccountKey::from_pem(&damaged).err().unwrap());
        assert!(!error.contains(&body[8..28]), "{error}");
        let error = format!(
            "{:#}",
            AccountKey::from_pem("secret-but-not-pem").err().unwrap()
        );
        assert!(!error.contains("secret-but-not-pem"), "{error}");
    }

    #[test]
    fn pem_round_trip() {
        let der: Vec<u8> = (0..=200).collect();
        let pem = pem_encode("PRIVATE KEY", &der);
        assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
        assert!(pem.ends_with("-----END PRIVATE KEY-----\n"));
        assert!(pem.lines().all(|line| line.len() <= 64));
        assert_eq!(pem_decode("PRIVATE KEY", &pem).unwrap(), der);
        assert_eq!(
            pem_decode("PRIVATE KEY", &pem.replace('\n', "\r\n")).unwrap(),
            der
        );
        assert!(pem_decode("CERTIFICATE", &pem).is_err());
        assert!(pem_decode("PRIVATE KEY", "-----BEGIN PRIVATE KEY-----\nAAAA\n").is_err());
    }

    #[test]
    fn problem_documents() {
        let problem = Problem::parse(
            br#"{"type":"urn:ietf:params:acme:error:rateLimited","detail":"too many certificates","status":429}"#,
        );
        assert_eq!(problem.kind, "urn:ietf:params:acme:error:rateLimited");
        assert_eq!(problem.detail, "too many certificates");
        assert_eq!(
            problem.to_string(),
            "urn:ietf:params:acme:error:rateLimited: too many certificates"
        );

        assert_eq!(Problem::parse(br#"{"type":"urn:x"}"#).to_string(), "urn:x");
        assert_eq!(
            Problem::parse(br#"{"detail":"just this"}"#).to_string(),
            "just this"
        );
        assert_eq!(Problem::parse(b"{}").to_string(), "no explanation given");

        // Not a problem document at all: shown as text, cut short.
        let html = format!("<html>{}</html>", "x".repeat(500));
        let problem = Problem::parse(html.as_bytes());
        assert_eq!(problem.kind, "");
        assert_eq!(problem.detail.chars().count(), 200);
        assert!(problem.detail.starts_with("<html>"));

        // The reason for an invalid authorization sits on its challenge.
        let authorization: Authorization = serde_json::from_value(json!({
            "status": "invalid",
            "identifier": { "type": "dns", "value": "a.example" },
            "challenges": [
                { "type": "dns-01", "url": "u", "token": "t", "status": "pending" },
                { "type": "http-01", "url": "u", "token": "t", "status": "invalid",
                  "error": { "type": "urn:ietf:params:acme:error:connection", "detail": "timeout" } }
            ]
        }))
        .unwrap();
        assert_eq!(
            authorization.failure(),
            " (urn:ietf:params:acme:error:connection: timeout)"
        );
    }

    #[test]
    fn plain_http_only_towards_this_machine() {
        for fine in [
            "https://acme-v02.api.letsencrypt.org/directory",
            "https://localhost:14000/dir",
            "http://localhost:14000/dir",
            "http://127.0.0.1:4001/directory",
            "http://[::1]:4001/directory",
        ] {
            assert!(check_url(fine).is_ok(), "{fine}");
            assert!(Client::new(fine, None).is_ok(), "{fine}");
        }
        for refused in [
            "http://acme-v02.api.letsencrypt.org/directory",
            "http://localhost.example.com/dir",
            "http://127.0.0.2/dir",
            "http://192.168.1.10/dir",
            "http://user@evil.example/?localhost",
            "http://localhost@evil.example/dir",
            "ftp://localhost/dir",
            "localhost:14000/dir",
            "not a url",
        ] {
            assert!(check_url(refused).is_err(), "{refused}");
            assert!(Client::new(refused, None).is_err(), "{refused}");
        }
    }

    #[test]
    fn tokens_outside_base64url_are_refused() {
        assert!(check_token("evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr_oA").is_ok());
        for bad in ["", "../etc/passwd", "a/b", "a.b", "a b", "a%2f", "tok\n"] {
            assert!(check_token(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn polling_grows_to_five_seconds_unless_the_server_says_otherwise() {
        let waits: Vec<u64> = (0..8)
            .map(|step| poll_delay(step, None).as_secs())
            .collect();
        assert_eq!(waits, [1, 2, 3, 4, 5, 5, 5, 5]);
        assert_eq!(
            poll_delay(0, Some(Duration::from_secs(7))),
            Duration::from_secs(7)
        );
        assert_eq!(
            poll_delay(9, Some(Duration::from_secs(2))),
            Duration::from_secs(2)
        );
        assert_eq!(poll_delay(0, Some(Duration::ZERO)), POLL_FLOOR);
    }

    // ---- A small ACME server, enough to walk one order through ----

    type Log = Arc<Mutex<Vec<String>>>;

    #[derive(Clone, Copy, PartialEq)]
    enum Mode {
        /// The authorization becomes valid after the challenge is started.
        Normal,
        /// The authorization is valid from the start.
        AlreadyValid,
        /// The authorization becomes invalid after the challenge is started.
        Invalid,
    }

    const HOSTNAME: &str = "app.example.com";
    const TOKEN: &str = "tok_EN-123";
    const CHAIN: &str = "-----BEGIN CERTIFICATE-----\nbGVhZg==\n-----END CERTIFICATE-----\n\
                         -----BEGIN CERTIFICATE-----\naXNzdWVy\n-----END CERTIFICATE-----\n";

    struct Answer {
        code: u16,
        headers: Vec<(&'static str, String)>,
        body: Vec<u8>,
    }

    fn answer(code: u16, body: Value) -> Answer {
        Answer {
            code,
            headers: Vec::new(),
            body: serde_json::to_vec(&body).unwrap(),
        }
    }

    fn problem(code: u16, kind: &str, detail: &str) -> Answer {
        answer(
            code,
            json!({ "type": format!("urn:ietf:params:acme:error:{kind}"), "detail": detail, "status": code }),
        )
    }

    struct Fake {
        base: String,
        mode: Mode,
        csr: Vec<u8>,
        log: Log,
        counter: u32,
        /// Nonces given out and not yet used.
        nonces: HashSet<String>,
        refused_one_nonce: bool,
        /// The account's public key, as an uncompressed point.
        account_key: Option<Vec<u8>>,
        challenge_started: bool,
        reads_after_start: u32,
        finalized: bool,
        order_reads_after_finalize: u32,
    }

    impl Fake {
        fn note(&self, event: &str) {
            self.log.lock().unwrap().push(event.to_string());
        }

        fn url(&self, path: &str) -> String {
            format!("{}{path}", self.base)
        }

        fn handle(&mut self, method: &str, path: &str, body: &[u8]) -> Answer {
            let mut reply = match (method, path) {
                ("GET", "/dir") => {
                    return answer(
                        200,
                        json!({
                            "newNonce": self.url("/nonce"),
                            "newAccount": self.url("/new-acct"),
                            "newOrder": self.url("/new-order"),
                        }),
                    )
                }
                ("HEAD", "/nonce") => {
                    self.note("new-nonce");
                    Answer {
                        code: 200,
                        headers: Vec::new(),
                        body: Vec::new(),
                    }
                }
                ("POST", _) => self.post(path, body).unwrap_or_else(|refusal| refusal),
                _ => return problem(405, "malformed", "no such thing"),
            };
            self.counter += 1;
            let nonce = format!("nonce-{}", self.counter);
            self.nonces.insert(nonce.clone());
            reply.headers.push(("Replay-Nonce", nonce));
            reply
        }

        fn authorization_valid(&self) -> bool {
            match self.mode {
                Mode::AlreadyValid => true,
                Mode::Normal => self.reads_after_start >= 2,
                Mode::Invalid => false,
            }
        }

        fn order(&self) -> Value {
            let status = if !self.authorization_valid() {
                "pending"
            } else if !self.finalized {
                "ready"
            } else if self.order_reads_after_finalize < 2 {
                "processing"
            } else {
                "valid"
            };
            let mut order = json!({
                "status": status,
                "identifiers": [{ "type": "dns", "value": HOSTNAME }],
                "authorizations": [self.url("/authz/1")],
                "finalize": self.url("/finalize/1"),
            });
            if status == "valid" {
                order["certificate"] = json!(self.url("/cert/1"));
            }
            order
        }

        /// Checks the signed request the way a real server does, then acts on it.
        fn post(&mut self, path: &str, body: &[u8]) -> Result<Answer, Answer> {
            let malformed = |detail: &str| problem(400, "malformed", detail);
            let jws: Value = serde_json::from_slice(body).map_err(|_| malformed("not JSON"))?;
            let text = |name: &str| jws[name].as_str().ok_or_else(|| malformed("not a JWS"));
            let header: Value = URL_SAFE_NO_PAD
                .decode(text("protected")?)
                .ok()
                .and_then(|raw| serde_json::from_slice(&raw).ok())
                .ok_or_else(|| malformed("unreadable protected header"))?;
            if header["alg"] != "ES256" {
                return Err(problem(400, "badSignatureAlgorithm", "ES256 only"));
            }
            if header["url"] != json!(self.url(path)) {
                return Err(problem(
                    403,
                    "unauthorized",
                    "the url header is for another resource",
                ));
            }
            let nonce = header["nonce"].as_str().unwrap_or_default();
            if !self.nonces.remove(nonce) {
                return Err(problem(400, "badNonce", "unknown or used nonce"));
            }
            // Once, a perfectly good nonce is refused, as happens after a
            // server restart.
            if !self.refused_one_nonce {
                self.refused_one_nonce = true;
                self.note("refused-nonce");
                return Err(problem(400, "badNonce", "try again"));
            }

            let key = if path == "/new-acct" {
                if header.get("kid").is_some() {
                    return Err(malformed("newAccount takes jwk, not kid"));
                }
                let jwk = &header["jwk"];
                if jwk["kty"] != "EC" || jwk["crv"] != "P-256" {
                    return Err(problem(400, "badPublicKey", "P-256 only"));
                }
                let mut point = vec![4u8];
                for coordinate in ["x", "y"] {
                    let bytes = jwk[coordinate]
                        .as_str()
                        .and_then(|v| URL_SAFE_NO_PAD.decode(v).ok())
                        .filter(|bytes| bytes.len() == 32)
                        .ok_or_else(|| problem(400, "badPublicKey", "bad coordinate"))?;
                    point.extend(bytes);
                }
                point
            } else {
                if header.get("jwk").is_some() || header["kid"] != json!(self.url("/acct/1")) {
                    return Err(problem(
                        400,
                        "accountDoesNotExist",
                        "kid is not a known account",
                    ));
                }
                self.account_key
                    .clone()
                    .ok_or_else(|| problem(400, "accountDoesNotExist", "no account yet"))?
            };
            if !verifies(&key, &jws) {
                return Err(problem(
                    403,
                    "unauthorized",
                    "the signature does not verify",
                ));
            }
            let payload = URL_SAFE_NO_PAD
                .decode(text("payload")?)
                .map_err(|_| malformed("unreadable payload"))?;
            let read_only = |payload: &[u8]| {
                if payload.is_empty() {
                    Ok(())
                } else {
                    Err(malformed("expected POST-as-GET"))
                }
            };
            let object = |payload: &[u8]| {
                serde_json::from_slice::<Value>(payload)
                    .map_err(|_| malformed("payload is not JSON"))
            };

            match path {
                "/new-acct" => {
                    let request = object(&payload)?;
                    if request["termsOfServiceAgreed"] != true {
                        return Err(problem(403, "userActionRequired", "agree to the terms"));
                    }
                    self.account_key = Some(key);
                    self.note(&format!("new-account {}", request["contact"]));
                    let mut reply = answer(201, json!({ "status": "valid" }));
                    reply.headers.push(("Location", self.url("/acct/1")));
                    Ok(reply)
                }
                "/new-order" => {
                    let request = object(&payload)?;
                    if request["identifiers"] != json!([{ "type": "dns", "value": HOSTNAME }]) {
                        return Err(problem(400, "rejectedIdentifier", "unexpected identifiers"));
                    }
                    self.note("new-order");
                    let mut reply = answer(201, self.order());
                    reply.headers.push(("Location", self.url("/order/1")));
                    Ok(reply)
                }
                "/authz/1" => {
                    read_only(&payload)?;
                    if self.challenge_started {
                        self.reads_after_start += 1;
                    }
                    let (status, challenge_status) = match self.mode {
                        Mode::AlreadyValid => ("valid", "valid"),
                        _ if !self.challenge_started => ("pending", "pending"),
                        Mode::Invalid => ("invalid", "invalid"),
                        // The first look after the start still finds it pending.
                        _ if self.reads_after_start < 2 => ("pending", "processing"),
                        _ => ("valid", "valid"),
                    };
                    self.note(&format!("authorization {status}"));
                    let mut http01 = json!({
                        "type": "http-01", "url": self.url("/chall/1"),
                        "token": TOKEN, "status": challenge_status,
                    });
                    if status == "invalid" {
                        http01["error"] = json!({
                            "type": "urn:ietf:params:acme:error:unauthorized",
                            "detail": "the file had the wrong content",
                        });
                    }
                    let mut reply = answer(
                        200,
                        json!({
                            "status": status,
                            "identifier": { "type": "dns", "value": HOSTNAME },
                            "challenges": [
                                { "type": "dns-01", "url": self.url("/chall/2"),
                                  "token": "other", "status": "pending" },
                                http01,
                            ],
                        }),
                    );
                    reply.headers.push(("Retry-After", "0".into()));
                    Ok(reply)
                }
                "/chall/1" => {
                    if object(&payload)? != json!({}) {
                        return Err(malformed("the challenge is started with {}"));
                    }
                    self.challenge_started = true;
                    self.note("challenge-started");
                    Ok(answer(
                        200,
                        json!({ "type": "http-01", "status": "processing" }),
                    ))
                }
                "/chall/2" => {
                    if object(&payload)? != json!({}) {
                        return Err(malformed("the challenge is started with {}"));
                    }
                    self.challenge_started = true;
                    self.note("dns01-challenge-started");
                    Ok(answer(
                        200,
                        json!({ "type": "dns-01", "status": "processing" }),
                    ))
                }
                "/order/1" => {
                    read_only(&payload)?;
                    if self.finalized {
                        self.order_reads_after_finalize += 1;
                    }
                    let mut reply = answer(200, self.order());
                    self.note(&format!(
                        "order {}",
                        self.order()["status"].as_str().unwrap()
                    ));
                    reply.headers.push(("Retry-After", "0".into()));
                    Ok(reply)
                }
                "/finalize/1" => {
                    if !self.authorization_valid() {
                        return Err(problem(
                            403,
                            "orderNotReady",
                            "authorizations are not valid",
                        ));
                    }
                    let csr = object(&payload)?["csr"]
                        .as_str()
                        .and_then(|v| URL_SAFE_NO_PAD.decode(v).ok());
                    if csr.as_deref() != Some(self.csr.as_slice()) {
                        return Err(problem(400, "badCSR", "not the expected request"));
                    }
                    self.finalized = true;
                    self.note("finalize");
                    Ok(answer(200, self.order()))
                }
                "/cert/1" => {
                    read_only(&payload)?;
                    if self.order()["status"] != "valid" {
                        return Err(problem(404, "malformed", "no certificate yet"));
                    }
                    self.note("certificate");
                    Ok(Answer {
                        code: 200,
                        headers: Vec::new(),
                        body: CHAIN.into(),
                    })
                }
                _ => Err(problem(404, "malformed", "no such resource")),
            }
        }
    }

    /// Reads one HTTP/1.1 request: method, path and body.
    async fn read_request(socket: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
        let mut data = Vec::new();
        let mut chunk = [0u8; 4096];
        let head_end = loop {
            if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                break at + 4;
            }
            let n = socket.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            data.extend_from_slice(&chunk[..n]);
        };
        let head = String::from_utf8_lossy(&data[..head_end]).to_string();
        let mut request_line = head.lines().next()?.split(' ');
        let method = request_line.next()?.to_string();
        let path = request_line.next()?.to_string();
        let length: usize = head
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, value)| value.trim().parse().ok())
            .unwrap_or(0);
        while data.len() < head_end + length {
            let n = socket.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            data.extend_from_slice(&chunk[..n]);
        }
        Some((method, path, data[head_end..head_end + length].to_vec()))
    }

    /// Starts the server on a free local port and returns its directory URL.
    async fn start_fake(mode: Mode, csr: &[u8], log: &Log) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let fake = Arc::new(Mutex::new(Fake {
            base: base.clone(),
            mode,
            csr: csr.to_vec(),
            log: log.clone(),
            counter: 0,
            nonces: HashSet::new(),
            refused_one_nonce: false,
            account_key: None,
            challenge_started: false,
            reads_after_start: 0,
            finalized: false,
            order_reads_after_finalize: 0,
        }));
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let fake = fake.clone();
                tokio::spawn(async move {
                    let Some((method, path, body)) = read_request(&mut socket).await else {
                        return;
                    };
                    let reply = fake.lock().unwrap().handle(&method, &path, &body);
                    let mut out = format!(
                        "HTTP/1.1 {} Fake\r\nConnection: close\r\nContent-Type: {}\r\nContent-Length: {}\r\n",
                        reply.code,
                        if reply.code < 400 { "application/json" } else { "application/problem+json" },
                        reply.body.len()
                    );
                    for (name, value) in &reply.headers {
                        out.push_str(&format!("{name}: {value}\r\n"));
                    }
                    out.push_str("\r\n");
                    let mut bytes = out.into_bytes();
                    if method != "HEAD" {
                        bytes.extend_from_slice(&reply.body);
                    }
                    let _ = socket.write_all(&bytes).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        format!("{base}/dir")
    }

    /// Writes down what it is asked to do, and can be told to fail.
    struct RecordingSolver {
        log: Log,
        presented: Mutex<Vec<(String, String, String)>>,
        fail: bool,
    }

    impl RecordingSolver {
        fn new(log: &Log) -> RecordingSolver {
            RecordingSolver {
                log: log.clone(),
                presented: Mutex::new(Vec::new()),
                fail: false,
            }
        }
    }

    impl Solver for RecordingSolver {
        fn present<'a>(
            &'a self,
            hostname: &'a str,
            token: &'a str,
            key_authorization: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
            Box::pin(async move {
                self.log.lock().unwrap().push("present".into());
                self.presented.lock().unwrap().push((
                    hostname.to_string(),
                    token.to_string(),
                    key_authorization.to_string(),
                ));
                if self.fail {
                    bail!("port 80 is taken");
                }
                Ok(())
            })
        }

        fn cleanup<'a>(&'a self, token: &'a str) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
            Box::pin(async move {
                self.log.lock().unwrap().push(format!("cleanup {token}"));
            })
        }
    }

    fn events(log: &Log) -> Vec<String> {
        log.lock().unwrap().clone()
    }

    #[tokio::test]
    async fn whole_order_against_a_fake_server() {
        let log = Log::default();
        let csr = b"stands in for a DER certificate request".to_vec();
        let client = Client::new(&start_fake(Mode::Normal, &csr, &log).await, None).unwrap();

        let account = client.register(Some("ops@example.com")).await.unwrap();
        assert!(account.url.ends_with("/acct/1"));
        assert!(account
            .key_pkcs8_pem
            .starts_with("-----BEGIN PRIVATE KEY-----"));

        let solver = RecordingSolver::new(&log);
        let chain = client
            .order(&account, &[HOSTNAME.to_string()], &solver, &csr)
            .await
            .unwrap();
        assert_eq!(chain, CHAIN);

        let thumbprint = AccountKey::from_pem(&account.key_pkcs8_pem)
            .unwrap()
            .thumbprint();
        assert_eq!(
            *solver.presented.lock().unwrap(),
            [(
                HOSTNAME.to_string(),
                TOKEN.to_string(),
                format!("{TOKEN}.{thumbprint}")
            )]
        );

        // One nonce is asked for at the start and one after the refusal (the
        // refusal brings a fresh nonce itself, so no second request is needed
        // and none must be made). Everything after reuses Replay-Nonce.
        assert_eq!(
            events(&log),
            [
                "new-nonce",
                "refused-nonce",
                "new-account [\"mailto:ops@example.com\"]",
                "new-order",
                "authorization pending",
                "present",
                "challenge-started",
                "authorization pending",
                "authorization valid",
                "cleanup tok_EN-123",
                "order ready",
                "finalize",
                "order processing",
                "order valid",
                "certificate",
            ]
        );
    }

    #[tokio::test]
    async fn valid_authorization_needs_no_challenge() {
        let log = Log::default();
        let client =
            Client::new(&start_fake(Mode::AlreadyValid, b"csr", &log).await, None).unwrap();
        let account = client.register(None).await.unwrap();
        let solver = RecordingSolver::new(&log);
        let chain = client
            .order(&account, &[HOSTNAME.to_string()], &solver, b"csr")
            .await
            .unwrap();
        assert_eq!(chain, CHAIN);
        let events = events(&log);
        assert!(
            events.contains(&"new-account null".to_string()),
            "{events:?}"
        );
        assert!(
            !events
                .iter()
                .any(|e| e == "present" || e.starts_with("cleanup")),
            "{events:?}"
        );
        assert!(
            !events.contains(&"challenge-started".to_string()),
            "{events:?}"
        );
    }

    #[tokio::test]
    async fn invalid_authorization_reports_the_challenge_error_and_cleans_up() {
        let log = Log::default();
        let client = Client::new(&start_fake(Mode::Invalid, b"csr", &log).await, None).unwrap();
        let account = client.register(None).await.unwrap();
        let solver = RecordingSolver::new(&log);
        let error = client
            .order(&account, &[HOSTNAME.to_string()], &solver, b"csr")
            .await
            .unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains(HOSTNAME), "{message}");
        assert!(message.contains("invalid"), "{message}");
        assert!(
            message.contains("urn:ietf:params:acme:error:unauthorized"),
            "{message}"
        );
        assert!(
            message.contains("the file had the wrong content"),
            "{message}"
        );
        let key_body: String = account.key_pkcs8_pem.lines().nth(1).unwrap().to_string();
        assert!(!message.contains(&key_body), "{message}");

        let events = events(&log);
        assert_eq!(events.last().unwrap(), "cleanup tok_EN-123", "{events:?}");
        assert!(!events.contains(&"finalize".to_string()), "{events:?}");
    }

    #[tokio::test]
    async fn failing_solver_stops_the_order_and_is_still_cleaned_up() {
        let log = Log::default();
        let client = Client::new(&start_fake(Mode::Normal, b"csr", &log).await, None).unwrap();
        let account = client.register(None).await.unwrap();
        let solver = RecordingSolver {
            fail: true,
            ..RecordingSolver::new(&log)
        };
        let error = client
            .order(&account, &[HOSTNAME.to_string()], &solver, b"csr")
            .await
            .unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("port 80 is taken"), "{message}");
        let events = events(&log);
        assert_eq!(events.last().unwrap(), "cleanup tok_EN-123", "{events:?}");
        assert!(
            !events.contains(&"challenge-started".to_string()),
            "{events:?}"
        );
    }

    #[tokio::test]
    async fn server_errors_carry_type_and_detail() {
        let log = Log::default();
        let client =
            Client::new(&start_fake(Mode::AlreadyValid, b"csr", &log).await, None).unwrap();
        let account = client.register(None).await.unwrap();
        let solver = RecordingSolver::new(&log);
        // The fake server only issues for one hostname.
        let error = client
            .order(
                &account,
                &["other.example.com".to_string()],
                &solver,
                b"csr",
            )
            .await
            .unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("creating the order"), "{message}");
        assert!(message.contains("HTTP 400"), "{message}");
        assert!(
            message.contains("urn:ietf:params:acme:error:rejectedIdentifier"),
            "{message}"
        );
        assert!(message.contains("unexpected identifiers"), "{message}");

        // The wrong certificate request is refused at the last step.
        let error = client
            .order(&account, &[HOSTNAME.to_string()], &solver, b"another csr")
            .await
            .unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("urn:ietf:params:acme:error:badCSR"),
            "{message}"
        );
    }

    #[test]
    fn dns01_txt_value_matches_rfc8555_sha256_base64url() {
        let txt = dns01_txt_value("evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA.nP1L4x_v9J");
        let expected = URL_SAFE_NO_PAD.encode(ring::digest::digest(
            &ring::digest::SHA256,
            b"evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA.nP1L4x_v9J",
        ));
        assert_eq!(txt, expected);
        assert_eq!(txt.len(), 43);
        assert!(!txt.contains('='));
    }

    struct DnsRecordingSolver {
        log: Log,
        presented: Mutex<Vec<(String, String)>>,
    }

    impl Solver for DnsRecordingSolver {
        fn present<'a>(
            &'a self,
            _hostname: &'a str,
            _token: &'a str,
            _key_authorization: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
            Box::pin(async { bail!("should not use http-01") })
        }

        fn cleanup<'a>(&'a self, _token: &'a str) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
            Box::pin(async {})
        }

        fn preferred_kind<'a>(
            &'a self,
            _hostname: &'a str,
        ) -> Pin<Box<dyn Future<Output = ChallengeKind> + Send + 'a>> {
            Box::pin(async { ChallengeKind::Dns01 })
        }

        fn present_dns01<'a>(
            &'a self,
            hostname: &'a str,
            txt_value: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
            Box::pin(async move {
                self.log.lock().unwrap().push(format!("present-dns01 {hostname}"));
                self.presented.lock().unwrap().push((hostname.to_string(), txt_value.to_string()));
                Ok(())
            })
        }

        fn cleanup_dns01<'a>(
            &'a self,
            hostname: &'a str,
            _txt_value: &'a str,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
            Box::pin(async move {
                self.log.lock().unwrap().push(format!("cleanup-dns01 {hostname}"));
            })
        }
    }

    #[tokio::test]
    async fn dns01_order_against_fake_server() {
        let log = Log::default();
        let csr = b"dns01 csr".to_vec();
        let client = Client::new(&start_fake(Mode::Normal, &csr, &log).await, None).unwrap();
        let account = client.register(None).await.unwrap();
        let solver = DnsRecordingSolver {
            log: log.clone(),
            presented: Mutex::new(Vec::new()),
        };
        let chain = client
            .order(&account, &[HOSTNAME.to_string()], &solver, &csr)
            .await
            .unwrap();
        assert_eq!(chain, CHAIN);
        let thumbprint = AccountKey::from_pem(&account.key_pkcs8_pem).unwrap().thumbprint();
        let expected_txt = dns01_txt_value(&format!("other.{thumbprint}"));
        assert_eq!(*solver.presented.lock().unwrap(), [(HOSTNAME.to_string(), expected_txt)]);
        let ev = events(&log);
        assert!(ev.contains(&format!("present-dns01 {HOSTNAME}")), "{ev:?}");
        assert!(ev.contains(&"dns01-challenge-started".to_string()), "{ev:?}");
        assert!(ev.contains(&format!("cleanup-dns01 {HOSTNAME}")), "{ev:?}");
    }

    // ---- Against Pebble, the Let's Encrypt test server. See README.md. ----

    struct NoSolver;

    impl Solver for NoSolver {
        fn present<'a>(
            &'a self,
            _hostname: &'a str,
            _token: &'a str,
            _key_authorization: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }

        fn cleanup<'a>(&'a self, _token: &'a str) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
            Box::pin(async {})
        }
    }

    #[tokio::test]
    #[ignore = "needs a running Pebble; see README.md"]
    async fn pebble_issues_a_certificate() {
        let directory = std::env::var("FYRTAL_ACME_TEST_DIRECTORY")
            .expect("FYRTAL_ACME_TEST_DIRECTORY must be set");
        let root_path =
            std::env::var("FYRTAL_ACME_TEST_ROOT").expect("FYRTAL_ACME_TEST_ROOT must be set");
        let root = std::fs::read(&root_path).unwrap();
        let client = Client::new(&directory, Some(&root)).unwrap();

        let account = client
            .register(Some("fyrtal-test@example.com"))
            .await
            .unwrap();
        println!("account: {}", account.url);

        let hostnames = vec!["test.example.com".to_string()];
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(hostnames.clone()).unwrap();
        // No common name: the server would count it as a name to certify.
        params.distinguished_name = rcgen::DistinguishedName::new();
        let csr = params.serialize_request(&key).unwrap();

        let chain = client
            .order(&account, &hostnames, &NoSolver, csr.der())
            .await
            .unwrap();
        let certificates = chain.matches("-----BEGIN CERTIFICATE-----").count();
        println!("chain: {certificates} certificates, {} bytes", chain.len());
        assert!(chain.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(certificates >= 2, "leaf and at least one issuer");

        // The same account works for a second order, which also exercises
        // authorizations the server may already consider valid.
        let again = client
            .order(&account, &hostnames, &NoSolver, csr.der())
            .await
            .unwrap();
        assert!(again.starts_with("-----BEGIN CERTIFICATE-----"));
        assert_ne!(again, chain);
    }
}
