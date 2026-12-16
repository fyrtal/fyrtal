//! Direct PostgreSQL & Redis WIT host bindings over Fyrtal project mTLS (`:7443`).
//!
//! Functions declare database dependencies in `uses:` (e.g. `uses: [main, cache]`).
//! Guests import `fyrtal:data/postgres@0.1.0` or `fyrtal:data/redis@0.1.0` and pass
//! only the logical binding name; the host dials the database's mTLS mesh address
//! using the function's project certificate and authenticates with the derived
//! database password without exposing raw credentials to guest memory.

use std::collections::{BTreeMap, HashMap};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use fyrtal_spec::func::DatabaseBinding;
use md5::{Digest as _, Md5};
use ring::hmac;
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use sha2::Sha256;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use wasmtime::component::Linker;

wasmtime::component::bindgen!({
    path: "wit",
    world: "data-host",
    imports: { default: async },
});

pub use fyrtal::data::postgres::{Host as PostgresHost, QueryResult};
pub use fyrtal::data::redis::{Host as RedisHost, Value as RedisValue};
pub use fyrtal::data::sqlite::{Host as SqliteHost, QueryResult as SqliteQueryResult};

const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// Largest whole result of one query or command: every row, or every element of a reply.
const MAX_RESULT_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_DB_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct ResolvedDbTarget {
    engine: String,
    identity: String,
    endpoints: Vec<String>,
    user: String,
    database: String,
    password: String,
}

/// Host-side resolved database bindings for one loaded function.
#[derive(Clone, Default)]
pub struct DataBindings {
    targets: Arc<HashMap<String, ResolvedDbTarget>>,
    mesh_tls: Option<Arc<ClientConfig>>,
    timeout: Duration,
}

impl DataBindings {
    pub fn new(
        bindings: &[DatabaseBinding],
        endpoints: &HashMap<String, Vec<String>>,
        secrets: &BTreeMap<String, String>,
        mesh_tls: Option<Arc<ClientConfig>>,
        timeout_ms: u64,
    ) -> Self {
        let mut targets = HashMap::new();
        for b in bindings {
            let addrs = endpoints.get(&b.name).cloned().unwrap_or_default();
            let password = secrets.get(&b.password_secret).cloned().unwrap_or_default();
            targets.insert(
                b.name.clone(),
                ResolvedDbTarget {
                    engine: b.engine.clone(),
                    identity: b.identity.clone(),
                    endpoints: addrs,
                    user: b.user.clone(),
                    database: b.database.clone(),
                    password,
                },
            );
        }
        let timeout = Duration::from_millis(timeout_ms.clamp(250, 30_000)).min(DEFAULT_DB_TIMEOUT.max(Duration::from_millis(timeout_ms)));
        Self {
            targets: Arc::new(targets),
            mesh_tls,
            timeout,
        }
    }

    /// Registers `fyrtal:data/postgres`, `fyrtal:data/redis`, and `fyrtal:data/sqlite` into a Wasmtime `Linker`.
    pub fn add_to_linker<T: PostgresHost + RedisHost + SqliteHost + Send + 'static>(
        linker: &mut Linker<T>,
    ) -> Result<()> {
        fyrtal::data::postgres::add_to_linker::<T, wasmtime::component::HasSelf<T>>(linker, |s| s)
            .map_err(|e| anyhow!("{e:#}"))?;
        fyrtal::data::redis::add_to_linker::<T, wasmtime::component::HasSelf<T>>(linker, |s| s)
            .map_err(|e| anyhow!("{e:#}"))?;
        fyrtal::data::sqlite::add_to_linker::<T, wasmtime::component::HasSelf<T>>(linker, |s| s)
            .map_err(|e| anyhow!("{e:#}"))?;
        Ok(())
    }

    async fn dial_mtls(&self, binding: &str, expected_engine: &str) -> Result<(tokio_rustls::client::TlsStream<TcpStream>, &ResolvedDbTarget)> {
        let target = self
            .targets
            .get(binding)
            .ok_or_else(|| anyhow!("database binding {binding:?} is not declared in uses"))?;
        if target.engine != expected_engine {
            bail!(
                "database binding {binding:?} is engine {:?}, not {:?}",
                target.engine,
                expected_engine
            );
        }
        let addr = target
            .endpoints
            .first()
            .ok_or_else(|| anyhow!("database {binding:?} has no healthy endpoints"))?;
        let tls_cfg = self
            .mesh_tls
            .as_ref()
            .ok_or_else(|| anyhow!("project mTLS certificate not loaded for function"))?;

        let stream = TcpStream::connect(addr)
            .await
            .with_context(|| format!("connecting to database {binding} ({addr})"))?;
        let sni = ServerName::try_from(target.identity.clone())
            .map_err(|_| anyhow!("invalid mTLS identity {:?}", target.identity))?;
        let tls = TlsConnector::from(Arc::clone(tls_cfg))
            .connect(sni, stream)
            .await
            .with_context(|| format!("mTLS handshake with database {binding}"))?;
        Ok((tls, target))
    }

    pub async fn pg_query(
        &self,
        binding: &str,
        sql: &str,
        params: &[Option<String>],
    ) -> Result<QueryResult> {
        tokio::time::timeout(self.timeout, async {
            let (mut stream, target) = self.dial_mtls(binding, "postgres").await?;
            pg_startup(&mut stream, &target.user, &target.database, &target.password).await?;
            let res = pg_extended_query(&mut stream, sql, params).await;
            let _ = pg_terminate(&mut stream).await;
            res
        })
        .await
        .map_err(|_| anyhow!("postgres query on {binding:?} timed out"))?
    }

    pub async fn redis_execute(
        &self,
        binding: &str,
        command: &str,
        args: &[Vec<u8>],
    ) -> Result<RedisValue> {
        tokio::time::timeout(self.timeout, async {
            let (stream, target) = self.dial_mtls(binding, "redis").await?;
            let mut reader = BufReader::new(stream);
            let mut budget = MAX_RESULT_BYTES;
            if !target.password.is_empty() {
                redis_write_cmd(&mut reader, b"AUTH", &[target.password.as_bytes()]).await?;
                match redis_read_value(&mut reader, &mut budget).await? {
                    RedisValue::Ok(_) => {}
                    other => bail!("redis AUTH unexpected reply: {other:?}"),
                }
            }
            let arg_slices: Vec<&[u8]> = args.iter().map(Vec::as_slice).collect();
            redis_write_cmd(&mut reader, command.as_bytes(), &arg_slices).await?;
            redis_read_value(&mut reader, &mut budget).await
        })
        .await
        .map_err(|_| anyhow!("redis command on {binding:?} timed out"))?
    }
}

// ---------- PostgreSQL v3.0 wire protocol ----------

async fn pg_write_msg<W: AsyncWrite + Unpin>(w: &mut W, tag: u8, payload: &[u8]) -> Result<()> {
    let len = (payload.len() + 4) as i32;
    let mut buf = Vec::with_capacity(5 + payload.len());
    buf.push(tag);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(payload);
    w.write_all(&buf).await?;
    w.flush().await?;
    Ok(())
}

async fn pg_read_msg<R: AsyncRead + Unpin>(r: &mut R) -> Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    r.read_exact(&mut hdr).await.context("reading postgres message header")?;
    let tag = hdr[0];
    let len = i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
    if len < 4 || (len as usize) > MAX_RESPONSE_BYTES {
        bail!("invalid postgres message length {len}");
    }
    let mut body = vec![0u8; (len as usize) - 4];
    r.read_exact(&mut body).await.context("reading postgres message body")?;
    Ok((tag, body))
}

fn pg_error_message(body: &[u8]) -> String {
    let mut msg = String::new();
    let mut i = 0;
    while i < body.len() && body[i] != 0 {
        let code = body[i];
        i += 1;
        let start = i;
        while i < body.len() && body[i] != 0 {
            i += 1;
        }
        let val = String::from_utf8_lossy(&body[start..i]);
        if code == b'M' {
            msg = val.into_owned();
        }
        i += 1;
    }
    if msg.is_empty() {
        "postgres error".into()
    } else {
        msg
    }
}

async fn pg_startup<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    user: &str,
    database: &str,
    password: &str,
) -> Result<()> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&196608i32.to_be_bytes()); // protocol 3.0
    payload.extend_from_slice(b"user\0");
    payload.extend_from_slice(user.as_bytes());
    payload.push(0);
    payload.extend_from_slice(b"database\0");
    payload.extend_from_slice(database.as_bytes());
    payload.push(0);
    payload.push(0);

    let len = (payload.len() + 4) as i32;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&payload);
    stream.write_all(&frame).await?;
    stream.flush().await?;

    let mut scram_state: Option<ScramClient> = None;
    loop {
        let (tag, body) = pg_read_msg(stream).await?;
        match tag {
            b'R' => {
                if body.len() < 4 {
                    bail!("truncated postgres auth message");
                }
                let kind = i32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                match kind {
                    0 => {} // AuthenticationOk
                    3 => {
                        // CleartextPassword
                        let mut p = password.as_bytes().to_vec();
                        p.push(0);
                        pg_write_msg(stream, b'p', &p).await?;
                    }
                    5 => {
                        // MD5Password
                        if body.len() < 8 {
                            bail!("truncated MD5 salt");
                        }
                        let salt = &body[4..8];
                        let mut h1 = Md5::new();
                        h1.update(password.as_bytes());
                        h1.update(user.as_bytes());
                        let hex1: String = h1.finalize().iter().map(|b| format!("{b:02x}")).collect();
                        let mut h2 = Md5::new();
                        h2.update(hex1.as_bytes());
                        h2.update(salt);
                        let hex2: String = h2.finalize().iter().map(|b| format!("{b:02x}")).collect();
                        let mut p = format!("md5{hex2}\0").into_bytes();
                        pg_write_msg(stream, b'p', &p).await?;
                        p.fill(0);
                    }
                    10 => {
                        // AuthenticationSASL
                        let mechs = String::from_utf8_lossy(&body[4..]);
                        if !mechs.split('\0').any(|m| m == "SCRAM-SHA-256") {
                            bail!("server does not offer SCRAM-SHA-256 (offered: {mechs:?})");
                        }
                        let scram = ScramClient::new(password)?;
                        let first = scram.client_first_message();
                        let mut p = Vec::new();
                        p.extend_from_slice(b"SCRAM-SHA-256\0");
                        p.extend_from_slice(&(first.len() as i32).to_be_bytes());
                        p.extend_from_slice(first.as_bytes());
                        pg_write_msg(stream, b'p', &p).await?;
                        scram_state = Some(scram);
                    }
                    11 => {
                        // AuthenticationSASLContinue
                        let server_first = std::str::from_utf8(&body[4..]).context("SCRAM server-first utf8")?;
                        let scram = scram_state.as_mut().ok_or_else(|| anyhow!("unexpected SASLContinue"))?;
                        let client_final = scram.process_server_first(server_first)?;
                        pg_write_msg(stream, b'p', client_final.as_bytes()).await?;
                    }
                    12 => {
                        // AuthenticationSASLFinal
                        let server_final = std::str::from_utf8(&body[4..]).context("SCRAM server-final utf8")?;
                        let scram = scram_state.as_ref().ok_or_else(|| anyhow!("unexpected SASLFinal"))?;
                        scram.verify_server_final(server_final)?;
                    }
                    other => bail!("unsupported postgres auth method {other}"),
                }
            }
            b'S' | b'K' | b'N' => {} // ParameterStatus, BackendKeyData, NoticeResponse
            b'Z' => return Ok(()),    // ReadyForQuery
            b'E' => bail!("postgres startup failed: {}", pg_error_message(&body)),
            _ => {}
        }
    }
}

struct ScramClient {
    password: String,
    nonce: String,
    client_first_bare: String,
    expected_server_sig: Vec<u8>,
}

impl ScramClient {
    fn new(password: &str) -> Result<Self> {
        let mut raw = [0u8; 18];
        SystemRandom::new()
            .fill(&mut raw)
            .map_err(|_| anyhow!("generating SCRAM nonce"))?;
        let nonce = base64::engine::general_purpose::STANDARD.encode(raw);
        let client_first_bare = format!("n=,r={nonce}");
        Ok(Self {
            password: password.to_string(),
            nonce,
            client_first_bare,
            expected_server_sig: Vec::new(),
        })
    }

    fn client_first_message(&self) -> String {
        format!("n,,{}", self.client_first_bare)
    }

    fn process_server_first(&mut self, server_first: &str) -> Result<String> {
        let mut r_val = None;
        let mut s_val = None;
        let mut i_val = None;
        for part in server_first.split(',') {
            if let Some(v) = part.strip_prefix("r=") {
                r_val = Some(v);
            } else if let Some(v) = part.strip_prefix("s=") {
                s_val = Some(v);
            } else if let Some(v) = part.strip_prefix("i=") {
                i_val = v.parse::<u32>().ok();
            }
        }
        let combined_nonce = r_val.ok_or_else(|| anyhow!("SCRAM missing r="))?;
        if !combined_nonce.starts_with(&self.nonce) {
            bail!("SCRAM server nonce mismatch");
        }
        let salt = base64::engine::general_purpose::STANDARD
            .decode(s_val.ok_or_else(|| anyhow!("SCRAM missing s="))?)
            .context("decoding SCRAM salt")?;
        let iters = NonZeroU32::new(i_val.ok_or_else(|| anyhow!("SCRAM missing i="))?)
            .ok_or_else(|| anyhow!("SCRAM iterations must be > 0"))?;

        let mut salted_password = [0u8; 32];
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            iters,
            &salt,
            self.password.as_bytes(),
            &mut salted_password,
        );
        let salted_key = hmac::Key::new(hmac::HMAC_SHA256, &salted_password);
        let client_key = hmac::sign(&salted_key, b"Client Key");
        let server_key = hmac::sign(&salted_key, b"Server Key");
        let stored_key = Sha256::digest(client_key.as_ref());

        let client_final_without_proof = format!("c=biws,r={combined_nonce}");
        let auth_message = format!(
            "{},{server_first},{client_final_without_proof}",
            self.client_first_bare
        );

        let stored_hmac = hmac::Key::new(hmac::HMAC_SHA256, &stored_key);
        let client_sig = hmac::sign(&stored_hmac, auth_message.as_bytes());
        let proof: Vec<u8> = client_key
            .as_ref()
            .iter()
            .zip(client_sig.as_ref().iter())
            .map(|(a, b)| a ^ b)
            .collect();

        let server_hmac = hmac::Key::new(hmac::HMAC_SHA256, server_key.as_ref());
        self.expected_server_sig = hmac::sign(&server_hmac, auth_message.as_bytes())
            .as_ref()
            .to_vec();

        let proof_b64 = base64::engine::general_purpose::STANDARD.encode(&proof);
        Ok(format!("{client_final_without_proof},p={proof_b64}"))
    }

    fn verify_server_final(&self, server_final: &str) -> Result<()> {
        let v = server_final
            .strip_prefix("v=")
            .ok_or_else(|| anyhow!("SCRAM server-final missing v="))?;
        let got = base64::engine::general_purpose::STANDARD
            .decode(v)
            .context("decoding SCRAM server signature")?;
        if got != self.expected_server_sig {
            bail!("SCRAM server signature verification failed");
        }
        Ok(())
    }
}

async fn pg_extended_query<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    sql: &str,
    params: &[Option<String>],
) -> Result<QueryResult> {
    // 1. Parse (unnamed statement)
    let mut parse = Vec::new();
    parse.push(0); // statement name ""
    parse.extend_from_slice(sql.as_bytes());
    parse.push(0);
    parse.extend_from_slice(&0i16.to_be_bytes()); // let server infer parameter OIDs
    pg_write_msg(stream, b'P', &parse).await?;

    // 2. Bind (unnamed portal, all text format)
    let mut bind = Vec::new();
    bind.push(0); // portal ""
    bind.push(0); // statement ""
    bind.extend_from_slice(&0i16.to_be_bytes()); // 0 param format codes => all text
    bind.extend_from_slice(&(params.len() as i16).to_be_bytes());
    for p in params {
        match p {
            Some(s) => {
                bind.extend_from_slice(&(s.len() as i32).to_be_bytes());
                bind.extend_from_slice(s.as_bytes());
            }
            None => bind.extend_from_slice(&(-1i32).to_be_bytes()),
        }
    }
    bind.extend_from_slice(&0i16.to_be_bytes()); // 0 result format codes => all text
    pg_write_msg(stream, b'B', &bind).await?;

    // 3. Describe portal ('P' + "")
    pg_write_msg(stream, b'D', &[b'P', 0]).await?;

    // 4. Execute portal ("" + max_rows=0 unlimited)
    pg_write_msg(stream, b'E', &[0, 0, 0, 0, 0]).await?;

    // 5. Sync
    pg_write_msg(stream, b'S', &[]).await?;

    let mut columns: Vec<String> = Vec::new();
    let mut rows: Vec<Vec<Option<String>>> = Vec::new();
    let mut rows_affected: u64 = 0;
    let mut result_bytes: usize = 0;
    let mut err: Option<String> = None;

    loop {
        let (tag, body) = pg_read_msg(stream).await?;
        match tag {
            b'1' | b'2' | b'n' | b'I' | b'N' | b'S' => {}
            b'T' => {
                // RowDescription
                if body.len() >= 2 {
                    let count = i16::from_be_bytes([body[0], body[1]]) as usize;
                    let mut pos = 2;
                    columns.clear();
                    for _ in 0..count {
                        let start = pos;
                        while pos < body.len() && body[pos] != 0 {
                            pos += 1;
                        }
                        columns.push(String::from_utf8_lossy(&body[start..pos]).into_owned());
                        pos += 1 + 18; // NUL + 18 bytes of field metadata
                        if pos > body.len() {
                            break;
                        }
                    }
                }
            }
            b'D' => {
                // DataRow
                result_bytes += body.len();
                if result_bytes > MAX_RESULT_BYTES {
                    bail!("query result is larger than {MAX_RESULT_BYTES} bytes; select fewer rows or columns");
                }
                if body.len() >= 2 {
                    let count = i16::from_be_bytes([body[0], body[1]]) as usize;
                    let mut pos = 2;
                    let mut row = Vec::with_capacity(count);
                    for _ in 0..count {
                        if pos + 4 > body.len() {
                            break;
                        }
                        let flen = i32::from_be_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]);
                        pos += 4;
                        if flen < 0 {
                            row.push(None);
                        } else {
                            let end = (pos + flen as usize).min(body.len());
                            row.push(Some(String::from_utf8_lossy(&body[pos..end]).into_owned()));
                            pos = end;
                        }
                    }
                    rows.push(row);
                }
            }
            b'C' => {
                // CommandComplete e.g. "SELECT 2\0", "INSERT 0 1\0", "UPDATE 3\0"
                let tag_str = String::from_utf8_lossy(body.split(|&b| b == 0).next().unwrap_or(&[]));
                if let Some(n) = tag_str.split_whitespace().last().and_then(|s| s.parse::<u64>().ok()) {
                    rows_affected = n;
                }
            }
            b'E' => {
                err = Some(pg_error_message(&body));
            }
            b'Z' => {
                if let Some(e) = err {
                    bail!("{e}");
                }
                return Ok(QueryResult {
                    columns,
                    rows,
                    rows_affected,
                });
            }
            _ => {}
        }
    }
}

async fn pg_terminate<W: AsyncWrite + Unpin>(w: &mut W) -> Result<()> {
    pg_write_msg(w, b'X', &[]).await
}

// ---------- Redis RESP2 wire protocol ----------

async fn redis_write_cmd<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut BufReader<S>,
    cmd: &[u8],
    args: &[&[u8]],
) -> Result<()> {
    let mut out = Vec::new();
    out.extend_from_slice(format!("*{}\r\n", 1 + args.len()).as_bytes());
    out.extend_from_slice(format!("${}\r\n", cmd.len()).as_bytes());
    out.extend_from_slice(cmd);
    out.extend_from_slice(b"\r\n");
    for a in args {
        out.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
        out.extend_from_slice(a);
        out.extend_from_slice(b"\r\n");
    }
    stream.get_mut().write_all(&out).await?;
    stream.get_mut().flush().await?;
    Ok(())
}

/// Takes `n` bytes out of what is left of a reply's allowance.
fn redis_spend(budget: &mut usize, n: usize) -> Result<()> {
    *budget = budget
        .checked_sub(n)
        .ok_or_else(|| anyhow!("redis reply is larger than {MAX_RESULT_BYTES} bytes"))?;
    Ok(())
}

async fn redis_read_line<S: AsyncRead + Unpin>(reader: &mut BufReader<S>, budget: &mut usize) -> Result<String> {
    let mut line = String::new();
    let n = (&mut *reader).take(*budget as u64 + 1).read_line(&mut line).await?;
    if n == 0 {
        bail!("redis closed connection");
    }
    redis_spend(budget, n)?;
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}

async fn redis_read_value<S: AsyncRead + Unpin>(reader: &mut BufReader<S>, budget: &mut usize) -> Result<RedisValue> {
    let line = redis_read_line(reader, budget).await?;
    let mut chars = line.chars();
    let prefix = chars.next().ok_or_else(|| anyhow!("empty RESP reply"))?;
    let rest = chars.as_str();
    match prefix {
        '+' => Ok(RedisValue::Ok(rest.to_string())),
        '-' => bail!("redis error: {rest}"),
        ':' => Ok(RedisValue::Int(rest.parse::<i64>().context("parsing RESP integer")?)),
        '$' => {
            let len = rest.parse::<i64>().context("parsing RESP bulk length")?;
            if len < 0 {
                return Ok(RedisValue::Nil);
            }
            if (len as usize) > MAX_RESPONSE_BYTES {
                bail!("redis bulk reply exceeds limit ({len} bytes)");
            }
            redis_spend(budget, len as usize)?;
            let mut buf = vec![0u8; len as usize];
            reader.read_exact(&mut buf).await?;
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf).await?;
            Ok(RedisValue::Bulk(buf))
        }
        '*' => {
            let count = rest.parse::<i64>().context("parsing RESP array length")?;
            if count < 0 {
                return Ok(RedisValue::Nil);
            }
            // Every element costs at least its header line, so a count beyond the allowance
            // cannot be honest; nothing is reserved for it up front.
            redis_spend(budget, count as usize)?;
            let mut items = Vec::new();
            for _ in 0..count {
                match Box::pin(redis_read_value(reader, budget)).await? {
                    RedisValue::Nil => items.push(None),
                    RedisValue::Bulk(b) => items.push(Some(b)),
                    RedisValue::Ok(s) => items.push(Some(s.into_bytes())),
                    RedisValue::Int(n) => items.push(Some(n.to_string().into_bytes())),
                    RedisValue::Array(nested) => {
                        let strs: Vec<Option<String>> = nested
                            .into_iter()
                            .map(|o| o.map(|b| String::from_utf8_lossy(&b).into_owned()))
                            .collect();
                        items.push(Some(serde_json::to_vec(&strs).unwrap_or_default()));
                    }
                }
            }
            Ok(RedisValue::Array(items))
        }
        other => bail!("unexpected RESP type byte {other:?}"),
    }
}

impl DataBindings {
    /// Runs a parameterized SQL statement against a SQLite (libSQL `sqld`) binding over mTLS.
    pub async fn sqlite_query(
        &self,
        binding: &str,
        sql: &str,
        params: &[Option<String>],
    ) -> Result<SqliteQueryResult> {
        tokio::time::timeout(self.timeout, self.sqlite_query_inner(binding, sql, params))
            .await
            .map_err(|_| anyhow!("sqlite query timed out after {:?}", self.timeout))?
    }

    async fn sqlite_query_inner(
        &self,
        binding: &str,
        sql: &str,
        params: &[Option<String>],
    ) -> Result<SqliteQueryResult> {
        let (mut stream, target) = self.dial_mtls(binding, "sqlite").await?;
        let args: Vec<serde_json::Value> = params
            .iter()
            .map(|p| match p {
                Some(s) => serde_json::json!({ "type": "text", "value": s }),
                None => serde_json::json!({ "type": "null" }),
            })
            .collect();
        let stmt = if args.is_empty() {
            serde_json::json!({ "sql": sql })
        } else {
            serde_json::json!({ "sql": sql, "args": args })
        };
        let payload = serde_json::json!({
            "requests": [
                { "type": "execute", "stmt": stmt },
                { "type": "close" }
            ]
        })
        .to_string();

        let req = format!(
            "POST /v2/pipeline HTTP/1.1\r\n\
             Host: localhost\r\n\
             Authorization: Bearer {}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\
             \r\n\
             {}",
            target.password,
            payload.len(),
            payload
        );
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        let mut raw = Vec::new();
        let mut buf = [0u8; 8192];
        let mut header_end: Option<usize> = None;
        let mut content_len: Option<usize> = None;
        loop {
            match stream.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if raw.len().saturating_add(n) > MAX_RESPONSE_BYTES {
                        bail!("sqlite response exceeded {} bytes", MAX_RESPONSE_BYTES);
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos);
                            if let Ok(head) = std::str::from_utf8(&raw[..pos]) {
                                content_len = head.lines().find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse().ok()).flatten()
                                });
                            }
                        }
                    }
                    if let (Some(sep), Some(len)) = (header_end, content_len) {
                        if raw.len() >= sep + 4 + len {
                            break;
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && header_end.is_some() => break,
                Err(e) => return Err(e.into()),
            }
        }

        let sep = header_end
            .ok_or_else(|| anyhow!("sqlite server returned an incomplete HTTP response"))?;
        let head = std::str::from_utf8(&raw[..sep]).context("sqlite HTTP response headers")?;
        let status: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let is_chunked = head.lines().any(|l| {
            let low = l.to_ascii_lowercase();
            low.starts_with("transfer-encoding:") && low.contains("chunked")
        });
        let body_bytes = if is_chunked {
            decode_http_chunked(&raw[sep + 4..])?
        } else {
            raw[sep + 4..].to_vec()
        };
        let body_str = std::str::from_utf8(&body_bytes).context("sqlite HTTP response body")?;
        if status != 200 {
            let msg = serde_json::from_str::<serde_json::Value>(body_str)
                .ok()
                .and_then(|v| v["error"].as_str().map(str::to_string))
                .unwrap_or_else(|| body_str.trim().to_string());
            bail!("sqlite server returned HTTP {status}: {msg}");
        }
        let parsed: serde_json::Value =
            serde_json::from_str(body_str).context("parsing sqlite Hrana response")?;
        let first = parsed["results"]
            .as_array()
            .and_then(|a| a.first())
            .ok_or_else(|| anyhow!("sqlite response missing results"))?;
        if first["type"] != "ok" {
            let msg = first["error"]["message"]
                .as_str()
                .unwrap_or("sqlite statement failed");
            bail!("{msg}");
        }
        let result = &first["response"]["result"];
        let columns: Vec<String> = result["cols"]
            .as_array()
            .map(|cols| {
                cols.iter()
                    .map(|c| c["name"].as_str().unwrap_or_default().to_string())
                    .collect()
            })
            .unwrap_or_default();
        let mut total_bytes = 0usize;
        let mut rows: Vec<Vec<Option<String>>> = Vec::new();
        if let Some(raw_rows) = result["rows"].as_array() {
            for r in raw_rows {
                let mut out_row = Vec::new();
                if let Some(cells) = r.as_array() {
                    for cell in cells {
                        let val = match cell["type"].as_str() {
                            Some("null") | None => None,
                            Some("blob") => Some(cell["base64"].as_str().unwrap_or_default().to_string()),
                            _ => Some(match &cell["value"] {
                                serde_json::Value::String(s) => s.clone(),
                                other => other.to_string(),
                            }),
                        };
                        if let Some(s) = &val {
                            total_bytes = total_bytes.saturating_add(s.len());
                            if total_bytes > MAX_RESULT_BYTES {
                                bail!("sqlite result exceeded {MAX_RESULT_BYTES} bytes");
                            }
                        }
                        out_row.push(val);
                    }
                }
                rows.push(out_row);
            }
        }
        let rows_affected = result["affected_row_count"].as_u64().unwrap_or(0);
        Ok(SqliteQueryResult {
            columns,
            rows,
            rows_affected,
        })
    }
}

fn decode_http_chunked(mut data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = std::str::from_utf8(&data[..pos])
            .context("invalid chunk size")?
            .split(';')
            .next()
            .unwrap_or_default()
            .trim();
        let size = usize::from_str_radix(size_str, 16).context("parsing hex chunk size")?;
        data = &data[pos + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size {
            bail!("truncated HTTP chunk");
        }
        if out.len().saturating_add(size) > MAX_RESPONSE_BYTES {
            bail!("chunked sqlite response exceeded {} bytes", MAX_RESPONSE_BYTES);
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    Ok(out)
}
