//! Sending a pod's logs on, for a project whose spec names where they go.
//!
//! The pod's log files stay what they are: the place every line is written
//! first, and what the console reads. This follows them and sends each line on
//! to a service of the project that takes logs the way Loki does, through the
//! same mutual TLS tunnels as every other connection between services.
//!
//! The files are also the buffer. While the service cannot be reached, lines
//! wait on disk and are sent when it is back; only what has rotated away in the
//! meantime is lost, and the log then says so. A position is kept on disk, so
//! a supervisor that starts again for the same pod goes on where the last one
//! stopped. Nothing here can stop the pod or hold up a line being written.

use std::collections::BTreeMap;
use std::fs::File;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{CONTENT_TYPE, HOST};
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use tokio::sync::Notify;
use tokio::time::timeout;

use crate::logs::{note, Log};
use crate::mesh::{current, ExternalLogs, Live, Loki, Shared, Tunnels};

/// The most lines and bytes sent in one request.
const BATCH_LINES: usize = 1000;
const BATCH_BYTES: usize = 512 << 10;
/// How often the files are looked at when there was nothing new.
const LOOK_EVERY: Duration = Duration::from_secs(1);
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum response bytes buffered when reading diagnostic error messages from a log sink.
const MAX_DIAG_BYTES: usize = 4096;
/// After a failure the next try waits this long, doubling up to the longest.
const FIRST_PAUSE: Duration = Duration::from_secs(1);
const LONGEST_PAUSE: Duration = Duration::from_secs(30);
/// A problem that lasts is written to the pod's log at most this often. Those
/// lines are sent on like any others once sending works again.
const SAY_AT_MOST_EVERY: Duration = Duration::from_secs(60);
const PUSH_PATH: &str = "/loki/api/v1/push";
const VICTORIALOGS_PUSH_PATH: &str = "/insert/jsonline?_stream_fields=project,environment,service,pod,stream";
const VICTORIALOGS_STREAM_FIELDS: &str = "project,environment,service,pod,stream";

/// Lets the supervisor ask for what is left to be sent before the pod's network goes.
#[derive(Default)]
pub struct Drain {
    asked: AtomicBool,
    wake: Notify,
    done: Notify,
}

impl Drain {
    /// Waits until the lines written so far have been sent, or tried once, but no longer than `most`.
    pub async fn finish(&self, most: Duration) {
        self.asked.store(true, Ordering::SeqCst);
        self.wake.notify_one();
        let _ = timeout(most, self.done.notified()).await;
    }
}

/// One line of the pod's log as it is stored.
#[derive(Debug, PartialEq, serde::Deserialize)]
struct Entry {
    ts: u64,
    stream: String,
    line: String,
}

/// A place in the log files: a file, known by its inode because its name changes when it rotates, and an offset in it.
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
struct Position {
    file: u64,
    offset: u64,
}

/// Reads the pod's log files in the order they were written, across rotations.
struct Reader {
    dir: PathBuf,
    open: Option<(File, Position)>,
}

impl Reader {
    /// The files that exist, oldest first, with their inodes.
    fn files(dir: &Path) -> Vec<(PathBuf, u64)> {
        let mut rotated: Vec<(usize, PathBuf)> = std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name().to_string_lossy().to_string();
                let number = name.strip_prefix("log.")?.strip_suffix(".jsonl")?.parse::<usize>().ok()?;
                Some((number, entry.path()))
            })
            .collect();
        rotated.sort_by_key(|(number, _)| std::cmp::Reverse(*number));
        rotated
            .into_iter()
            .map(|(_, path)| path)
            .chain([dir.join("log.jsonl")])
            .filter_map(|path| Some((std::fs::metadata(&path).ok()?.ino(), path)).map(|(inode, path)| (path, inode)))
            .collect()
    }

    /// Starts at the end of what is written now: lines from before sending was asked for are not sent.
    fn at_the_end(dir: &Path) -> Self {
        let open = File::open(dir.join("log.jsonl")).ok().and_then(|file| {
            let meta = file.metadata().ok()?;
            Some((file, Position { file: meta.ino(), offset: meta.len() }))
        });
        Reader { dir: dir.to_path_buf(), open }
    }

    /// Goes on from a remembered position. When that file has rotated away,
    /// it starts with the oldest file there is and reports that lines were lost.
    fn resume(dir: &Path, at: Position) -> (Self, bool) {
        let files = Self::files(dir);
        let (path, position, lost) = match files.iter().find(|(_, inode)| *inode == at.file) {
            Some((path, _)) => (Some(path), at, false),
            None => (files.first().map(|(path, _)| path), Position { file: files.first().map_or(0, |(_, inode)| *inode), offset: 0 }, true),
        };
        let open = path.and_then(|path| File::open(path).ok()).map(|file| (file, position));
        (Reader { dir: dir.to_path_buf(), open }, lost)
    }

    fn position(&self) -> Option<Position> {
        self.open.as_ref().map(|(_, position)| *position)
    }

    /// The next whole lines, at most a batch of them. Returns none when there is nothing new.
    fn next(&mut self) -> Vec<Entry> {
        let mut entries = Vec::new();
        let mut taken = 0;
        loop {
            let Some((file, position)) = self.open.as_mut() else {
                // The log has not been written to yet.
                *self = Reader::at_the_end(&self.dir);
                return entries;
            };
            // Handle in-place truncation (e.g. `--log-keep 0`) on the same inode.
            if let Ok(meta) = file.metadata() {
                if meta.len() < position.offset {
                    position.offset = 0;
                }
            }
            let mut buffer = vec![0u8; BATCH_BYTES - taken];
            let read = file.read_at(&mut buffer, position.offset).unwrap_or(0);
            // Only whole lines: the writer may be in the middle of one.
            let whole = buffer[..read].iter().rposition(|byte| *byte == b'\n').map_or(0, |last| last + 1);
            let mut used = 0;
            for line in buffer[..whole].split_inclusive(|byte| *byte == b'\n') {
                if entries.len() == BATCH_LINES {
                    break;
                }
                used += line.len();
                // A line that is not an entry is passed over; it cannot be sent and must not block the rest.
                entries.extend(serde_json::from_slice::<Entry>(line).ok());
            }
            position.offset += used as u64;
            taken += used;
            if entries.len() == BATCH_LINES || taken >= BATCH_BYTES || used > 0 {
                return entries;
            }
            if whole == 0 && read == buffer.len() && read > 0 {
                // One line longer than a batch: skipped, or nothing after it would ever be sent.
                position.offset += read as u64;
                continue;
            }
            // Nothing more in this file. If it has been rotated, the next one follows.
            let files = Self::files(&self.dir);
            let here = files.iter().position(|(_, inode)| *inode == position.file);
            let next = match here {
                Some(at) if at + 1 < files.len() => &files[at + 1],
                Some(_) => return entries,
                // Rotated out of existence while it was being read.
                None => match files.first() {
                    Some(oldest) => oldest,
                    None => return entries,
                },
            };
            match File::open(&next.0) {
                Ok(file) => self.open = Some((file, Position { file: next.1, offset: 0 })),
                Err(_) => return entries,
            }
        }
    }
}

/// The body Loki's push endpoint takes: lines grouped by their labels, each with its time in nanoseconds.
fn push_body(labels: &BTreeMap<String, String>, entries: &[Entry]) -> serde_json::Value {
    let mut by_stream: BTreeMap<&str, Vec<[String; 2]>> = BTreeMap::new();
    for entry in entries {
        by_stream.entry(entry.stream.as_str()).or_default().push([format!("{}000000", entry.ts), entry.line.clone()]);
    }
    let streams: Vec<serde_json::Value> = by_stream
        .into_iter()
        .map(|(stream, values)| {
            let mut labels = labels.clone();
            labels.insert("stream".to_string(), stream.to_string());
            serde_json::json!({ "stream": labels, "values": values })
        })
        .collect();
    serde_json::json!({ "streams": streams })
}

/// OpenTelemetry OTLP/HTTP JSON log batch (`resourceLogs`).
fn otlp_body(labels: &BTreeMap<String, String>, entries: &[Entry]) -> serde_json::Value {
    let resource_attrs: Vec<serde_json::Value> = labels
        .iter()
        .map(|(k, v)| {
            serde_json::json!({
                "key": k,
                "value": { "stringValue": v }
            })
        })
        .collect();
    let records: Vec<serde_json::Value> = entries
        .iter()
        .map(|e| {
            serde_json::json!({
                "timeUnixNano": format!("{}000000", e.ts),
                "body": { "stringValue": e.line },
                "attributes": [
                    { "key": "stream", "value": { "stringValue": e.stream } }
                ]
            })
        })
        .collect();
    serde_json::json!({
        "resourceLogs": [{
            "resource": { "attributes": resource_attrs },
            "scopeLogs": [{
                "scope": { "name": "fyrtal" },
                "logRecords": records
            }]
        }]
    })
}

/// Generic JSON webhook log batch (`{"labels": {...}, "entries": [...]}`).
fn json_body(labels: &BTreeMap<String, String>, entries: &[Entry]) -> serde_json::Value {
    let items: Vec<serde_json::Value> = entries
        .iter()
        .map(|e| serde_json::json!({ "ts": e.ts, "stream": e.stream, "line": e.line }))
        .collect();
    serde_json::json!({ "labels": labels, "entries": items })
}

/// VictoriaLogs JSON line stream (`/insert/jsonline`, one JSON object per line).
/// Uses VictoriaLogs's default `_time` (epoch ms) and `_msg` fields so external
/// endpoints need no extra query parameters beyond the URL.
fn victoria_logs_body(labels: &BTreeMap<String, String>, entries: &[Entry]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        let mut obj = serde_json::Map::with_capacity(labels.len() + 3);
        for (k, v) in labels {
            obj.insert(k.clone(), serde_json::Value::String(v.clone()));
        }
        obj.insert("stream".to_string(), serde_json::Value::String(entry.stream.clone()));
        obj.insert("_time".to_string(), serde_json::Value::from(entry.ts));
        obj.insert("_msg".to_string(), serde_json::Value::String(entry.line.clone()));
        if serde_json::to_writer(&mut out, &serde_json::Value::Object(obj)).is_ok() {
            out.push(b'\n');
        }
    }
    out
}

fn external_body(to: &ExternalLogs, entries: &[Entry]) -> serde_json::Value {
    match to.format.as_str() {
        "otlp" => otlp_body(&to.labels, entries),
        "json" => json_body(&to.labels, entries),
        _ => push_body(&to.labels, entries),
    }
}

fn is_disallowed_external_ip(ip: IpAddr, local_prefix: Option<[u8; 8]>) -> bool {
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
                return is_disallowed_external_ip(IpAddr::V4(v4), local_prefix);
            }
            if let Some(prefix) = local_prefix {
                if v6.octets()[..8] == prefix {
                    return true;
                }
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

fn validate_external_url(url: &str, local_prefix: Option<[u8; 8]>) -> Result<(String, u16), String> {
    let parsed = reqwest::Url::parse(url).map_err(|_| format!("{url:?} is not a valid URL"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!("{url:?} must use http:// or https://"));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| format!("{url:?} has no host"))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let blocked = || Err(format!("{host} is in a private or host-local network; external log sinks must be on the public internet"));
    if host == "localhost" || host.ends_with(".localhost") || host.ends_with(".internal") || host.ends_with(".local") {
        return blocked();
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_disallowed_external_ip(ip, local_prefix) {
            return blocked();
        }
    }
    let port = parsed.port_or_known_default().unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
    Ok((host, port))
}

async fn resolve_external_client(url: &str, local_prefix: Option<[u8; 8]>) -> Result<reqwest::Client, Sent> {
    let (host, port) = validate_external_url(url, local_prefix).map_err(Sent::Refused)?;
    let addrs: Vec<SocketAddr> = match timeout(ANSWER_TIMEOUT, tokio::net::lookup_host((host.as_str(), port))).await {
        Ok(Ok(iter)) => iter.collect(),
        Ok(Err(e)) => return Err(Sent::Failed(format!("{url}: cannot resolve {host}: {e}"))),
        Err(_) => return Err(Sent::Failed(format!("{url}: DNS lookup timed out for {host}"))),
    };
    let Some(&addr) = addrs.first() else {
        return Err(Sent::Failed(format!("{url}: {host} resolved to no addresses")));
    };
    if addrs.iter().any(|a| is_disallowed_external_ip(a.ip(), local_prefix)) {
        return Err(Sent::Refused(format!("{host} resolves to a private or host-local address")));
    }
    reqwest::Client::builder()
        .timeout(ANSWER_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .resolve(&host, addr)
        .build()
        .map_err(|e| Sent::Failed(format!("{url}: {e}")))
}

async fn read_capped_hyper_body<B>(mut body: B, max_bytes: usize) -> Vec<u8>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
{
    let mut out = Vec::with_capacity(max_bytes.min(512));
    while out.len() < max_bytes {
        match body.frame().await {
            Some(Ok(frame)) => {
                if let Some(data) = frame.data_ref() {
                    let take = (max_bytes - out.len()).min(data.len());
                    out.extend_from_slice(&data[..take]);
                }
            }
            _ => break,
        }
    }
    out
}

async fn push_external(to: &ExternalLogs, local_prefix: Option<[u8; 8]>, entries: &[Entry]) -> Sent {
    let client = match resolve_external_client(&to.url, local_prefix).await {
        Ok(c) => c,
        Err(sent) => return sent,
    };
    let is_vlogs = to.format == "victorialogs";
    let (body, content_type) = if is_vlogs {
        (victoria_logs_body(&to.labels, entries), "application/stream+json")
    } else {
        (serde_json::to_vec(&external_body(to, entries)).unwrap_or_default(), "application/json")
    };
    let mut req = client
        .post(&to.url)
        .header(reqwest::header::CONTENT_TYPE, content_type)
        .body(body);
    if is_vlogs {
        req = req.header("VL-Stream-Fields", VICTORIALOGS_STREAM_FIELDS);
    }
    if let Some(token) = to.token.as_deref().filter(|t| !t.is_empty()) {
        if let Some(header) = to.token_header.as_deref().filter(|h| !h.is_empty()) {
            req = req.header(header, token);
        } else if token.starts_with("Bearer ") || token.starts_with("Basic ") {
            req = req.header(reqwest::header::AUTHORIZATION, token);
        } else {
            req = req.header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"));
        }
    }
    let mut answer = match timeout(ANSWER_TIMEOUT, req.send()).await {
        Ok(Ok(resp)) => resp,
        Ok(Err(e)) => return Sent::Failed(format!("{}: {e}", to.url)),
        Err(_) => return Sent::Failed(format!("{}: no answer within {} seconds", to.url, ANSWER_TIMEOUT.as_secs())),
    };
    let status = answer.status();
    let said_bytes = timeout(ANSWER_TIMEOUT, async {
        let mut buf = Vec::with_capacity(256);
        while buf.len() < MAX_DIAG_BYTES {
            match answer.chunk().await {
                Ok(Some(chunk)) => {
                    let take = (MAX_DIAG_BYTES - buf.len()).min(chunk.len());
                    buf.extend_from_slice(&chunk[..take]);
                }
                _ => break,
            }
        }
        buf
    })
    .await
    .unwrap_or_default();
    let said = String::from_utf8_lossy(&said_bytes[..said_bytes.len().min(200)]).trim().to_string();
    match status {
        s if s.is_success() => Sent::Taken,
        reqwest::StatusCode::TOO_MANY_REQUESTS => Sent::Failed(format!("it answered {status}: {said}")),
        s if s.is_redirection() => Sent::Refused(format!("redirects are not followed ({status})")),
        s if s.is_client_error() => Sent::Refused(format!("it answered {status}: {said}")),
        _ => Sent::Failed(format!("it answered {status}: {said}")),
    }
}

/// What became of a batch.
#[derive(Debug, PartialEq)]
enum Sent {
    Taken,
    /// Refused for what is in it; sending it again would be refused again.
    Refused(String),
    /// Not delivered this time.
    Failed(String),
}

#[derive(Clone, Copy)]
enum InternalSink {
    Loki,
    VictoriaLogs,
}

async fn push(to: &Loki, sink: InternalSink, live: &Arc<Live>, tunnels: &Tunnels, body: &Bytes, start: usize) -> Sent {
    let Ok(server_name) = ServerName::try_from(to.identity.clone()) else {
        return Sent::Failed("its identity is not a valid name".to_string());
    };
    if to.addresses.is_empty() {
        return Sent::Failed("it has no running pods".to_string());
    }
    let (path, content_type) = match sink {
        InternalSink::Loki => (PUSH_PATH, "application/json"),
        InternalSink::VictoriaLogs => (VICTORIALOGS_PUSH_PATH, "application/stream+json"),
    };
    let n = to.addresses.len();
    let mut last = String::new();
    for i in 0..n {
        let address = &to.addresses[(start + i) % n];
        let (stream, counted) = match tunnels.open(*address, live, &server_name).await {
            Ok(opened) => opened,
            Err(e) => {
                last = format!("{address}: {e:#}");
                continue;
            }
        };
        let Ok((mut sender, connection)) = hyper::client::conn::http1::handshake::<_, Full<Bytes>>(TokioIo::new(stream)).await else {
            last = format!("{address}: its supervisor did not answer");
            continue;
        };
        let conn_task = tokio::spawn(async move {
            let _ = connection.await;
            drop(counted);
        });
        let mut builder = Request::post(path).header(HOST, to.service.as_str()).header(CONTENT_TYPE, content_type);
        if matches!(sink, InternalSink::VictoriaLogs) {
            builder = builder.header("VL-Stream-Fields", VICTORIALOGS_STREAM_FIELDS);
        }
        let request = builder.body(Full::new(body.clone()));
        let Ok(request) = request else {
            conn_task.abort();
            return Sent::Failed("the request could not be made".to_string());
        };
        let answer = match timeout(ANSWER_TIMEOUT, sender.send_request(request)).await {
            Ok(Ok(answer)) => answer,
            Ok(Err(e)) => {
                conn_task.abort();
                last = format!("{address}: {e}");
                continue;
            }
            Err(_) => {
                conn_task.abort();
                last = format!("{address}: no answer within {} seconds", ANSWER_TIMEOUT.as_secs());
                continue;
            }
        };
        let status = answer.status();
        let said_bytes = match timeout(ANSWER_TIMEOUT, read_capped_hyper_body(answer.into_body(), MAX_DIAG_BYTES)).await {
            Ok(bytes) => bytes,
            Err(_) => {
                conn_task.abort();
                Vec::new()
            }
        };
        let said = String::from_utf8_lossy(&said_bytes[..said_bytes.len().min(200)]).trim().to_string();
        match status {
            status if status.is_success() => return Sent::Taken,
            // 429 and 5xx are transient: try the remaining replicas before failing the batch.
            StatusCode::TOO_MANY_REQUESTS => {
                last = format!("{address}: it answered {status}: {said}");
                continue;
            }
            status if status.is_client_error() => return Sent::Refused(format!("it answered {status}: {said}")),
            status => {
                last = format!("{address}: it answered {status}: {said}");
                continue;
            }
        }
    }
    Sent::Failed(last)
}

fn remembered(path: &Path) -> Option<Position> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

fn remember(path: &Path, position: Position) {
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, serde_json::to_vec(&position).unwrap_or_default()).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

/// Follows the pod's log and sends it on for as long as the task runs.
pub async fn run(log_dir: PathBuf, sent_file: PathBuf, shared: Shared, log: Log, drain: Arc<Drain>, local_prefix: Option<[u8; 8]>) {
    let tunnels = Tunnels::default();
    // Where the log stood when this supervisor started. A pod that was started
    // with the setting has its first lines sent too: a job may be over before
    // the first certificate is read, and its lines are found again from here.
    let born = Reader::at_the_end(&log_dir).position();
    // Whether the setting was there when the pod's settings were first read. Decided once.
    let mut started_with_it: Option<bool> = None;
    let mut reader: Option<Reader> = None;
    // A batch that was read and not yet taken, with the position after it.
    let mut waiting: Option<(Vec<Entry>, Option<Position>)> = None;
    let mut pause = FIRST_PAUSE;
    let mut said: Option<Instant> = None;
    let mut failing = false;
    let mut next_replica = 0usize;
    loop {
        let finishing = drain.asked.load(Ordering::SeqCst);
        let live = current(&shared);
        if let (None, Some(live)) = (started_with_it, &live) {
            started_with_it = Some(live.logs().is_configured());
        }
        enum Dest {
            Internal(Arc<Live>, Loki, InternalSink),
            External(ExternalLogs),
        }
        let destination = live.and_then(|live| {
            let cfg = live.logs();
            if let Some(loki) = cfg.loki.clone() {
                Some(Dest::Internal(live, loki, InternalSink::Loki))
            } else if let Some(vlogs) = cfg.victoria_logs.clone() {
                Some(Dest::Internal(live, vlogs, InternalSink::VictoriaLogs))
            } else {
                cfg.external.clone().map(Dest::External)
            }
        });
        let Some(dest) = destination else {
            // Nowhere to send. What is written meanwhile is not kept for later.
            if reader.take().is_some() {
                let _ = std::fs::remove_file(&sent_file);
            }
            waiting = None;
            if finishing {
                drain.done.notify_one();
                return;
            }
            tokio::select! {
                _ = tokio::time::sleep(LOOK_EVERY) => {}
                _ = drain.wake.notified() => {}
            }
            continue;
        };

        let reading = reader.get_or_insert_with(|| match remembered(&sent_file) {
            Some(at) => {
                let (reader, lost) = Reader::resume(&log_dir, at);
                if lost {
                    note(&log, "supervisor", "logs: some lines were not sent on; they had rotated away before they could be");
                }
                reader
            }
            // Taken, so it holds for the first time only: a setting that goes and comes back starts at the end.
            None => match started_with_it.replace(false) {
                // Pod started with Loki enabled: start from offset 0 so early startup lines are not missed.
                Some(true) => {
                    let first = Reader::files(&log_dir).into_iter().next();
                    match first {
                        Some((_, inode)) => Reader::resume(&log_dir, Position { file: inode, offset: 0 }).0,
                        None => match born {
                            Some(b) => Reader::resume(&log_dir, Position { file: b.file, offset: 0 }).0,
                            None => Reader::at_the_end(&log_dir),
                        },
                    }
                }
                // The setting came while the pod ran: what it wrote before is not sent.
                _ => Reader::at_the_end(&log_dir),
            },
        });
        if waiting.is_none() {
            let entries = reading.next();
            if !entries.is_empty() {
                waiting = Some((entries, reading.position()));
            }
        }
        let Some((entries, after)) = &waiting else {
            if let Some(position) = reading.position() {
                // Remembered even when nothing was sent, so a restart does not begin at the end again.
                if remembered(&sent_file) != Some(position) {
                    remember(&sent_file, position);
                }
            }
            if finishing {
                drain.done.notify_one();
                return;
            }
            tokio::select! {
                _ = tokio::time::sleep(LOOK_EVERY) => {}
                _ = drain.wake.notified() => {}
            }
            continue;
        };

        let (dest_name, outcome) = match &dest {
            Dest::Internal(live, to, sink) => {
                let body = match sink {
                    InternalSink::Loki => Bytes::from(serde_json::to_vec(&push_body(&to.labels, entries)).unwrap_or_default()),
                    InternalSink::VictoriaLogs => Bytes::from(victoria_logs_body(&to.labels, entries)),
                };
                let res = push(to, *sink, live, &tunnels, &body, next_replica).await;
                next_replica = next_replica.wrapping_add(1);
                (to.service.as_str(), res)
            }
            Dest::External(to) => {
                let res = push_external(to, local_prefix, entries).await;
                (to.url.as_str(), res)
            }
        };
        let complain = |why: &str, said: &mut Option<Instant>| {
            if said.is_none_or(|at| at.elapsed() >= SAY_AT_MOST_EVERY) {
                note(&log, "supervisor", &format!("logs: {why}"));
                *said = Some(Instant::now());
            }
        };
        match outcome {
            Sent::Taken => {
                if failing {
                    note(&log, "supervisor", &format!("logs: {dest_name} takes them again"));
                    failing = false;
                    said = None;
                }
                if let Some(position) = after {
                    remember(&sent_file, *position);
                }
                waiting = None;
                pause = FIRST_PAUSE;
            }
            Sent::Refused(why) => {
                complain(&format!("{dest_name} refused {} lines, which are not sent again: {why}", entries.len()), &mut said);
                if let Some(position) = after {
                    remember(&sent_file, *position);
                }
                waiting = None;
            }
            Sent::Failed(why) => {
                failing = true;
                complain(&format!("cannot send to {dest_name}; lines wait on disk: {why}"), &mut said);
                if finishing {
                    // One try is all there is time for when the pod is going.
                    drain.done.notify_one();
                    return;
                }
                tokio::select! {
                    _ = tokio::time::sleep(pause) => {}
                    _ = drain.wake.notified() => {}
                }
                pause = (pause * 2).min(LONGEST_PAUSE);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logs::LogWriter;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fyrtal-forward-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn lines(entries: &[Entry]) -> Vec<&str> {
        entries.iter().map(|e| e.line.as_str()).collect()
    }

    #[test]
    fn follows_the_log_from_where_sending_began() {
        let dir = temp_dir("follow");
        let mut log = LogWriter::open(&dir, 1 << 20, 3).unwrap();
        log.write("stdout", b"before").unwrap();
        let mut reader = Reader::at_the_end(&dir);
        assert!(reader.next().is_empty(), "what was there before is not sent");
        log.write("stdout", b"one").unwrap();
        log.write("stderr", b"two").unwrap();
        let got = reader.next();
        assert_eq!(lines(&got), ["one", "two"]);
        assert_eq!(got[1].stream, "stderr");
        assert!(reader.next().is_empty());
        log.write("stdout", b"three").unwrap();
        assert_eq!(lines(&reader.next()), ["three"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn loses_nothing_when_the_files_rotate() {
        let dir = temp_dir("rotate");
        // Each entry is about 60 bytes, so nearly every write rotates.
        let mut log = LogWriter::open(&dir, 100, 4).unwrap();
        log.write("stdout", b"line 0").unwrap();
        let mut reader = Reader::at_the_end(&dir);
        for i in 1..=4 {
            log.write("stdout", format!("line {i}").as_bytes()).unwrap();
        }
        let mut seen = Vec::new();
        loop {
            let got = reader.next();
            if got.is_empty() {
                break;
            }
            seen.extend(got.into_iter().map(|e| e.line));
        }
        assert_eq!(seen, ["line 1", "line 2", "line 3", "line 4"]);

        // A supervisor that starts again goes on from the remembered place, in whichever file that now is.
        let at = reader.position().unwrap();
        for i in 5..=6 {
            log.write("stdout", format!("line {i}").as_bytes()).unwrap();
        }
        let (mut again, lost) = Reader::resume(&dir, at);
        assert!(!lost);
        let mut seen = Vec::new();
        while let got @ [_, ..] = &again.next()[..] {
            seen.extend(got.iter().map(|e| e.line.clone()));
        }
        assert_eq!(seen, ["line 5", "line 6"]);

        // A place in a file that no longer exists: the oldest file is where it goes on, and it says so.
        let (mut far_behind, lost) = Reader::resume(&dir, Position { file: 1, offset: 0 });
        assert!(lost);
        assert!(!far_behind.next().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_line_being_written_waits_until_it_is_whole() {
        let dir = temp_dir("partial");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("log.jsonl"), "").unwrap();
        let mut reader = Reader::at_the_end(&dir);
        let whole = "{\"ts\":1,\"stream\":\"stdout\",\"line\":\"whole\"}\n";
        std::fs::write(dir.join("log.jsonl"), format!("{whole}not json\n{{\"ts\":2,\"stream\":\"stdout\",\"line\":\"ha")).unwrap();
        assert_eq!(lines(&reader.next()), ["whole"], "the line that is no entry is passed over, the unfinished one waits");
        assert!(reader.next().is_empty());
        std::fs::write(dir.join("log.jsonl"), format!("{whole}not json\n{{\"ts\":2,\"stream\":\"stdout\",\"line\":\"half\"}}\n")).unwrap();
        assert_eq!(lines(&reader.next()), ["half"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn lines_are_grouped_by_stream_with_the_pods_labels() {
        let labels: BTreeMap<String, String> = [("service".to_string(), "web".to_string()), ("pod".to_string(), "web-1a2b".to_string())].into();
        let entries = vec![
            Entry { ts: 1700000000123, stream: "stdout".into(), line: "one".into() },
            Entry { ts: 1700000000124, stream: "stderr".into(), line: "oops".into() },
            Entry { ts: 1700000000125, stream: "stdout".into(), line: "two".into() },
        ];
        let body = push_body(&labels, &entries);
        assert_eq!(
            body,
            serde_json::json!({ "streams": [
                { "stream": { "pod": "web-1a2b", "service": "web", "stream": "stderr" }, "values": [["1700000000124000000", "oops"]] },
                { "stream": { "pod": "web-1a2b", "service": "web", "stream": "stdout" }, "values": [["1700000000123000000", "one"], ["1700000000125000000", "two"]] },
            ] })
        );
    }

    #[test]
    fn external_formats_produce_otlp_and_json_payloads() {
        let labels: BTreeMap<String, String> = [("project".to_string(), "blog".to_string()), ("service".to_string(), "web".to_string())].into();
        let entries = vec![Entry { ts: 1700000000123, stream: "stdout".into(), line: "hello".into() }];

        let otlp = otlp_body(&labels, &entries);
        let rec = &otlp["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0];
        assert_eq!(rec["timeUnixNano"], "1700000000123000000");
        assert_eq!(rec["body"]["stringValue"], "hello");
        assert_eq!(rec["attributes"][0]["value"]["stringValue"], "stdout");

        let webhook = json_body(&labels, &entries);
        assert_eq!(webhook["labels"]["project"], "blog");
        assert_eq!(webhook["entries"][0]["line"], "hello");

        let vl_bytes = victoria_logs_body(
            &labels,
            &[
                Entry { ts: 1700000000123, stream: "stdout".into(), line: "hello".into() },
                Entry { ts: 1700000000124, stream: "stderr".into(), line: "oops".into() },
            ],
        );
        let vl_text = String::from_utf8(vl_bytes).unwrap();
        let vl_lines: Vec<serde_json::Value> = vl_text.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert_eq!(vl_lines.len(), 2);
        assert_eq!(vl_lines[0]["_time"], 1700000000123u64);
        assert_eq!(vl_lines[0]["_msg"], "hello");
        assert_eq!(vl_lines[0]["stream"], "stdout");
        assert_eq!(vl_lines[0]["project"], "blog");
        assert_eq!(vl_lines[0]["service"], "web");
        assert_eq!(vl_lines[1]["_msg"], "oops");
        assert_eq!(vl_lines[1]["stream"], "stderr");
    }

    #[test]
    fn external_url_validator_blocks_private_loopback_metadata_and_pod_prefix() {
        let pod_prefix = Some([0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x02]);
        for bad in [
            "http://127.0.0.1:9428/insert/jsonline",
            "https://[::1]:443/push",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5:3100/loki/api/v1/push",
            "http://100.64.0.1:3100/loki/api/v1/push",
            "http://[fd00::1]:8080/push",
            "http://[::ffff:127.0.0.1]:8080/push",
            "http://[2001:db8:1:2::42]:8080/push",
            "https://localhost:3100/push",
            "https://loki.cluster.internal/push",
            "ftp://logs.example.com/push",
        ] {
            assert!(validate_external_url(bad, pod_prefix).is_err(), "expected {bad} to be rejected");
        }
        assert_eq!(
            validate_external_url("https://logs-prod.grafana.net/loki/api/v1/push", pod_prefix).unwrap(),
            ("logs-prod.grafana.net".to_string(), 443)
        );
        assert_eq!(
            validate_external_url("https://198.51.100.10:9428/insert/jsonline", pod_prefix).unwrap(),
            ("198.51.100.10".to_string(), 9428)
        );
        // Different /64 global IPv6 prefix is allowed.
        assert!(validate_external_url("https://[2001:db8:9:9::1]:9428/insert/jsonline", pod_prefix).is_ok());
    }

    #[tokio::test]
    async fn capped_body_read_truncates_oversized_diagnostic_body() {
        let huge = Bytes::from(vec![b'x'; MAX_DIAG_BYTES * 8]);
        let body = Full::new(huge);
        let got = read_capped_hyper_body(body, MAX_DIAG_BYTES).await;
        assert_eq!(got.len(), MAX_DIAG_BYTES);
    }
}
