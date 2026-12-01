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
use crate::mesh::{current, Live, Loki, Shared, Tunnels};

/// The most lines and bytes sent in one request.
const BATCH_LINES: usize = 1000;
const BATCH_BYTES: usize = 512 << 10;
/// How often the files are looked at when there was nothing new.
const LOOK_EVERY: Duration = Duration::from_secs(1);
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);
/// After a failure the next try waits this long, doubling up to the longest.
const FIRST_PAUSE: Duration = Duration::from_secs(1);
const LONGEST_PAUSE: Duration = Duration::from_secs(30);
/// A problem that lasts is written to the pod's log at most this often. Those
/// lines are sent on like any others once sending works again.
const SAY_AT_MOST_EVERY: Duration = Duration::from_secs(60);
const PUSH_PATH: &str = "/loki/api/v1/push";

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

/// What became of a batch.
#[derive(Debug, PartialEq)]
enum Sent {
    Taken,
    /// Refused for what is in it; sending it again would be refused again.
    Refused(String),
    /// Not delivered this time.
    Failed(String),
}

async fn push(to: &Loki, live: &Arc<Live>, tunnels: &Tunnels, body: &Bytes, start: usize) -> Sent {
    let Ok(server_name) = ServerName::try_from(to.identity.clone()) else {
        return Sent::Failed("its identity is not a valid name".to_string());
    };
    if to.addresses.is_empty() {
        return Sent::Failed("it has no running pods".to_string());
    }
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
        tokio::spawn(async move {
            let _ = connection.await;
            drop(counted);
        });
        let request = Request::post(PUSH_PATH).header(HOST, to.service.as_str()).header(CONTENT_TYPE, "application/json").body(Full::new(body.clone()));
        let Ok(request) = request else {
            return Sent::Failed("the request could not be made".to_string());
        };
        let answer = match timeout(ANSWER_TIMEOUT, sender.send_request(request)).await {
            Ok(Ok(answer)) => answer,
            Ok(Err(e)) => {
                last = format!("{address}: {e}");
                continue;
            }
            Err(_) => {
                last = format!("{address}: no answer within {} seconds", ANSWER_TIMEOUT.as_secs());
                continue;
            }
        };
        let status = answer.status();
        let said = timeout(ANSWER_TIMEOUT, answer.into_body().collect()).await.ok().and_then(Result::ok).map(|body| body.to_bytes()).unwrap_or_default();
        let said = String::from_utf8_lossy(&said[..said.len().min(200)]).trim().to_string();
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
pub async fn run(log_dir: PathBuf, sent_file: PathBuf, shared: Shared, log: Log, drain: Arc<Drain>) {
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
            started_with_it = Some(live.logs().loki.is_some());
        }
        let destination = live.and_then(|live| live.logs().loki.clone().map(|loki| (live, loki)));
        let Some((live, to)) = destination else {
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

        let body = Bytes::from(serde_json::to_vec(&push_body(&to.labels, entries)).unwrap_or_default());
        let outcome = push(&to, &live, &tunnels, &body, next_replica).await;
        next_replica = next_replica.wrapping_add(1);
        let complain = |why: &str, said: &mut Option<Instant>| {
            if said.is_none_or(|at| at.elapsed() >= SAY_AT_MOST_EVERY) {
                note(&log, "supervisor", &format!("logs: {why}"));
                *said = Some(Instant::now());
            }
        };
        match outcome {
            Sent::Taken => {
                if failing {
                    note(&log, "supervisor", &format!("logs: {} takes them again", to.service));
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
                complain(&format!("{} refused {} lines, which are not sent again: {why}", to.service, entries.len()), &mut said);
                if let Some(position) = after {
                    remember(&sent_file, *position);
                }
                waiting = None;
            }
            Sent::Failed(why) => {
                failing = true;
                complain(&format!("cannot send to {}; lines wait on disk: {why}", to.service), &mut said);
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
}
