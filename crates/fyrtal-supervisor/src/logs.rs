//! Pod logs: one JSON object per line, in size-rotated files.
//!
//! `log.jsonl` is the file being written; `log.1.jsonl` is the most recent rotated
//! file, `log.2.jsonl` the one before it, and so on up to `keep`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Maximum queued log entries before lines are dropped under backpressure.
const LOG_QUEUE_CAPACITY: usize = 1024;

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

enum Msg {
    Line { stream: &'static str, data: Vec<u8> },
    Flush(SyncSender<()>),
}

/// Non-blocking, bounded handle to the pod's log writer thread.
///
/// Disk I/O and file rotation run on a dedicated OS thread so heavy container
/// output or a slow disk never stalls the supervisor's Tokio proxy threads.
#[derive(Clone)]
pub struct Log {
    tx: SyncSender<Msg>,
    dropped: Arc<AtomicU64>,
}

impl Log {
    pub fn open(dir: &Path, max_bytes: u64, keep: usize) -> io::Result<Self> {
        let mut writer = LogWriter::open(dir, max_bytes, keep)?;
        let (tx, rx) = mpsc::sync_channel::<Msg>(LOG_QUEUE_CAPACITY);
        let dropped = Arc::new(AtomicU64::new(0));
        let dropped_bg = dropped.clone();
        std::thread::Builder::new()
            .name("fyrtal-log".to_string())
            .spawn(move || {
                while let Ok(msg) = rx.recv() {
                    let lost = dropped_bg.swap(0, Ordering::Relaxed);
                    if lost > 0 {
                        let notice = format!("logs: dropped {lost} lines (writer backpressure)");
                        let _ = writer.write("supervisor", notice.as_bytes());
                    }
                    match msg {
                        Msg::Line { stream, data } => {
                            let _ = writer.write(stream, &data);
                        }
                        Msg::Flush(ack) => {
                            let _ = writer.file.flush();
                            let _ = ack.send(());
                        }
                    }
                }
            })?;
        Ok(Self { tx, dropped })
    }

    /// Enqueues one line without blocking; drops and counts lines if the queue is full.
    pub fn write(&self, stream: &'static str, line: &[u8]) {
        match self.tx.try_send(Msg::Line { stream, data: line.to_vec() }) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Disconnected(_)) => {}
        }
    }

    /// Waits until all previously queued lines have been written to disk.
    pub fn flush(&self) {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        if self.tx.send(Msg::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.recv_timeout(Duration::from_secs(2));
        }
    }
}

/// Writes one entry, ignoring failures: logging must never stop the pod.
pub fn note(log: &Log, stream: &'static str, message: &str) {
    log.write(stream, message.as_bytes());
}

pub struct LogWriter {
    dir: PathBuf,
    file: File,
    size: u64,
    max_bytes: u64,
    keep: usize,
    last_ts: u64,
}

impl LogWriter {
    pub fn open(dir: &Path, max_bytes: u64, keep: usize) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        let file = open_append(&dir.join("log.jsonl"))?;
        let size = file.metadata()?.len();
        Ok(Self {
            dir: dir.to_path_buf(),
            file,
            size,
            max_bytes,
            keep,
            last_ts: 0,
        })
    }

    /// `stream` is `stdout` or `stderr` for the container, `runtime` for the container
    /// runtime's own output, `mesh` for connections between services, and
    /// `supervisor` for the supervisor's events.
    pub fn write(&mut self, stream: &str, line: &[u8]) -> io::Result<()> {
        // A struct, not a map, so the fields are always written in this order.
        #[derive(serde::Serialize)]
        struct Entry<'a> {
            ts: u64,
            stream: &'a str,
            line: std::borrow::Cow<'a, str>,
        }
        // Keep timestamps non-decreasing across NTP adjustments so Loki never refuses a batch.
        let ts = now_ms().max(self.last_ts);
        self.last_ts = ts;
        let entry = Entry {
            ts,
            stream,
            line: String::from_utf8_lossy(line),
        };
        let mut bytes = serde_json::to_vec(&entry)?;
        bytes.push(b'\n');
        if self.size > 0 && self.size + bytes.len() as u64 > self.max_bytes {
            self.rotate()?;
        }
        self.file.write_all(&bytes)?;
        self.size += bytes.len() as u64;
        Ok(())
    }

    fn rotated(&self, n: usize) -> PathBuf {
        self.dir.join(format!("log.{n}.jsonl"))
    }

    fn rotate(&mut self) -> io::Result<()> {
        let current = self.dir.join("log.jsonl");
        if self.keep == 0 {
            self.file = OpenOptions::new().write(true).truncate(true).mode(0o600).open(&current)?;
        } else {
            // Shift older files up; the oldest is overwritten.
            for n in (1..self.keep).rev() {
                let from = self.rotated(n);
                if from.exists() {
                    fs::rename(&from, self.rotated(n + 1))?;
                }
            }
            fs::rename(&current, self.rotated(1))?;
            self.file = open_append(&current)?;
        }
        self.size = 0;
        Ok(())
    }
}

fn open_append(path: &Path) -> io::Result<File> {
    OpenOptions::new().create(true).append(true).mode(0o600).open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fyrtal-logs-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn lines(path: &Path) -> Vec<serde_json::Value> {
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn writes_json_lines() {
        let dir = temp_dir("basic");
        let mut w = LogWriter::open(&dir, 1 << 20, 3).unwrap();
        w.write("stdout", b"hello").unwrap();
        w.write("stderr", b"bad \xff bytes").unwrap();
        let got = lines(&dir.join("log.jsonl"));
        assert_eq!(got.len(), 2);
        assert_eq!(got[0]["stream"], "stdout");
        assert_eq!(got[0]["line"], "hello");
        assert_eq!(got[1]["line"], "bad \u{fffd} bytes");
        assert!(got[0]["ts"].as_u64().unwrap() > 0);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rotates_and_keeps_a_bounded_number_of_files() {
        let dir = temp_dir("rotate");
        // Each entry is about 60 bytes, so every write after the first rotates.
        let mut w = LogWriter::open(&dir, 80, 2).unwrap();
        for i in 0..5 {
            w.write("stdout", format!("line {i}").as_bytes()).unwrap();
        }
        assert_eq!(lines(&dir.join("log.jsonl"))[0]["line"], "line 4");
        assert_eq!(lines(&dir.join("log.1.jsonl"))[0]["line"], "line 3");
        assert_eq!(lines(&dir.join("log.2.jsonl"))[0]["line"], "line 2");
        assert!(!dir.join("log.3.jsonl").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn appends_to_an_existing_file() {
        let dir = temp_dir("append");
        LogWriter::open(&dir, 1 << 20, 1).unwrap().write("stdout", b"one").unwrap();
        LogWriter::open(&dir, 1 << 20, 1).unwrap().write("stdout", b"two").unwrap();
        assert_eq!(lines(&dir.join("log.jsonl")).len(), 2);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn async_log_writes_and_flushes_without_blocking() {
        let dir = temp_dir("async");
        let log = Log::open(&dir, 1 << 20, 2).unwrap();
        note(&log, "supervisor", "started");
        log.write("stdout", b"hello async");
        log.flush();
        let got = lines(&dir.join("log.jsonl"));
        assert_eq!(got.len(), 2);
        assert_eq!(got[0]["stream"], "supervisor");
        assert_eq!(got[0]["line"], "started");
        assert_eq!(got[1]["stream"], "stdout");
        assert_eq!(got[1]["line"], "hello async");
        fs::remove_dir_all(&dir).unwrap();
    }
}
