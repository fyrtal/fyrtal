//! Per-function JSONL log writer compatible with `fyrtal-supervisor` and `fyrtal-agent`'s `logtail`.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde_json::json;

const MAX_LINE_BYTES: usize = 16 * 1024;

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Thread-safe JSONL log sink for one function.
#[derive(Clone)]
pub struct FunctionLog {
    inner: Arc<Mutex<LogInner>>,
}

struct LogInner {
    path: PathBuf,
    file: File,
    written: u64,
    max_bytes: u64,
    keep: usize,
}

impl FunctionLog {
    pub fn open(dir: &Path, fn_id: &str, max_bytes: u64, keep: usize) -> Result<Self> {
        fs::create_dir_all(dir).with_context(|| format!("creating log dir {}", dir.display()))?;
        let path = dir.join(format!("{fn_id}.jsonl"));
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .with_context(|| format!("opening {}", path.display()))?;
        let written = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            inner: Arc::new(Mutex::new(LogInner {
                path,
                file,
                written,
                max_bytes: max_bytes.max(64 * 1024),
                keep: keep.max(1),
            })),
        })
    }

    pub fn write_line(&self, stream: &str, line: &str) {
        let trimmed = if line.len() > MAX_LINE_BYTES {
            &line[..line.floor_char_boundary(MAX_LINE_BYTES)]
        } else {
            line
        };
        let rec = json!({
            "ts": now_ms(),
            "stream": stream,
            "line": trimmed,
        });
        let mut encoded = rec.to_string();
        encoded.push('\n');
        let Ok(mut guard) = self.inner.lock() else { return };
        if guard.written + (encoded.len() as u64) > guard.max_bytes {
            let _ = rotate(&mut guard);
        }
        if guard.file.write_all(encoded.as_bytes()).is_ok() {
            guard.written += encoded.len() as u64;
        }
    }

    pub fn write_chunk(&self, stream: &str, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let text = String::from_utf8_lossy(bytes);
        for line in text.lines() {
            if !line.is_empty() {
                self.write_line(stream, line);
            }
        }
    }
}

/// Path of the `n`th rotated file: `<fn_id>.<n>.jsonl`, the naming `fyrtal-agent`'s
/// `logtail::tail_function` reads (and the one pod supervisors use: `log.1.jsonl`).
fn rotated_path(path: &Path, n: usize) -> PathBuf {
    path.with_extension(format!("{n}.jsonl"))
}

fn rotate(inner: &mut LogInner) -> Result<()> {
    for i in (1..inner.keep).rev() {
        let from = rotated_path(&inner.path, i);
        let to = rotated_path(&inner.path, i + 1);
        if from.exists() {
            let _ = fs::rename(&from, &to);
        }
    }
    let first = rotated_path(&inner.path, 1);
    let _ = fs::rename(&inner.path, &first);
    inner.file = OpenOptions::new().create(true).write(true).truncate(true).open(&inner.path)?;
    inner.written = 0;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotates_to_the_names_the_agent_tails() {
        let dir = tempfile::TempDir::new().unwrap();
        let log = FunctionLog::open(dir.path(), "fn-hooks-0123456789", 64 * 1024, 2).unwrap();
        let line = "x".repeat(1024);
        // Three files' worth: the live file, `.1.jsonl` and `.2.jsonl` all exist afterwards.
        for _ in 0..200 {
            log.write_line("stdout", &line);
        }
        assert!(dir.path().join("fn-hooks-0123456789.jsonl").exists());
        assert!(dir.path().join("fn-hooks-0123456789.1.jsonl").exists());
        assert!(dir.path().join("fn-hooks-0123456789.2.jsonl").exists());
        assert!(!dir.path().join("fn-hooks-0123456789.3.jsonl").exists(), "keep = 2 bounds the rotated files");
        assert!(!dir.path().join("fn-hooks-0123456789.jsonl.1").exists());
    }
}
