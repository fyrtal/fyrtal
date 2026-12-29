//! The last lines of a pod's log, for someone looking at it in the console.
//!
//! The files are read from their end, a block at a time, until enough lines
//! are in hand. What a request costs then depends on how many lines it asks
//! for, not on how much the pod has written: a log file may hold ten megabytes,
//! and a console that shows one asks again every few seconds.
//!
//! `log.jsonl` is the file being written; `log.1.jsonl` is the one before it,
//! read only when the first does not hold enough, so a pod that has just
//! rotated still shows a full window. Nothing here takes the agent's lock on
//! its pods: only the directory's path is needed.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use serde_json::{json, Value};

const BLOCK: usize = 64 * 1024;
/// One request reads at most this much, however long the lines are.
const MAX_BYTES: usize = 8 * 1024 * 1024;

/// Whether `id` can only name a pod's own directory.
fn safe(id: &str) -> bool {
    !id.is_empty() && id.len() <= 80 && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The last `want` whole lines of a file, oldest first, reading at most `budget` bytes.
/// A line still being written, with no line break after it, is left out.
fn last_lines(path: &Path, want: usize, budget: &mut usize) -> Vec<Vec<u8>> {
    let Ok(mut file) = File::open(path) else {
        return Vec::new();
    };
    let Ok(len) = file.metadata().map(|m| m.len()) else {
        return Vec::new();
    };
    let mut pos = len;
    // Blocks as read, newest first.
    let mut blocks: Vec<Vec<u8>> = Vec::new();
    let mut breaks = 0usize;
    // One more line break than lines wanted: the one that ends the line before them.
    while pos > 0 && breaks <= want && *budget > 0 {
        let take = BLOCK.min(pos as usize).min(*budget);
        pos -= take as u64;
        let mut block = vec![0u8; take];
        if file.seek(SeekFrom::Start(pos)).is_err() || file.read_exact(&mut block).is_err() {
            break;
        }
        *budget -= take;
        breaks += block.iter().filter(|b| **b == b'\n').count();
        blocks.push(block);
    }
    let mut bytes = Vec::with_capacity(blocks.iter().map(Vec::len).sum());
    for block in blocks.iter().rev() {
        bytes.extend_from_slice(block);
    }
    let mut pieces: Vec<&[u8]> = bytes.split(|b| *b == b'\n').collect();
    // After the last line break: nothing, or a line not finished yet.
    pieces.pop();
    // Unless the file was read from its start, the first piece began before what was read.
    if pos > 0 && !pieces.is_empty() {
        pieces.remove(0);
    }
    let skip = pieces.len().saturating_sub(want);
    pieces[skip..].iter().filter(|p| !p.is_empty()).map(|p| p.to_vec()).collect()
}

/// The answer to a request for the last `lines` lines of pod `id`, whose directory is under `pods_dir`.
#[allow(dead_code)]
pub fn tail(pods_dir: &Path, id: &str, lines: usize) -> Value {
    tail_opts(pods_dir, id, lines, false)
}

/// The last `lines` JSONL entries of a serverless function `id` written by `fyrtal-wasm`.
pub fn tail_function(logs_dir: &Path, id: &str, lines: usize) -> Value {
    if !safe(id) {
        return json!({ "error": "not a function id" });
    }
    let mut budget = MAX_BYTES;
    let mut raw = last_lines(&logs_dir.join(format!("{id}.jsonl")), lines, &mut budget);
    if raw.len() < lines {
        let mut older = last_lines(&logs_dir.join(format!("{id}.1.jsonl")), lines - raw.len(), &mut budget);
        older.append(&mut raw);
        raw = older;
    }
    let entries: Vec<Value> = raw.iter().filter_map(|l| serde_json::from_slice(l).ok()).collect();
    json!({ "pod": id, "lines": entries })
}

/// Like [`tail`], or when `previous` is true, returns up to `lines` entries from the
/// container run that ended at the most recent supervisor exit marker.
pub fn tail_opts(pods_dir: &Path, id: &str, lines: usize, previous: bool) -> Value {
    // The id comes from the control plane; it still must not be able to name another path.
    if !safe(id) {
        return json!({ "error": "not a pod id" });
    }
    let logs = pods_dir.join(id).join("logs");
    let mut budget = MAX_BYTES;
    let scan = if previous { lines.saturating_add(2000).min(10_000) } else { lines };
    let mut raw = last_lines(&logs.join("log.jsonl"), scan, &mut budget);
    if raw.len() < scan {
        let mut older = last_lines(&logs.join("log.1.jsonl"), scan - raw.len(), &mut budget);
        older.append(&mut raw);
        raw = older;
    }
    let entries: Vec<Value> = raw.iter().filter_map(|l| serde_json::from_slice(l).ok()).collect();
    if !previous {
        return json!({ "pod": id, "lines": entries });
    }
    // Find the latest supervisor exit marker and slice back to the start of that container run.
    let is_exit = |e: &Value| {
        e["stream"].as_str() == Some("supervisor")
            && e["line"].as_str().is_some_and(|s| s.starts_with("container exited with code "))
    };
    let is_start = |e: &Value| {
        e["stream"].as_str() == Some("supervisor")
            && e["line"].as_str().is_some_and(|s| s.starts_with("starting container from "))
    };
    let Some(end_idx) = entries.iter().rposition(is_exit) else {
        return json!({ "pod": id, "previous": true, "lines": [] });
    };
    let start_idx = entries[..end_idx]
        .iter()
        .rposition(is_start)
        .unwrap_or(0);
    let window = &entries[start_idx..=end_idx];
    let skip = window.len().saturating_sub(lines);
    json!({ "pod": id, "previous": true, "lines": &window[skip..] })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("fyrtal-logtail-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("web-1/logs")).unwrap();
        dir
    }

    fn write(dir: &Path, file: &str, range: std::ops::Range<usize>, pad: usize) {
        let mut f = File::create(dir.join("web-1/logs").join(file)).unwrap();
        for i in range {
            writeln!(f, r#"{{"ts":{i},"stream":"stdout","line":"line {i} {}"}}"#, "x".repeat(pad)).unwrap();
        }
    }

    fn numbers(answer: &Value) -> Vec<u64> {
        answer["lines"].as_array().unwrap().iter().map(|l| l["ts"].as_u64().unwrap()).collect()
    }

    #[test]
    fn the_last_lines_come_back_in_order() {
        let d = dir("order");
        write(&d, "log.jsonl", 0..1000, 0);
        assert_eq!(numbers(&tail(&d, "web-1", 5)), vec![995, 996, 997, 998, 999]);
        assert_eq!(numbers(&tail(&d, "web-1", 2000)).len(), 1000, "no more than there are");
        assert_eq!(numbers(&tail(&d, "web-1", 1)), vec![999]);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn lines_longer_than_a_block_and_a_window_across_blocks() {
        let d = dir("blocks");
        // Each line is about 100 KB, more than one block.
        write(&d, "log.jsonl", 0..20, 100_000);
        assert_eq!(numbers(&tail(&d, "web-1", 3)), vec![17, 18, 19]);
        // Many short lines, so the window spans several blocks.
        write(&d, "log.jsonl", 0..20_000, 20);
        let got = numbers(&tail(&d, "web-1", 5000));
        assert_eq!((got.len(), got[0], got[4999]), (5000, 15_000, 19_999));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_pod_that_just_rotated_still_shows_a_full_window() {
        let d = dir("rotated");
        write(&d, "log.1.jsonl", 0..100, 0);
        write(&d, "log.jsonl", 100..103, 0);
        assert_eq!(numbers(&tail(&d, "web-1", 6)), vec![97, 98, 99, 100, 101, 102]);
        assert_eq!(numbers(&tail(&d, "web-1", 2)), vec![101, 102], "the older file is not opened when the newer has enough");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_line_being_written_and_a_broken_one_are_left_out() {
        let d = dir("partial");
        write(&d, "log.jsonl", 0..3, 0);
        let mut f = std::fs::OpenOptions::new().append(true).open(d.join("web-1/logs/log.jsonl")).unwrap();
        f.write_all(b"not json\n{\"ts\":3,\"stream\":\"stdout\",\"line\":\"half").unwrap();
        assert_eq!(numbers(&tail(&d, "web-1", 10)), vec![0, 1, 2]);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn little_is_read_of_a_large_file() {
        let d = dir("large");
        // About 12 MB.
        write(&d, "log.jsonl", 0..120_000, 60);
        let mut budget = MAX_BYTES;
        let lines = last_lines(&d.join("web-1/logs/log.jsonl"), 200, &mut budget);
        assert_eq!(lines.len(), 200);
        assert!(MAX_BYTES - budget <= 2 * BLOCK, "{} bytes read for 200 lines", MAX_BYTES - budget);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn previous_crash_log_returns_last_exited_run() {
        let d = dir("previous");
        {
            let mut f = File::create(d.join("web-1/logs/log.jsonl")).unwrap();
            writeln!(f, r#"{{"ts":1,"stream":"supervisor","line":"starting container from app:1"}}"#).unwrap();
            writeln!(f, r#"{{"ts":2,"stream":"stdout","line":"booting run 1"}}"#).unwrap();
            writeln!(f, r#"{{"ts":3,"stream":"stderr","line":"panic: boom"}}"#).unwrap();
            writeln!(f, r#"{{"ts":4,"stream":"supervisor","line":"container exited with code 1"}}"#).unwrap();
            writeln!(f, r#"{{"ts":5,"stream":"supervisor","line":"restarting in 1s"}}"#).unwrap();
            writeln!(f, r#"{{"ts":6,"stream":"supervisor","line":"starting container from app:1"}}"#).unwrap();
            writeln!(f, r#"{{"ts":7,"stream":"stdout","line":"booting run 2"}}"#).unwrap();
        }
        let prev = tail_opts(&d, "web-1", 200, true);
        assert_eq!(numbers(&prev), vec![1, 2, 3, 4]);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn no_log_and_no_such_pod() {
        let d = dir("none");
        assert_eq!(tail(&d, "web-1", 10)["lines"], json!([]));
        assert_eq!(tail(&d, "gone-9", 10)["lines"], json!([]));
        assert!(tail(&d, "../etc", 10)["error"].is_string());
        assert!(tail(&d, "", 10)["error"].is_string());
        std::fs::remove_dir_all(d).unwrap();
    }
}
