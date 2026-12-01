//! Per-pod Unix domain socket control interface (`<runtime_dir>/<pod_id>/control.sock`).
//!
//! Lets `fyrtal-agent` delegate one-shot `exec` commands through the supervisor's
//! `Runtime` abstraction (instead of invoking `podman exec` directly) and wake
//! config reload loops immediately instead of waiting for file polling.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Notify, Semaphore};

use crate::runtime::Runtime;

const MAX_OUTPUT: usize = 64 * 1024;
const MAX_CONCURRENT_REQUESTS: usize = 16;
const EXEC_MARK: &str = "FYRTAL_EXEC";

static NEXT_EXEC_ID: AtomicU64 = AtomicU64::new(1);

/// Binds `path` (removing any stale socket) with `0600` permissions.
pub fn bind(path: &Path) -> Result<UnixListener> {
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path).with_context(|| format!("binding {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("setting permissions on {}", path.display()))?;
    Ok(listener)
}

/// Serves control requests until the task is aborted.
pub async fn serve(
    listener: UnixListener,
    pod_id: String,
    container_name: String,
    rt: Arc<dyn Runtime>,
    reload: Arc<Notify>,
) {
    let slots = Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS));
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let (pod_id, container_name, rt, reload) = (pod_id.clone(), container_name.clone(), rt.clone(), reload.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle(stream, &pod_id, &container_name, &rt, &reload).await;
        });
    }
}

async fn handle(
    stream: UnixStream,
    pod_id: &str,
    container_name: &str,
    rt: &Arc<dyn Runtime>,
    reload: &Arc<Notify>,
) -> Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut line = String::new();
    let mut reader = BufReader::new(read_half.take(64 * 1024));
    let n = tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line)).await??;
    if n == 0 {
        return Ok(());
    }
    let req: Value = match serde_json::from_str(&line) {
        Ok(v) => v,
        Err(_) => {
            write_line(&mut write_half, &json!({ "error": "invalid control request" })).await?;
            return Ok(());
        }
    };
    let answer = match req["op"].as_str() {
        Some("reload") => {
            reload.notify_waiters();
            json!({ "ok": true })
        }
        Some("exec") => exec_in_pod(pod_id, container_name, rt, &req).await,
        _ => json!({ "error": "unknown control operation" }),
    };
    write_line(&mut write_half, &answer).await
}

async fn write_line(w: &mut tokio::net::unix::OwnedWriteHalf, value: &Value) -> Result<()> {
    let mut bytes = serde_json::to_vec(value)?;
    bytes.push(b'\n');
    w.write_all(&bytes).await?;
    w.flush().await?;
    Ok(())
}

async fn exec_in_pod(pod_id: &str, container_name: &str, rt: &Arc<dyn Runtime>, req: &Value) -> Value {
    let command = req["command"].as_str().unwrap_or_default();
    if command.is_empty() {
        return json!({ "error": "no command" });
    }
    let limit = Duration::from_secs(req["timeout_secs"].as_u64().unwrap_or(30).clamp(1, 60));
    let tag = format!("{pod_id}-{}-{}", std::process::id(), NEXT_EXEC_ID.fetch_add(1, Ordering::Relaxed));
    let argv = vec!["sh".to_string(), "-c".to_string(), command.to_string()];
    let mut child = match rt
        .exec_with_env(container_name, &[(EXEC_MARK, tag.clone())], &argv)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return json!({ "error": format!("cannot run the command: {e}") }),
    };
    let read_capped = |stream: Option<tokio::process::ChildStdout>| async move {
        let mut buf = Vec::new();
        if let Some(s) = stream {
            let _ = s.take((MAX_OUTPUT + 1) as u64).read_to_end(&mut buf).await;
        }
        buf
    };
    let read_err_capped = |stream: Option<tokio::process::ChildStderr>| async move {
        let mut buf = Vec::new();
        if let Some(s) = stream {
            let _ = s.take((MAX_OUTPUT + 1) as u64).read_to_end(&mut buf).await;
        }
        buf
    };
    let out_fut = read_capped(child.stdout.take());
    let err_fut = read_err_capped(child.stderr.take());
    let run = async { tokio::join!(out_fut, err_fut, child.wait()) };
    match tokio::time::timeout(limit, run).await {
        Ok((stdout, stderr, Ok(status))) => {
            let text = |bytes: &[u8]| String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_OUTPUT)]).into_owned();
            json!({
                "pod": pod_id,
                "exit_code": status.code(),
                "stdout": text(&stdout),
                "stderr": text(&stderr),
                "truncated": stdout.len() > MAX_OUTPUT || stderr.len() > MAX_OUTPUT,
                "timed_out": false,
            })
        }
        Ok((_, _, Err(e))) => json!({ "error": format!("cannot run the command: {e}") }),
        Err(_) => {
            let _ = child.kill().await;
            sweep_marked(EXEC_MARK, &tag).await;
            json!({
                "pod": pod_id,
                "exit_code": null,
                "stdout": "",
                "stderr": "",
                "truncated": false,
                "timed_out": true,
            })
        }
    }
}

/// Kills any container-side processes carrying `mark=id` in `/proc/<pid>/environ`
/// when killing the host-side runtime client leaves them behind.
#[cfg(target_os = "linux")]
pub async fn sweep_marked(mark: &str, id: &str) {
    let needle = format!("{mark}={id}");
    let marked = || -> Vec<i32> {
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
            .filter(|pid| {
                std::fs::read(format!("/proc/{pid}/environ"))
                    .map(|env| env.split(|b| *b == 0).any(|v| v == needle.as_bytes()))
                    .unwrap_or(false)
            })
            .collect()
    };
    for signal in [libc::SIGTERM, libc::SIGKILL] {
        let found = marked();
        if found.is_empty() {
            return;
        }
        for pid in found {
            // SAFETY: delivering a signal to a PID verified to hold our unique marker.
            unsafe { libc::kill(pid, signal) };
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

#[cfg(not(target_os = "linux"))]
pub async fn sweep_marked(_mark: &str, _id: &str) {}

#[cfg(test)]
mod tests {
    use super::*;
    use fyrtal_spec::pod::PodSpec;
    use tokio::process::Command;

    struct EchoRuntime;
    impl Runtime for EchoRuntime {
        fn image_exists<'a>(&'a self, _: &'a str) -> crate::runtime::BoxFuture<'a, Result<bool>> {
            Box::pin(async { Ok(true) })
        }
        fn pull_image<'a>(
            &'a self,
            _: &'a str,
            _: Option<&'a crate::supervisor::RegistryAuth>,
            _: &'a Path,
            _: &'a crate::logs::Log,
        ) -> crate::runtime::BoxFuture<'a, Result<()>> {
            Box::pin(async { Ok(()) })
        }
        fn run(
            &self,
            _: &PodSpec,
            _: &str,
            _: &str,
            _: &Path,
            _: &[String],
            _: &[(std::path::PathBuf, String)],
        ) -> Result<Command> {
            Ok(Command::new("true"))
        }
        fn exec_with_env(&self, _: &str, env: &[(&str, String)], argv: &[String]) -> Command {
            let mut c = Command::new(&argv[0]);
            for (k, v) in env {
                c.env(k, v);
            }
            c.args(&argv[1..]);
            c
        }
        fn stop<'a>(&'a self, _: &'a str, _: u64) -> crate::runtime::BoxFuture<'a, ()> {
            Box::pin(async {})
        }
        fn remove<'a>(&'a self, _: &'a str) -> crate::runtime::BoxFuture<'a, ()> {
            Box::pin(async {})
        }
        fn cgroup_dir<'a>(&'a self, _: &'a str) -> crate::runtime::BoxFuture<'a, Option<std::path::PathBuf>> {
            Box::pin(async { None })
        }
        fn oom_killed<'a>(&'a self, _: &'a str) -> crate::runtime::BoxFuture<'a, bool> {
            Box::pin(async { false })
        }
    }

    async fn ask(sock: &Path, req: Value) -> Value {
        let mut s = UnixStream::connect(sock).await.unwrap();
        let mut bytes = serde_json::to_vec(&req).unwrap();
        bytes.push(b'\n');
        s.write_all(&bytes).await.unwrap();
        let mut line = String::new();
        BufReader::new(s).read_line(&mut line).await.unwrap();
        serde_json::from_str(&line).unwrap()
    }

    #[tokio::test]
    async fn control_socket_handles_exec_and_reload() {
        let dir = std::env::temp_dir().join(format!("fyrtal-ctl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("control.sock");
        let listener = bind(&sock).unwrap();
        let reload = Arc::new(Notify::new());
        let rt: Arc<dyn Runtime> = Arc::new(EchoRuntime);
        let server = tokio::spawn(serve(listener, "web-1".into(), "fy-web-1".into(), rt, reload.clone()));

        let notified = reload.notified();
        let resp = ask(&sock, json!({ "op": "reload" })).await;
        assert_eq!(resp["ok"], true);
        tokio::time::timeout(Duration::from_secs(1), notified).await.unwrap();

        let resp = ask(&sock, json!({ "op": "exec", "command": "echo hi-control; echo err >&2; exit 3", "timeout_secs": 5 })).await;
        assert_eq!(resp["pod"], "web-1");
        assert_eq!(resp["exit_code"], 3);
        assert_eq!(resp["stdout"], "hi-control\n");
        assert_eq!(resp["stderr"], "err\n");
        assert_eq!(resp["timed_out"], false);

        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
