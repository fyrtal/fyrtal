//! Local Unix domain control socket (`<runtime_dir>/control.sock`) for on-demand
//! and cron-triggered function invocations from `fyrtal-agent`.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use anyhow::Result;
use bytes::Bytes;
use http::header::HOST;
use http::{HeaderName, HeaderValue, Method, Request};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use wasmtime::component::Linker;

use crate::engine::WasmEngine;
use crate::runtime::{self, HostState};
use crate::serve::SharedRouter;

const MAX_CTRL_BODY: usize = 64 * 1024;

#[derive(Deserialize)]
struct ControlRequest {
    op: String,
    function: String,
    #[serde(default = "default_method")]
    method: String,
    #[serde(default = "default_path")]
    path: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    body: String,
}

fn default_method() -> String {
    "POST".to_string()
}
fn default_path() -> String {
    "/.fyrtal/cron".to_string()
}

#[derive(Serialize)]
struct ControlResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Serves newline-delimited JSON commands on `<path>` until cancelled.
pub async fn run_control_socket(
    path: PathBuf,
    router: SharedRouter,
    engine: WasmEngine,
    linker: Arc<Linker<HostState>>,
) -> Result<()> {
    let _ = fs::remove_file(&path);
    let listener = UnixListener::bind(&path)?;
    // Mode 0660 so `fyrtal-agent` (root or shared group) can invoke functions cleanly.
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o660));
    loop {
        let (stream, _) = listener.accept().await?;
        let router = Arc::clone(&router);
        let engine = engine.clone();
        let linker = Arc::clone(&linker);
        tokio::spawn(async move {
            let _ = handle_conn(stream, router, engine, linker).await;
        });
    }
}

async fn handle_conn(
    stream: UnixStream,
    router: SharedRouter,
    engine: WasmEngine,
    linker: Arc<Linker<HostState>>,
) -> Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n == 0 {
        return Ok(());
    }
    let started = Instant::now();
    let reply = match serde_json::from_str::<ControlRequest>(&line) {
        Ok(req) if req.op == "invoke" => {
            invoke_local(&req, &router, &engine, &linker, started).await
        }
        Ok(req) => ControlResponse {
            ok: false,
            status: None,
            duration_ms: started.elapsed().as_millis() as u64,
            body: None,
            error: Some(format!("unknown control op {:?}", req.op)),
        },
        Err(e) => ControlResponse {
            ok: false,
            status: None,
            duration_ms: started.elapsed().as_millis() as u64,
            body: None,
            error: Some(format!("invalid control request: {e}")),
        },
    };
    let mut encoded = serde_json::to_vec(&reply)?;
    encoded.push(b'\n');
    write_half.write_all(&encoded).await?;
    write_half.flush().await?;
    Ok(())
}

async fn invoke_local(
    req: &ControlRequest,
    router: &SharedRouter,
    engine: &WasmEngine,
    linker: &Linker<HostState>,
    started: Instant,
) -> ControlResponse {
    let table = router.read().unwrap().clone();
    let func = table.functions.get(&req.function).cloned().or_else(|| {
        table
            .functions
            .values()
            .find(|f| f.spec.name == req.function && !table.standby.contains(&f.spec.id))
            .cloned()
    });
    let Some(func) = func else {
        return ControlResponse {
            ok: false,
            status: None,
            duration_ms: started.elapsed().as_millis() as u64,
            body: None,
            error: Some(format!("function {:?} is not loaded on this host", req.function)),
        };
    };

    let method = Method::from_bytes(req.method.as_bytes()).unwrap_or(Method::POST);
    let path = if req.path.starts_with('/') {
        req.path.clone()
    } else {
        format!("/{}", req.path)
    };
    let mut builder = Request::builder().method(method).uri(path);
    for (k, v) in &req.headers {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            builder = builder.header(hn, hv);
        }
    }
    // `wasi:http` refuses an incoming request that has neither a URI authority nor a
    // `Host` header, and a control-socket request has only a path: name the function itself.
    if !builder.headers_ref().is_some_and(|h| h.contains_key(HOST)) {
        if let Ok(hv) = HeaderValue::from_str(&func.spec.identity) {
            builder = builder.header(HOST, hv);
        }
    }
    let http_req = match builder.body(Bytes::from(req.body.clone())) {
        Ok(r) => r,
        Err(e) => {
            return ControlResponse {
                ok: false,
                status: None,
                duration_ms: started.elapsed().as_millis() as u64,
                body: None,
                error: Some(format!("building request: {e}")),
            };
        }
    };

    match runtime::invoke(engine, linker, &func, http_req).await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let raw = resp.into_body();
            let truncated = &raw[..raw.len().min(MAX_CTRL_BODY)];
            ControlResponse {
                ok: (200..400).contains(&status),
                status: Some(status),
                duration_ms: started.elapsed().as_millis() as u64,
                body: Some(String::from_utf8_lossy(truncated).into_owned()),
                error: None,
            }
        }
        Err(e) => ControlResponse {
            ok: false,
            status: None,
            duration_ms: started.elapsed().as_millis() as u64,
            body: None,
            error: Some(format!("{e:#}")),
        },
    }
}
