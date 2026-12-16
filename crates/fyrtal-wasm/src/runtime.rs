//! Per-request WASI 0.2 HTTP function execution with memory, timeout, and concurrency bounds.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use bytes::Bytes;
use fyrtal_spec::func::FunctionSpec;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use tokio::sync::Semaphore;
use wasmtime::component::{Component, Linker, ResourceTable};
use wasmtime::{ResourceLimiter, Store, StoreLimits, StoreLimitsBuilder, UpdateDeadline};
use wasmtime_wasi::p2::pipe::MemoryOutputPipe;
use wasmtime_wasi::{WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};
use wasmtime_wasi_http::p2::bindings::Proxy;
use wasmtime_wasi_http::{
    RequestOptions, WasiBody, WasiHttpCtx, WasiHttpCtxView, WasiHttpHooks, WasiHttpView,
};

use crate::data::{
    DataBindings, PostgresHost, QueryResult, RedisHost, RedisValue, SqliteHost, SqliteQueryResult,
};
use crate::engine::WasmEngine;
use crate::logs::FunctionLog;
use crate::outbound::OutboundPolicy;

const MAX_STDOUT_BYTES: usize = 64 * 1024;
/// Largest body a guest may send to, or receive from, a dependency or an `egress:` origin.
pub const MAX_OUTBOUND_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Largest request body a function is handed and largest response body it may return. Both
/// are held in the daemon's memory, which every tenant on the host shares.
pub const MAX_BODY_BYTES: usize = 10 * 1024 * 1024;

/// Reads `body` to its end, or fails once it has produced more than `max` bytes.
/// `Ok(None)` means the limit was passed.
pub async fn collect_limited<B>(body: B, max: usize) -> Result<Option<Bytes>>
where
    B: hyper::body::Body,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    match Limited::new(body, max).collect().await {
        Ok(all) => Ok(Some(all.to_bytes())),
        Err(e) if e.downcast_ref::<LengthLimitError>().is_some() => Ok(None),
        Err(e) => Err(anyhow!("reading body: {e}")),
    }
}

/// The store's limits, remembering whether the guest was ever refused memory: that is what
/// tells a function that ran out of memory from one that failed for its own reasons.
struct Limits {
    inner: StoreLimits,
    refused: Arc<AtomicBool>,
}

impl ResourceLimiter for Limits {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> std::result::Result<bool, wasmtime::Error> {
        let allowed = self.inner.memory_growing(current, desired, maximum)?;
        if !allowed {
            self.refused.store(true, Ordering::Relaxed);
        }
        Ok(allowed)
    }
    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> std::result::Result<bool, wasmtime::Error> {
        let allowed = self.inner.table_growing(current, desired, maximum)?;
        if !allowed {
            self.refused.store(true, Ordering::Relaxed);
        }
        Ok(allowed)
    }
    fn instances(&self) -> usize {
        self.inner.instances()
    }
    fn tables(&self) -> usize {
        self.inner.tables()
    }
    fn memories(&self) -> usize {
        self.inner.memories()
    }
}

/// Runtime metrics tracked per loaded function.
#[derive(Default)]
pub struct FunctionStats {
    pub requests_total: AtomicU64,
    pub errors_total: AtomicU64,
    pub timeouts_total: AtomicU64,
    pub oom_total: AtomicU64,
    pub duration_us_total: AtomicU64,
}

/// Ready-to-invoke function loaded in `fyrtal-wasm`.
pub struct LoadedFunction {
    pub spec: FunctionSpec,
    pub digest: String,
    pub component: Arc<Component>,
    pub secrets: BTreeMap<String, String>,
    pub outbound: OutboundPolicy,
    pub data: DataBindings,
    pub allowed_callers: Vec<String>,
    pub semaphore: Arc<Semaphore>,
    pub log: Option<FunctionLog>,
    pub stats: Arc<FunctionStats>,
}

/// Per-invocation Wasmtime store state.
pub struct HostState {
    wasi: WasiCtx,
    http: WasiHttpCtx,
    table: ResourceTable,
    limits: Limits,
    outbound: OutboundHooks,
    data: DataBindings,
}

struct OutboundHooks(OutboundPolicy);

impl PostgresHost for HostState {
    async fn query(
        &mut self,
        binding: String,
        sql: String,
        params: Vec<Option<String>>,
    ) -> Result<QueryResult, String> {
        self.data
            .pg_query(&binding, &sql, &params)
            .await
            .map_err(|e| format!("{e:#}"))
    }

    async fn execute(
        &mut self,
        binding: String,
        sql: String,
        params: Vec<Option<String>>,
    ) -> Result<u64, String> {
        self.data
            .pg_query(&binding, &sql, &params)
            .await
            .map(|r| r.rows_affected)
            .map_err(|e| format!("{e:#}"))
    }
}

impl RedisHost for HostState {
    async fn execute(
        &mut self,
        binding: String,
        command: String,
        args: Vec<Vec<u8>>,
    ) -> Result<RedisValue, String> {
        self.data
            .redis_execute(&binding, &command, &args)
            .await
            .map_err(|e| format!("{e:#}"))
    }

    async fn get(&mut self, binding: String, key: String) -> Result<Option<String>, String> {
        match self
            .data
            .redis_execute(&binding, "GET", &[key.into_bytes()])
            .await
            .map_err(|e| format!("{e:#}"))?
        {
            RedisValue::Nil => Ok(None),
            RedisValue::Bulk(b) => Ok(Some(String::from_utf8_lossy(&b).into_owned())),
            RedisValue::Ok(s) => Ok(Some(s)),
            RedisValue::Int(n) => Ok(Some(n.to_string())),
            other => Err(format!("unexpected GET reply: {other:?}")),
        }
    }

    async fn set(
        &mut self,
        binding: String,
        key: String,
        val: String,
        ttl_secs: Option<u64>,
    ) -> Result<(), String> {
        let mut args = vec![key.into_bytes(), val.into_bytes()];
        if let Some(ttl) = ttl_secs {
            args.push(b"EX".to_vec());
            args.push(ttl.to_string().into_bytes());
        }
        self.data
            .redis_execute(&binding, "SET", &args)
            .await
            .map(|_| ())
            .map_err(|e| format!("{e:#}"))
    }

    async fn del(&mut self, binding: String, keys: Vec<String>) -> Result<u64, String> {
        if keys.is_empty() {
            return Ok(0);
        }
        let args: Vec<Vec<u8>> = keys.into_iter().map(String::into_bytes).collect();
        match self
            .data
            .redis_execute(&binding, "DEL", &args)
            .await
            .map_err(|e| format!("{e:#}"))?
        {
            RedisValue::Int(n) => Ok(n.max(0) as u64),
            other => Err(format!("unexpected DEL reply: {other:?}")),
        }
    }
}

impl SqliteHost for HostState {
    async fn query(
        &mut self,
        binding: String,
        sql: String,
        params: Vec<Option<String>>,
    ) -> Result<SqliteQueryResult, String> {
        self.data
            .sqlite_query(&binding, &sql, &params)
            .await
            .map_err(|e| format!("{e:#}"))
    }

    async fn execute(
        &mut self,
        binding: String,
        sql: String,
        params: Vec<Option<String>>,
    ) -> Result<u64, String> {
        self.data
            .sqlite_query(&binding, &sql, &params)
            .await
            .map(|r| r.rows_affected)
            .map_err(|e| format!("{e:#}"))
    }
}

impl WasiView for HostState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

impl WasiHttpView for HostState {
    fn http(&mut self) -> WasiHttpCtxView<'_> {
        WasiHttpCtxView {
            ctx: &mut self.http,
            table: &mut self.table,
            hooks: &mut self.outbound,
        }
    }
}

impl WasiHttpHooks for OutboundHooks {
    /// Intercepts every outbound HTTP request from the Wasm guest so `uses:` calls
    /// go over project mTLS and external calls are strictly gated by `egress:` + SSRF filter.
    fn send_request(
        &mut self,
        request: http::Request<WasiBody>,
        options: Option<RequestOptions>,
        _fut: Box<dyn std::future::Future<Output = std::result::Result<(), wasmtime_wasi_http::Error>> + Send>,
    ) -> Box<
        dyn std::future::Future<
                Output = wasmtime_wasi_http::Result<(
                    http::Response<WasiBody>,
                    Box<dyn std::future::Future<Output = std::result::Result<(), wasmtime_wasi_http::Error>> + Send>,
                )>,
            > + Send,
    > {
        let policy = self.0.clone();
        let timeout = options
            .and_then(|o| o.first_byte_timeout)
            .unwrap_or(Duration::from_secs(60));
        Box::new(async move {
            let (parts, body) = request.into_parts();
            let collected = match collect_limited(body, MAX_OUTBOUND_BODY_BYTES).await {
                Ok(Some(c)) => c,
                Ok(None) => {
                    return Err(wasmtime_wasi_http::Error::HttpRequestBodySize(Some(
                        MAX_OUTBOUND_BODY_BYTES as u64,
                    )));
                }
                Err(e) => {
                    return Err(wasmtime_wasi_http::Error::InternalError(Some(format!(
                        "outbound request: {e}"
                    ))));
                }
            };
            let flat_req = Request::from_parts(parts, collected);
            let call = tokio::time::timeout(timeout, policy.send(flat_req)).await;
            match call {
                Ok(Ok(resp)) => {
                    let (rparts, rbytes) = resp.into_parts();
                    let boxed: WasiBody = Full::new(rbytes)
                        .map_err(|never| match never {})
                        .boxed_unsync();
                    let hyper_resp = Response::from_parts(rparts, boxed);
                    Ok((
                        hyper_resp,
                        Box::new(async { Ok(()) })
                            as Box<dyn std::future::Future<Output = _> + Send>,
                    ))
                }
                Ok(Err(e)) => {
                    if e.downcast_ref::<crate::outbound::Denied>().is_some() {
                        Err(wasmtime_wasi_http::Error::HttpRequestDenied)
                    } else if e.downcast_ref::<crate::outbound::ResponseTooLarge>().is_some() {
                        Err(wasmtime_wasi_http::Error::HttpResponseBodySize(Some(
                            MAX_OUTBOUND_BODY_BYTES as u64,
                        )))
                    } else {
                        Err(wasmtime_wasi_http::Error::ConnectionRefused)
                    }
                }
                Err(_) => Err(wasmtime_wasi_http::Error::ConnectionTimeout),
            }
        })
    }
}

/// Checks, without running it, that `component` is a `wasi:http/proxy` this host can serve:
/// every import is one the host provides and the incoming handler is exported.
pub fn check_component(linker: &Linker<HostState>, component: &Component) -> Result<()> {
    let pre = linker
        .instantiate_pre(component)
        .map_err(|e| anyhow!("the component imports an interface this runtime does not provide: {e:#}"))?;
    wasmtime_wasi_http::p2::bindings::ProxyPre::new(pre)
        .map_err(|e| anyhow!("the component does not export wasi:http/incoming-handler: {e:#}"))?;
    Ok(())
}

/// Invokes a loaded `wasi:http/proxy` function with strict memory, timeout, and concurrency bounds.
pub async fn invoke(
    engine: &WasmEngine,
    linker: &Linker<HostState>,
    func: &LoadedFunction,
    req: Request<Bytes>,
) -> Result<Response<Bytes>> {
    let started = Instant::now();
    func.stats.requests_total.fetch_add(1, Ordering::Relaxed);

    let _permit = match func.semaphore.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            func.stats.errors_total.fetch_add(1, Ordering::Relaxed);
            return Ok(Response::builder()
                .status(StatusCode::TOO_MANY_REQUESTS)
                .header("content-type", "text/plain; charset=utf-8")
                .body(Bytes::from_static(b"function concurrency limit reached\n"))?);
        }
    };

    let stdout_pipe = MemoryOutputPipe::new(MAX_STDOUT_BYTES);
    let stderr_pipe = MemoryOutputPipe::new(MAX_STDOUT_BYTES);

    let mut wasi_builder = WasiCtxBuilder::new();
    wasi_builder.stdout(stdout_pipe.clone());
    wasi_builder.stderr(stderr_pipe.clone());
    for (k, v) in &func.spec.env {
        wasi_builder.env(k, v);
    }
    for name in &func.spec.secrets {
        // Keep internal host-managed database passwords out of guest env vars;
        // guests access databases strictly through `fyrtal:data/{postgres,redis}`.
        if name.starts_with("FYRTAL_DB_PASSWORD_") {
            continue;
        }
        if let Some(val) = func.secrets.get(name) {
            wasi_builder.env(name, val);
        }
    }

    let max_bytes = (func.spec.max_memory_mb as usize) * 1024 * 1024;
    let limits = StoreLimitsBuilder::new()
        .memory_size(max_bytes)
        .table_elements(100_000)
        .instances(16)
        .tables(16)
        .memories(4)
        .build();

    let out_of_memory = Arc::new(AtomicBool::new(false));
    let timed_out = Arc::new(AtomicBool::new(false));
    let too_large = Arc::new(AtomicBool::new(false));
    let state = HostState {
        wasi: wasi_builder.build(),
        http: WasiHttpCtx::new(),
        table: ResourceTable::new(),
        limits: Limits { inner: limits, refused: Arc::clone(&out_of_memory) },
        outbound: OutboundHooks(func.outbound.clone()),
        data: func.data.clone(),
    };

    let mut store = Store::new(engine.engine(), state);
    store.limiter(|s| &mut s.limits);
    // On every epoch tick the guest gives its thread back to the runtime, so a function that
    // only computes cannot hold a worker thread away from other tenants' requests; once its
    // time is up, the same tick stops it.
    let deadline = started + Duration::from_millis(func.spec.timeout_ms);
    let past_deadline = Arc::clone(&timed_out);
    store.epoch_deadline_callback(move |_| {
        if Instant::now() >= deadline {
            past_deadline.store(true, Ordering::Relaxed);
            return Err(wasmtime::Error::msg("function ran past its timeout"));
        }
        Ok(UpdateDeadline::Yield(1))
    });
    store.set_epoch_deadline(1);

    let wall_limit = Duration::from_millis(func.spec.timeout_ms.saturating_add(250));
    let body_too_large = Arc::clone(&too_large);
    let exec = tokio::time::timeout(wall_limit, async move {
        let (parts, body) = req.into_parts();
        let incoming = Request::from_parts(parts, Full::new(body));
        let wasi_req = store
            .data_mut()
            .http()
            .new_incoming_request(wasmtime_wasi_http::p2::bindings::http::types::Scheme::Https, incoming)
            .map_err(|e| anyhow!("building WASI incoming request: {e:#}"))?;

        let (tx, rx) = tokio::sync::oneshot::channel();
        let wasi_out = store
            .data_mut()
            .http()
            .new_response_outparam(tx)
            .map_err(|e| anyhow!("building WASI response outparam: {e:#}"))?;

        let proxy = Proxy::instantiate_async(&mut store, &func.component, linker)
            .await
            .map_err(|e| anyhow!("instantiating Wasm component: {e:#}"))?;

        // The response is read while the guest runs: the body channel holds only a couple
        // of chunks, so a guest writing a larger body blocks until the host drains it.
        // `None` means the guest gave up its response outparam without setting it.
        let respond = async {
            match rx.await {
                Ok(Ok(hyper_resp)) => {
                    let (rparts, rbody) = hyper_resp.into_parts();
                    Some(match collect_limited(rbody, MAX_BODY_BYTES).await {
                        Ok(Some(body)) => Ok(Response::from_parts(rparts, body)),
                        Ok(None) => {
                            body_too_large.store(true, Ordering::Relaxed);
                            Err(anyhow!("response body is larger than {MAX_BODY_BYTES} bytes"))
                        }
                        Err(e) => Err(anyhow!("collecting Wasm response body: {e}")),
                    })
                }
                Ok(Err(code)) => Some(Err(anyhow!("guest returned WASI HTTP error: {code:?}"))),
                Err(_) => None,
            }
        };
        tokio::pin!(respond);

        let call_res = {
            let mut call = Box::pin(
                proxy
                    .wasi_http_incoming_handler()
                    .call_handle(&mut store, wasi_req, wasi_out),
            );
            tokio::select! {
                // The whole response is in hand: the guest has nothing left to say.
                done = &mut respond => {
                    return done.unwrap_or_else(|| Err(anyhow!("guest dropped its response without writing one")));
                }
                res = &mut call => res,
            }
        };
        // The guest is done. Dropping the store closes an unset outparam and an
        // unfinished body, so `respond` cannot wait on a guest that no longer runs.
        drop(store);
        match (respond.await, call_res) {
            (Some(Ok(resp)), _) => Ok(resp),
            (_, Err(trap)) => Err(anyhow!("{trap:#}")),
            (Some(Err(e)), Ok(())) => Err(e),
            (None, Ok(())) => Err(anyhow!("guest finished without writing an HTTP response")),
        }
    })
    .await;

    // Flush guest stdout/stderr into the function's JSONL log regardless of outcome.
    if let Some(log) = &func.log {
        log.write_chunk("stdout", &stdout_pipe.contents());
        log.write_chunk("stderr", &stderr_pipe.contents());
    }

    let elapsed_us = started.elapsed().as_micros() as u64;
    func.stats.duration_us_total.fetch_add(elapsed_us, Ordering::Relaxed);

    match exec {
        Ok(Ok(resp)) => Ok(resp),
        Ok(Err(err)) => {
            func.stats.errors_total.fetch_add(1, Ordering::Relaxed);
            let msg = format!("{err:#}");
            if let Some(log) = &func.log {
                log.write_line("wasm", &format!("invocation failed: {msg}"));
            }
            if timed_out.load(Ordering::Relaxed) {
                func.stats.timeouts_total.fetch_add(1, Ordering::Relaxed);
                return Ok(Response::builder()
                    .status(StatusCode::GATEWAY_TIMEOUT)
                    .header("content-type", "text/plain; charset=utf-8")
                    .body(Bytes::from_static(b"function timed out\n"))?);
            }
            if too_large.load(Ordering::Relaxed) {
                return Ok(Response::builder()
                    .status(StatusCode::BAD_GATEWAY)
                    .header("content-type", "text/plain; charset=utf-8")
                    .body(Bytes::from_static(b"function response too large\n"))?);
            }
            if out_of_memory.load(Ordering::Relaxed) {
                func.stats.oom_total.fetch_add(1, Ordering::Relaxed);
                return Ok(Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .header("content-type", "text/plain; charset=utf-8")
                    .body(Bytes::from_static(b"function exceeded memory limit\n"))?);
            }
            Ok(Response::builder()
                .status(StatusCode::BAD_GATEWAY)
                .header("content-type", "text/plain; charset=utf-8")
                .body(Bytes::from_static(b"function execution error\n"))?)
        }
        Err(_) => {
            func.stats.errors_total.fetch_add(1, Ordering::Relaxed);
            func.stats.timeouts_total.fetch_add(1, Ordering::Relaxed);
            if let Some(log) = &func.log {
                log.write_line("wasm", "invocation exceeded wall-clock timeout");
            }
            Ok(Response::builder()
                .status(StatusCode::GATEWAY_TIMEOUT)
                .header("content-type", "text/plain; charset=utf-8")
                .body(Bytes::from_static(b"function timed out\n"))?)
        }
    }
}

// Re-export WASI HTTP error so callers can inspect WASI HTTP errors if needed.
pub type WasiHttpError = wasmtime_wasi_http::Error;
