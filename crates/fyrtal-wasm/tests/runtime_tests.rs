use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bytes::Bytes;
use fyrtal_spec::func::{DatabaseBinding, FunctionSpec};
use fyrtal_spec::pod::Upstream;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;

use fyrtal_wasm::control;
use fyrtal_wasm::data::{DataBindings, RedisValue};
use fyrtal_wasm::engine::{WasmEngine, EPOCH_TICK_MS};
use fyrtal_wasm::logs::FunctionLog;
use fyrtal_wasm::oci;
use fyrtal_wasm::outbound::{build_mesh_client_config, OutboundPolicy};
use fyrtal_wasm::runtime::{FunctionStats, LoadedFunction};
use fyrtal_wasm::serve::{self, build_mesh_acceptor, MeshCertEntry, RouterTable, SharedRouter};

/// Minimal valid Wasm component that traps on infinite loop (used to verify AOT caching & epoch interruption).
const LOOP_COMPONENT_WAT: &str = r#"
(component
  (core module $m
    (func (export "spin")
      (loop $l
        br $l
      )
    )
  )
  (core instance $i (instantiate $m))
  (func (export "spin") (canon lift (core func $i "spin")))
)
"#;

/// Minimal valid Wasm component that attempts to grow memory past the configured limit.
const OOM_COMPONENT_WAT: &str = r#"
(component
  (core module $m
    (memory 1)
    (func (export "grow_big") (result i32)
      (memory.grow (i32.const 1024))
    )
  )
  (core instance $i (instantiate $m))
  (func (export "grow-big") (result s32) (canon lift (core func $i "grow_big")))
)
"#;

/// Size of the body [`HTTP_HANDLER_WAT`] answers with: larger than the couple of 1 MiB
/// chunks `wasi:http` buffers, so it only arrives if the host reads while the guest writes.
const HANDLER_BODY_BYTES: usize = 768 * 4096;

/// A hand-written `wasi:http/incoming-handler` guest: answers every request with
/// status 200 and [`HANDLER_BODY_BYTES`] zero bytes, written 4 KiB at a time.
const HTTP_HANDLER_WAT: &str = r#"
(component
  (import "wasi:io/error@0.2.3" (instance $io-error
    (export "error" (type (sub resource)))))
  (alias export $io-error "error" (type $error))

  (import "wasi:io/streams@0.2.3" (instance $streams
    (alias outer 1 $error (type $error0))
    (export "error" (type $error (eq $error0)))
    (export "output-stream" (type $output-stream (sub resource)))
    (type $stream-error0 (variant (case "last-operation-failed" (own $error)) (case "closed")))
    (export "stream-error" (type $stream-error (eq $stream-error0)))
    (export "[method]output-stream.blocking-write-and-flush"
      (func (param "self" (borrow $output-stream)) (param "contents" (list u8))
            (result (result (error $stream-error)))))
  ))
  (alias export $streams "output-stream" (type $output-stream))

  (import "wasi:http/types@0.2.3" (instance $types
    (alias outer 1 $output-stream (type $os0))
    (export "output-stream" (type $os (eq $os0)))
    (type $dns0 (record (field "rcode" (option string)) (field "info-code" (option u16))))
    (export "DNS-error-payload" (type $dns (eq $dns0)))
    (type $tls0 (record (field "alert-id" (option u8)) (field "alert-message" (option string))))
    (export "TLS-alert-received-payload" (type $tls (eq $tls0)))
    (type $fsp0 (record (field "field-name" (option string)) (field "field-size" (option u32))))
    (export "field-size-payload" (type $fsp (eq $fsp0)))
    (type $ec0 (variant
      (case "DNS-timeout")
      (case "DNS-error" $dns)
      (case "destination-not-found")
      (case "destination-unavailable")
      (case "destination-IP-prohibited")
      (case "destination-IP-unroutable")
      (case "connection-refused")
      (case "connection-terminated")
      (case "connection-timeout")
      (case "connection-read-timeout")
      (case "connection-write-timeout")
      (case "connection-limit-reached")
      (case "TLS-protocol-error")
      (case "TLS-certificate-error")
      (case "TLS-alert-received" $tls)
      (case "HTTP-request-denied")
      (case "HTTP-request-length-required")
      (case "HTTP-request-body-size" (option u64))
      (case "HTTP-request-method-invalid")
      (case "HTTP-request-URI-invalid")
      (case "HTTP-request-URI-too-long")
      (case "HTTP-request-header-section-size" (option u32))
      (case "HTTP-request-header-size" (option $fsp))
      (case "HTTP-request-trailer-section-size" (option u32))
      (case "HTTP-request-trailer-size" $fsp)
      (case "HTTP-response-incomplete")
      (case "HTTP-response-header-section-size" (option u32))
      (case "HTTP-response-header-size" $fsp)
      (case "HTTP-response-body-size" (option u64))
      (case "HTTP-response-trailer-section-size" (option u32))
      (case "HTTP-response-trailer-size" $fsp)
      (case "HTTP-response-transfer-coding" (option string))
      (case "HTTP-response-content-coding" (option string))
      (case "HTTP-response-timeout")
      (case "HTTP-upgrade-failed")
      (case "HTTP-protocol-error")
      (case "loop-detected")
      (case "configuration-error")
      (case "internal-error" (option string))))
    (export "error-code" (type $ec (eq $ec0)))
    (export "fields" (type $fields (sub resource)))
    (export "incoming-request" (type $incoming-request (sub resource)))
    (export "outgoing-response" (type $outgoing-response (sub resource)))
    (export "outgoing-body" (type $outgoing-body (sub resource)))
    (export "response-outparam" (type $response-outparam (sub resource)))
    (export "[constructor]fields" (func (result (own $fields))))
    (export "[constructor]outgoing-response"
      (func (param "headers" (own $fields)) (result (own $outgoing-response))))
    (export "[method]outgoing-response.body"
      (func (param "self" (borrow $outgoing-response)) (result (result (own $outgoing-body)))))
    (export "[static]response-outparam.set"
      (func (param "param" (own $response-outparam))
            (param "response" (result (own $outgoing-response) (error $ec)))))
    (export "[method]outgoing-body.write"
      (func (param "self" (borrow $outgoing-body)) (result (result (own $os)))))
    (export "[static]outgoing-body.finish"
      (func (param "this" (own $outgoing-body)) (param "trailers" (option (own $fields)))
            (result (result (error $ec)))))
  ))
  (alias export $types "incoming-request" (type $incoming-request))
  (alias export $types "response-outparam" (type $response-outparam))

  (core module $memory-module
    (memory (export "memory") 1)
    ;; Only an error's text would be allocated, and no test makes the host return one.
    (func (export "realloc") (param i32 i32 i32 i32) (result i32) (i32.const 8192)))
  (core instance $memory-instance (instantiate $memory-module))
  (alias core export $memory-instance "memory" (core memory $memory))
  (alias core export $memory-instance "realloc" (core func $realloc))

  (core func $new-fields (canon lower (func $types "[constructor]fields")))
  (core func $new-response (canon lower (func $types "[constructor]outgoing-response")))
  (core func $response-body
    (canon lower (func $types "[method]outgoing-response.body") (memory $memory)))
  (core func $set-response
    (canon lower (func $types "[static]response-outparam.set") (memory $memory)))
  (core func $body-write
    (canon lower (func $types "[method]outgoing-body.write") (memory $memory)))
  (core func $body-finish
    (canon lower (func $types "[static]outgoing-body.finish") (memory $memory) (realloc $realloc)))
  (core func $stream-write
    (canon lower (func $streams "[method]output-stream.blocking-write-and-flush") (memory $memory)))
  (core func $stream-drop (canon resource.drop $output-stream))

  (core module $guest
    (import "env" "memory" (memory 1))
    (import "host" "new-fields" (func $new-fields (result i32)))
    (import "host" "new-response" (func $new-response (param i32) (result i32)))
    (import "host" "response-body" (func $response-body (param i32 i32)))
    (import "host" "set-response"
      (func $set-response (param i32 i32 i32 i32 i64 i32 i32 i32 i32)))
    (import "host" "body-write" (func $body-write (param i32 i32)))
    (import "host" "body-finish" (func $body-finish (param i32 i32 i32 i32)))
    (import "host" "stream-write" (func $stream-write (param i32 i32 i32 i32)))
    (import "host" "stream-drop" (func $stream-drop (param i32)))
    (func (export "handle") (param $request i32) (param $out i32)
      (local $response i32) (local $body i32) (local $stream i32) (local $left i32)
      (local.set $response (call $new-response (call $new-fields)))
      ;; Results come back at address 0: a tag byte, then the handle at offset 4.
      (call $response-body (local.get $response) (i32.const 0))
      (if (i32.load8_u (i32.const 0)) (then unreachable))
      (local.set $body (i32.load (i32.const 4)))
      (call $set-response (local.get $out) (i32.const 0) (local.get $response)
        (i32.const 0) (i64.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
      (call $body-write (local.get $body) (i32.const 0))
      (if (i32.load8_u (i32.const 0)) (then unreachable))
      (local.set $stream (i32.load (i32.const 4)))
      (local.set $left (i32.const 768))
      (loop $more
        ;; 4 KiB of zeroes from address 1024.
        (call $stream-write (local.get $stream) (i32.const 1024) (i32.const 4096) (i32.const 0))
        (if (i32.load8_u (i32.const 0)) (then unreachable))
        (local.set $left (i32.sub (local.get $left) (i32.const 1)))
        (br_if $more (local.get $left)))
      (call $stream-drop (local.get $stream))
      (call $body-finish (local.get $body) (i32.const 0) (i32.const 0) (i32.const 16))
      (if (i32.load8_u (i32.const 16)) (then unreachable))))

  (core instance $guest-instance (instantiate $guest
    (with "env" (instance (export "memory" (memory $memory))))
    (with "host" (instance
      (export "new-fields" (func $new-fields))
      (export "new-response" (func $new-response))
      (export "response-body" (func $response-body))
      (export "set-response" (func $set-response))
      (export "body-write" (func $body-write))
      (export "body-finish" (func $body-finish))
      (export "stream-write" (func $stream-write))
      (export "stream-drop" (func $stream-drop))))))

  (func $handle
    (param "request" (own $incoming-request)) (param "response-out" (own $response-outparam))
    (canon lift (core func $guest-instance "handle")))
  (instance $handler (export "handle" (func $handle)))
  (export "wasi:http/incoming-handler@0.2.3" (instance $handler))
)
"#;

/// A loaded function running [`HTTP_HANDLER_WAT`], reachable only by `callers`.
fn handler_function(engine: &WasmEngine, id: &str, identity: &str, callers: &[&str]) -> LoadedFunction {
    LoadedFunction {
        spec: FunctionSpec {
            id: id.into(),
            project: "p1".into(),
            name: "webhooks".into(),
            environment: "production".into(),
            image: "file:///test.wasm".into(),
            env: BTreeMap::new(),
            secrets: vec![],
            max_memory_mb: 32,
            timeout_ms: 5000,
            max_concurrency: 4,
            egress: vec![],
            public: false,
            routes: vec![],
            identity: identity.into(),
            uses: vec![],
            databases: vec![],
            schedule: None,
        },
        digest: "deadbeef".into(),
        component: engine.compile_bytes(&wat::parse_str(HTTP_HANDLER_WAT).unwrap()).unwrap(),
        secrets: BTreeMap::new(),
        outbound: OutboundPolicy::new(vec![], HashMap::new(), None, &[]).unwrap(),
        data: DataBindings::default(),
        allowed_callers: callers.iter().map(|c| c.to_string()).collect(),
        semaphore: Arc::new(Semaphore::new(4)),
        log: None,
        stats: Arc::new(FunctionStats::default()),
    }
}

#[tokio::test]
async fn load_check_rejects_a_component_that_is_not_an_http_handler() {
    let tmp = TempDir::new().unwrap();
    let engine = WasmEngine::new(tmp.path().join("cache")).unwrap();
    let linker = engine.build_linker().unwrap();

    let handler = engine.compile_bytes(&wat::parse_str(HTTP_HANDLER_WAT).unwrap()).unwrap();
    fyrtal_wasm::runtime::check_component(&linker, &handler).unwrap();

    // Compiles fine, but exports `spin` instead of `wasi:http/incoming-handler`: without the
    // check it would load as healthy and fail on its first request.
    let not_http = engine.compile_bytes(&wat::parse_str(LOOP_COMPONENT_WAT).unwrap()).unwrap();
    let err = fyrtal_wasm::runtime::check_component(&linker, &not_http).unwrap_err();
    assert!(format!("{err:#}").contains("incoming-handler"), "{err:#}");
}

#[tokio::test]
async fn invoke_returns_a_body_larger_than_the_response_buffer() {
    let tmp = TempDir::new().unwrap();
    let engine = WasmEngine::new(tmp.path().join("cache")).unwrap();
    let _ticker = engine.spawn_epoch_ticker();
    let linker = engine.build_linker().unwrap();
    let func = handler_function(&engine, "fn-webhooks", "webhooks.production.p1.fyrtal.internal", &[]);

    let req = Request::builder()
        .uri("/")
        .header("host", "webhooks.example.com")
        .body(Bytes::new())
        .unwrap();
    let resp = fyrtal_wasm::runtime::invoke(&engine, &linker, &func, req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.body().len(), HANDLER_BODY_BYTES);
    assert_eq!(func.stats.timeouts_total.load(std::sync::atomic::Ordering::Relaxed), 0);
}

#[tokio::test]
async fn control_socket_invokes_a_function_without_a_host_header() {
    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("control.sock");
    let engine = WasmEngine::new(tmp.path().join("cache")).unwrap();
    let _ticker = engine.spawn_epoch_ticker();
    let linker = Arc::new(engine.build_linker().unwrap());
    let mut table = RouterTable::default();
    table.functions.insert(
        "fn-webhooks".into(),
        Arc::new(handler_function(&engine, "fn-webhooks", "webhooks.production.p1.fyrtal.internal", &[])),
    );
    let shared: SharedRouter = Arc::new(RwLock::new(Arc::new(table)));
    let srv = tokio::spawn(control::run_control_socket(sock_path.clone(), shared, engine, linker));
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Exactly what the scheduler sends for a cron run: a path and trigger headers, no Host.
    let mut client = UnixStream::connect(&sock_path).await.unwrap();
    client
        .write_all(
            b"{\"op\":\"invoke\",\"function\":\"fn-webhooks\",\"method\":\"POST\",\"path\":\"/.fyrtal/cron\",\"headers\":{\"x-fyrtal-trigger\":\"cron\"},\"body\":\"\"}\n",
        )
        .await
        .unwrap();
    client.flush().await.unwrap();
    let mut line = String::new();
    BufReader::new(client).read_line(&mut line).await.unwrap();
    let v: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(v["ok"], serde_json::json!(true), "reply: {v}");
    assert_eq!(v["status"], serde_json::json!(200));
    srv.abort();
}

#[tokio::test]
async fn aot_cache_epoch_timeout_and_memory_cap_work() {
    let tmp = TempDir::new().unwrap();
    let engine = WasmEngine::new(tmp.path().join("cache")).unwrap();
    let _ticker = engine.spawn_epoch_ticker();

    // 1. Load a local component and AOT-compile into .cwasm cache, then reload from cache.
    let loop_bytes = wat::parse_str(LOOP_COMPONENT_WAT).unwrap();
    let wasm_file = tmp.path().join("loop.wasm");
    std::fs::write(&wasm_file, &loop_bytes).unwrap();
    let pulled = oci::load_local_wasm(&wasm_file, &tmp.path().join("cache")).unwrap();
    let comp = engine.load_or_compile(&pulled.sha256, &pulled.wasm_path).await.unwrap();
    assert!(tmp.path().join("cache/aot").join(format!("{}.cwasm", pulled.sha256)).exists());

    // 2. Epoch interruption kills an infinite loop within ~100ms.
    let mut store = wasmtime::Store::new(engine.engine(), ());
    store.set_epoch_deadline(50 / EPOCH_TICK_MS);
    let linker = wasmtime::component::Linker::new(engine.engine());
    let instance = linker.instantiate_async(&mut store, &comp).await.unwrap();
    let func = instance.get_typed_func::<(), ()>(&mut store, "spin").unwrap();
    let res = func.call_async(&mut store, ()).await;
    assert!(res.is_err(), "infinite loop must be interrupted by epoch deadline");

    // 3. StoreLimits caps memory.grow cleanly (returns -1 instead of allocating 64 MiB).
    let oom_bytes = wat::parse_str(OOM_COMPONENT_WAT).unwrap();
    let oom_comp = engine.compile_bytes(&oom_bytes).unwrap();
    let limits = wasmtime::StoreLimitsBuilder::new().memory_size(4 * 1024 * 1024).build();
    let mut oom_store = wasmtime::Store::new(engine.engine(), limits);
    oom_store.limiter(|l| l);
    oom_store.set_epoch_deadline(100);
    let oom_linker = wasmtime::component::Linker::new(engine.engine());
    let oom_inst = oom_linker.instantiate_async(&mut oom_store, &oom_comp).await.unwrap();
    let grow = oom_inst.get_typed_func::<(), (i32,)>(&mut oom_store, "grow-big").unwrap();
    let (prev_pages,) = grow.call_async(&mut oom_store, ()).await.unwrap();
    assert_eq!(prev_pages, -1, "memory.grow past 4MiB StoreLimits must be refused");
}

#[tokio::test]
async fn outbound_policy_dials_uses_over_mtls_and_denies_unlisted_egress() {
    let ca = fyrtal_pki::create_ca("project test").unwrap();
    let api_id = "api.production.p1.fyrtal.internal";
    let fn_id = "webhooks.production.p1.fyrtal.internal";
    let api_cert = fyrtal_pki::issue_leaf(&ca, api_id, Duration::from_secs(3600)).unwrap();
    let fn_cert = fyrtal_pki::issue_leaf(&ca, fn_id, Duration::from_secs(3600)).unwrap();

    // Start a mock mTLS `api` backend trusting only `ca`.
    let acceptor = build_mesh_acceptor(&MeshCertEntry {
        identity: api_id.into(),
        ca_pem: ca.cert_pem.clone(),
        cert_pem: api_cert.cert_pem.clone(),
        key_pem: api_cert.key_pem.clone(),
    })
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(stream).await.unwrap();
        let svc = service_fn(|_req: Request<Incoming>| async {
            Ok::<_, std::convert::Infallible>(
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from_static(b"hello-over-mtls")))
                    .unwrap(),
            )
        });
        let _ = http1::Builder::new().serve_connection(TokioIo::new(tls), svc).await;
    });

    let mesh_client = build_mesh_client_config(&ca.cert_pem, &fn_cert.cert_pem, &fn_cert.key_pem).unwrap();
    let mut endpoints = HashMap::new();
    endpoints.insert("api".into(), vec![api_addr.to_string()]);
    let policy = OutboundPolicy::new(
        vec![Upstream {
            name: "api".into(),
            identity: api_id.into(),
            local_port: 10000,
        }],
        endpoints,
        Some(mesh_client),
        &["https://api.stripe.com".into()],
    )
    .unwrap();

    // Allowed `uses:` call over localhost:10000 succeeds via project mTLS.
    let ok_req = Request::builder()
        .uri("http://localhost:10000/v1/ping")
        .body(Bytes::new())
        .unwrap();
    let resp = policy.send(ok_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.body().as_ref(), b"hello-over-mtls");

    // Unlisted external host is denied immediately.
    let denied_req = Request::builder()
        .uri("https://evil.example.com/steal")
        .body(Bytes::new())
        .unwrap();
    let err = policy.send(denied_req).await.unwrap_err().to_string();
    assert!(err.contains("denied"), "expected denied error, got: {err}");

    // Unlisted localhost port is denied immediately.
    let denied_local = Request::builder()
        .uri("http://localhost:5432/")
        .body(Bytes::new())
        .unwrap();
    assert!(policy.send(denied_local).await.is_err());
}

#[tokio::test]
async fn mesh_listener_enforces_project_ca_and_caller_allowlist() {
    let ca = fyrtal_pki::create_ca("project p1").unwrap();
    let other_ca = fyrtal_pki::create_ca("project p2").unwrap();
    let fn_identity = "webhooks.production.p1.fyrtal.internal";
    let rogue_identity = "rogue.production.p1.fyrtal.internal";
    let other_proj_identity = "web.production.p2.fyrtal.internal";

    let fn_cert = fyrtal_pki::issue_leaf(&ca, fn_identity, Duration::from_secs(3600)).unwrap();
    let rogue_cert = fyrtal_pki::issue_leaf(&ca, rogue_identity, Duration::from_secs(3600)).unwrap();
    let other_cert = fyrtal_pki::issue_leaf(&other_ca, other_proj_identity, Duration::from_secs(3600)).unwrap();
    let web_cert =
        fyrtal_pki::issue_leaf(&ca, "web.production.p1.fyrtal.internal", Duration::from_secs(3600)).unwrap();

    let tmp = TempDir::new().unwrap();
    let engine = WasmEngine::new(tmp.path().join("cache")).unwrap();
    let linker = Arc::new(engine.build_linker().unwrap());
    let comp = engine.compile_bytes(&wat::parse_str(HTTP_HANDLER_WAT).unwrap()).unwrap();
    let log = FunctionLog::open(&tmp.path().join("logs"), "fn-webhooks", 1024 * 1024, 2).unwrap();

    let mut table = RouterTable::default();
    let mesh_acc = build_mesh_acceptor(&MeshCertEntry {
        identity: fn_identity.into(),
        ca_pem: ca.cert_pem.clone(),
        cert_pem: fn_cert.cert_pem.clone(),
        key_pem: fn_cert.key_pem.clone(),
    })
    .unwrap();
    table.mesh_acceptors.insert(fn_identity.into(), mesh_acc);
    table.by_identity.insert(fn_identity.into(), "fn-webhooks".into());
    table.functions.insert(
        "fn-webhooks".into(),
        Arc::new(LoadedFunction {
            spec: FunctionSpec {
                id: "fn-webhooks".into(),
                project: "p1".into(),
                name: "webhooks".into(),
                environment: "production".into(),
                image: "file:///test.wasm".into(),
                env: BTreeMap::new(),
                secrets: vec![],
                max_memory_mb: 32,
                timeout_ms: 1000,
                max_concurrency: 4,
                egress: vec![],
                public: false,
                routes: vec![],
                identity: fn_identity.into(),
                uses: vec![],
                databases: vec![],
                schedule: None,
            },
            digest: "deadbeef".into(),
            component: comp,
            secrets: BTreeMap::new(),
            outbound: OutboundPolicy::new(vec![], HashMap::new(), None, &[]).unwrap(),
            data: DataBindings::default(),
            allowed_callers: vec!["web.production.p1.fyrtal.internal".into()],
            semaphore: Arc::new(Semaphore::new(4)),
            log: Some(log),
            stats: Arc::new(FunctionStats::default()),
        }),
    );
    let shared: SharedRouter = Arc::new(RwLock::new(Arc::new(table)));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let srv = tokio::spawn(serve::run_mesh_listener(addr, shared, engine, linker));
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 1. Different project CA fails TLS handshake outright.
    let bad_ca_cfg = build_mesh_client_config(&ca.cert_pem, &other_cert.cert_pem, &other_cert.key_pem).unwrap();
    let stream = TcpStream::connect(addr).await.unwrap();
    let conn = TlsConnector::from(bad_ca_cfg)
        .connect(ServerName::try_from(fn_identity.to_string()).unwrap(), stream)
        .await;
    // Server rejects peer cert signed by `other_ca` either during handshake or immediately on first read.
    if let Ok(tls) = conn {
        let (mut sender, hconn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await.unwrap();
        tokio::spawn(async move { let _ = hconn.await; });
        let req = Request::builder().uri("/").body(Full::new(Bytes::new())).unwrap();
        assert!(sender.send_request(req).await.is_err(), "other project CA must be rejected");
    }

    // 2. Same project CA, but unlisted caller (`rogue`) is refused immediately after handshake.
    let rogue_cfg = build_mesh_client_config(&ca.cert_pem, &rogue_cert.cert_pem, &rogue_cert.key_pem).unwrap();
    let stream2 = TcpStream::connect(addr).await.unwrap();
    let conn2 = TlsConnector::from(rogue_cfg)
        .connect(ServerName::try_from(fn_identity.to_string()).unwrap(), stream2)
        .await;
    if let Ok(tls2) = conn2 {
        if let Ok((mut sender, hconn)) = hyper::client::conn::http1::handshake(TokioIo::new(tls2)).await {
            tokio::spawn(async move { let _ = hconn.await; });
            let req = Request::builder().uri("/").body(Full::new(Bytes::new())).unwrap();
            assert!(sender.send_request(req).await.is_err(), "unlisted caller must be refused");
        }
    }

    // 3. A listed caller is served, on every connection: the server name is found
    //    wherever the client's randomly ordered, post-quantum-sized ClientHello puts it.
    let web_cfg = build_mesh_client_config(&ca.cert_pem, &web_cert.cert_pem, &web_cert.key_pem).unwrap();
    for attempt in 0..24 {
        let stream3 = TcpStream::connect(addr).await.unwrap();
        let tls3 = TlsConnector::from(Arc::clone(&web_cfg))
            .connect(ServerName::try_from(fn_identity.to_string()).unwrap(), stream3)
            .await
            .unwrap_or_else(|e| panic!("listed caller refused on attempt {attempt}: {e}"));
        let (mut sender, hconn) = hyper::client::conn::http1::handshake(TokioIo::new(tls3)).await.unwrap();
        tokio::spawn(async move { let _ = hconn.await; });
        let req = Request::builder()
            .uri("/")
            .header("host", "webhooks")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = sender
            .send_request(req)
            .await
            .unwrap_or_else(|e| panic!("listed caller got no answer on attempt {attempt}: {e}"));
        assert_eq!(resp.status(), StatusCode::OK, "attempt {attempt}");
    }

    srv.abort();
}

#[tokio::test]
async fn data_bindings_query_postgres_and_redis_over_mtls() {
    let ca = fyrtal_pki::create_ca("project data").unwrap();
    let pg_id = "main.production.p1.fyrtal.internal";
    let redis_id = "cache.production.p1.fyrtal.internal";
    let fn_id = "sync.production.p1.fyrtal.internal";
    let pg_cert = fyrtal_pki::issue_leaf(&ca, pg_id, Duration::from_secs(3600)).unwrap();
    let redis_cert = fyrtal_pki::issue_leaf(&ca, redis_id, Duration::from_secs(3600)).unwrap();
    let fn_cert = fyrtal_pki::issue_leaf(&ca, fn_id, Duration::from_secs(3600)).unwrap();

    // 1. Mock mTLS PostgreSQL v3 server requiring Cleartext password + Extended Query.
    let pg_acc = build_mesh_acceptor(&MeshCertEntry {
        identity: pg_id.into(),
        ca_pem: ca.cert_pem.clone(),
        cert_pem: pg_cert.cert_pem.clone(),
        key_pem: pg_cert.key_pem.clone(),
    })
    .unwrap();
    let pg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pg_addr = pg_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = pg_listener.accept().await.unwrap();
        let mut tls = pg_acc.accept(stream).await.unwrap();
        // Read StartupMessage
        let mut len_buf = [0u8; 4];
        tls.read_exact(&mut len_buf).await.unwrap();
        let slen = i32::from_be_bytes(len_buf) as usize;
        let mut sbody = vec![0u8; slen - 4];
        tls.read_exact(&mut sbody).await.unwrap();
        // Request CleartextPassword ('R', len=8, kind=3)
        tls.write_all(&[b'R', 0, 0, 0, 8, 0, 0, 0, 3]).await.unwrap();
        // Read PasswordMessage ('p')
        let mut hdr = [0u8; 5];
        tls.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], b'p');
        let plen = i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
        let mut pbody = vec![0u8; plen];
        tls.read_exact(&mut pbody).await.unwrap();
        assert_eq!(pbody, b"pg-secret-pw\0");
        // Send AuthenticationOk + ReadyForQuery('I')
        tls.write_all(&[b'R', 0, 0, 0, 8, 0, 0, 0, 0, b'Z', 0, 0, 0, 5, b'I'])
            .await
            .unwrap();
        // Drain Parse, Bind, Describe, Execute, Sync until 'S'
        loop {
            tls.read_exact(&mut hdr).await.unwrap();
            let mlen = i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
            let mut mbody = vec![0u8; mlen];
            tls.read_exact(&mut mbody).await.unwrap();
            if hdr[0] == b'S' {
                break;
            }
        }
        // Send RowDescription (1 column "greeting"), DataRow ("hi"), CommandComplete ("SELECT 1\0"), ReadyForQuery
        let mut row_desc = vec![0u8, 1]; // 1 col
        row_desc.extend_from_slice(b"greeting\0");
        row_desc.extend_from_slice(&[0u8; 18]);
        let mut frame = Vec::new();
        frame.push(b'T');
        frame.extend_from_slice(&((row_desc.len() + 4) as i32).to_be_bytes());
        frame.extend_from_slice(&row_desc);

        let mut data_row = vec![0u8, 1]; // 1 field
        data_row.extend_from_slice(&2i32.to_be_bytes());
        data_row.extend_from_slice(b"hi");
        frame.push(b'D');
        frame.extend_from_slice(&((data_row.len() + 4) as i32).to_be_bytes());
        frame.extend_from_slice(&data_row);

        let cc = b"SELECT 1\0";
        frame.push(b'C');
        frame.extend_from_slice(&((cc.len() + 4) as i32).to_be_bytes());
        frame.extend_from_slice(cc);
        frame.extend_from_slice(&[b'Z', 0, 0, 0, 5, b'I']);
        tls.write_all(&frame).await.unwrap();
        tls.flush().await.unwrap();
    });

    // 2. Mock mTLS Redis RESP2 server verifying AUTH + GET.
    let redis_acc = build_mesh_acceptor(&MeshCertEntry {
        identity: redis_id.into(),
        ca_pem: ca.cert_pem.clone(),
        cert_pem: redis_cert.cert_pem.clone(),
        key_pem: redis_cert.key_pem.clone(),
    })
    .unwrap();
    let redis_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redis_addr = redis_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = redis_listener.accept().await.unwrap();
        let tls = redis_acc.accept(stream).await.unwrap();
        let mut br = BufReader::new(tls);
        // Read AUTH command (*2\r\n$4\r\nAUTH\r\n$11\r\nredis-pw-42\r\n)
        let mut line = String::new();
        for _ in 0..5 {
            line.clear();
            br.read_line(&mut line).await.unwrap();
        }
        assert_eq!(line.trim(), "redis-pw-42");
        br.get_mut().write_all(b"+OK\r\n").await.unwrap();
        // Read GET command (*2\r\n$3\r\nGET\r\n$5\r\nhello\r\n)
        for _ in 0..5 {
            line.clear();
            br.read_line(&mut line).await.unwrap();
        }
        assert_eq!(line.trim(), "hello");
        br.get_mut().write_all(b"$5\r\nworld\r\n").await.unwrap();
        br.get_mut().flush().await.unwrap();
    });

    let mesh_client = build_mesh_client_config(&ca.cert_pem, &fn_cert.cert_pem, &fn_cert.key_pem).unwrap();
    let mut endpoints = HashMap::new();
    endpoints.insert("main".into(), vec![pg_addr.to_string()]);
    endpoints.insert("cache".into(), vec![redis_addr.to_string()]);
    let mut secrets = BTreeMap::new();
    secrets.insert("FYRTAL_DB_PASSWORD_MAIN".into(), "pg-secret-pw".into());
    secrets.insert("FYRTAL_DB_PASSWORD_CACHE".into(), "redis-pw-42".into());

    let data = DataBindings::new(
        &[
            DatabaseBinding {
                name: "main".into(),
                engine: "postgres".into(),
                identity: pg_id.into(),
                password_secret: "FYRTAL_DB_PASSWORD_MAIN".into(),
                user: "app".into(),
                database: "app".into(),
            },
            DatabaseBinding {
                name: "cache".into(),
                engine: "redis".into(),
                identity: redis_id.into(),
                password_secret: "FYRTAL_DB_PASSWORD_CACHE".into(),
                user: String::new(),
                database: String::new(),
            },
        ],
        &endpoints,
        &secrets,
        Some(mesh_client),
        5000,
    );

    let pg_res = data
        .pg_query("main", "SELECT $1::text AS greeting", &[Some("hi".into())])
        .await
        .unwrap();
    assert_eq!(pg_res.columns, vec!["greeting"]);
    assert_eq!(pg_res.rows, vec![vec![Some("hi".to_string())]]);
    assert_eq!(pg_res.rows_affected, 1);

    let redis_res = data
        .redis_execute("cache", "GET", &[b"hello".to_vec()])
        .await
        .unwrap();
    assert!(matches!(redis_res, RedisValue::Bulk(b) if b == b"world"));

    // Undeclared binding and wrong engine are strictly rejected.
    assert!(data.pg_query("unknown", "SELECT 1", &[]).await.is_err());
    assert!(data.pg_query("cache", "SELECT 1", &[]).await.is_err());
    assert!(data.redis_execute("main", "PING", &[]).await.is_err());
}

#[tokio::test]
async fn data_bindings_query_sqlite_over_mtls() {
    let ca = fyrtal_pki::create_ca("project sqlite").unwrap();
    let sq_id = "notes.production.p1.fyrtal.internal";
    let fn_id = "api.production.p1.fyrtal.internal";
    let sq_cert = fyrtal_pki::issue_leaf(&ca, sq_id, Duration::from_secs(3600)).unwrap();
    let fn_cert = fyrtal_pki::issue_leaf(&ca, fn_id, Duration::from_secs(3600)).unwrap();

    // Mock mTLS libSQL Hrana v2 server verifying Bearer auth and returning one row.
    let sq_acc = build_mesh_acceptor(&MeshCertEntry {
        identity: sq_id.into(),
        ca_pem: ca.cert_pem.clone(),
        cert_pem: sq_cert.cert_pem.clone(),
        key_pem: sq_cert.key_pem.clone(),
    })
    .unwrap();
    let sq_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sq_addr = sq_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = sq_listener.accept().await.unwrap();
        let mut tls = sq_acc.accept(stream).await.unwrap();
        let mut req_buf = vec![0u8; 4096];
        let n = tls.read(&mut req_buf).await.unwrap();
        let req_text = std::str::from_utf8(&req_buf[..n]).unwrap();
        assert!(req_text.starts_with("POST /v2/pipeline HTTP/1.1\r\n"));
        assert!(req_text.contains("Authorization: Bearer sq-jwt-token\r\n"));
        assert!(req_text.contains("SELECT ? AS msg"));
        let body = r#"{"baton":null,"results":[{"type":"ok","response":{"type":"execute","result":{"cols":[{"name":"msg"},{"name":"empty"}],"rows":[[{"type":"text","value":"hello-sqlite"},{"type":"null"}]],"affected_row_count":1}}}]}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        tls.write_all(resp.as_bytes()).await.unwrap();
        tls.flush().await.unwrap();
        tls.shutdown().await.unwrap();
    });

    let mesh_client = build_mesh_client_config(&ca.cert_pem, &fn_cert.cert_pem, &fn_cert.key_pem).unwrap();
    let mut endpoints = HashMap::new();
    endpoints.insert("notes".into(), vec![sq_addr.to_string()]);
    let mut secrets = BTreeMap::new();
    secrets.insert("FYRTAL_DB_PASSWORD_NOTES".into(), "sq-jwt-token".into());

    let data = DataBindings::new(
        &[DatabaseBinding {
            name: "notes".into(),
            engine: "sqlite".into(),
            identity: sq_id.into(),
            password_secret: "FYRTAL_DB_PASSWORD_NOTES".into(),
            user: String::new(),
            database: String::new(),
        }],
        &endpoints,
        &secrets,
        Some(mesh_client),
        5000,
    );

    let res = data
        .sqlite_query("notes", "SELECT ? AS msg", &[Some("hello-sqlite".into())])
        .await
        .unwrap();
    assert_eq!(res.columns, vec!["msg", "empty"]);
    assert_eq!(res.rows, vec![vec![Some("hello-sqlite".to_string()), None]]);
    assert_eq!(res.rows_affected, 1);

    // Wrong engine and undeclared binding are rejected.
    assert!(data.pg_query("notes", "SELECT 1", &[]).await.is_err());
    assert!(data.sqlite_query("unknown", "SELECT 1", &[]).await.is_err());
}

#[tokio::test]
async fn control_socket_reports_missing_function_cleanly() {
    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("control.sock");
    let engine = WasmEngine::new(tmp.path().join("cache")).unwrap();
    let linker = Arc::new(engine.build_linker().unwrap());
    let shared: SharedRouter = Arc::new(RwLock::new(Arc::new(RouterTable::default())));

    let srv = tokio::spawn(control::run_control_socket(
        sock_path.clone(),
        shared,
        engine,
        linker,
    ));
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = UnixStream::connect(&sock_path).await.unwrap();
    client
        .write_all(b"{\"op\":\"invoke\",\"function\":\"fn-missing\",\"method\":\"POST\",\"path\":\"/.fyrtal/cron\"}\n")
        .await
        .unwrap();
    client.flush().await.unwrap();
    let mut line = String::new();
    BufReader::new(client).read_line(&mut line).await.unwrap();
    let v: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(v["ok"], serde_json::json!(false));
    assert!(v["error"].as_str().unwrap_or("").contains("not loaded"));
    srv.abort();
}

/// [`HTTP_HANDLER_WAT`] with a handler that never returns and never calls the host.
fn spinning_handler_wat() -> String {
    let entry = "(local.set $response (call $new-response (call $new-fields)))";
    assert!(HTTP_HANDLER_WAT.contains(entry));
    HTTP_HANDLER_WAT.replace(entry, &format!("(loop $spin (br $spin))\n      {entry}"))
}

#[tokio::test(flavor = "current_thread")]
async fn a_spinning_guest_yields_its_thread_and_is_stopped_at_its_timeout() {
    let tmp = TempDir::new().unwrap();
    let engine = WasmEngine::new(tmp.path().join("cache")).unwrap();
    let _ticker = engine.spawn_epoch_ticker();
    let linker = Arc::new(engine.build_linker().unwrap());
    let mut func = handler_function(&engine, "fn-spin", "spin.production.p1.fyrtal.internal", &[]);
    func.component = engine.compile_bytes(&wat::parse_str(spinning_handler_wat()).unwrap()).unwrap();
    func.spec.timeout_ms = 1000;
    let func = Arc::new(func);

    // This runtime has one thread. While the guest spins on it, another task that is ready
    // to run still gets its turn on every epoch tick: without the yield it would wait the
    // whole second until the guest had been stopped.
    let longest_wait_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let other = {
        let longest = Arc::clone(&longest_wait_ms);
        tokio::spawn(async move {
            loop {
                let asked = std::time::Instant::now();
                // Each round waits for another task to be run, as a request handler would.
                tokio::spawn(async {}).await.unwrap();
                longest.fetch_max(asked.elapsed().as_millis() as u64, std::sync::atomic::Ordering::Relaxed);
            }
        })
    };
    // The other task is already going round when the guest starts.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let running = {
        let (engine, linker, func) = (engine.clone(), Arc::clone(&linker), Arc::clone(&func));
        tokio::spawn(async move {
            let req = Request::builder().uri("/").header("host", "spin").body(Bytes::new()).unwrap();
            fyrtal_wasm::runtime::invoke(&engine, &linker, &func, req).await.unwrap()
        })
    };

    let before = std::time::Instant::now();

    let resp = running.await.unwrap();
    assert_eq!(resp.status(), StatusCode::GATEWAY_TIMEOUT);
    assert!(before.elapsed() < Duration::from_millis(1250), "stopped at its timeout, not at the wall-clock backstop");
    assert_eq!(func.stats.timeouts_total.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert_eq!(func.stats.oom_total.load(std::sync::atomic::Ordering::Relaxed), 0);
    // Let a round that was waiting when the guest stopped record how long it waited.
    tokio::time::sleep(Duration::from_millis(50)).await;
    other.abort();
    let longest = longest_wait_ms.load(std::sync::atomic::Ordering::Relaxed);
    assert!(longest < 250, "another task waited {longest} ms for the thread beside a spinning guest");
}

#[test]
fn reserved_headers_are_removed_and_routes_follow_the_longest_prefix() {
    use fyrtal_spec::pod::PublicRoute;
    use fyrtal_wasm::serve::{select_target, strip_reserved_headers, Target};

    let mut headers = http::HeaderMap::new();
    headers.insert("x-fyrtal-trigger", "cron".parse().unwrap());
    headers.insert("X-Fyrtal-Schedule", "* * * * *".parse().unwrap());
    headers.insert("x-request-id", "abc".parse().unwrap());
    strip_reserved_headers(&mut headers);
    assert_eq!(headers.len(), 1);
    assert!(headers.contains_key("x-request-id"));

    let tmp = TempDir::new().unwrap();
    let engine = WasmEngine::new(tmp.path().join("cache")).unwrap();
    let own = "web.production.p1.fyrtal.internal";
    let mut spec = handler_function(&engine, "fn-web", own, &[]).spec;
    assert_eq!(select_target(&spec, "app.example.com", "/anything"), Target::Local, "no routes: all paths");

    let route = |path: &str, service: &str| PublicRoute {
        hostname: "app.example.com".into(),
        path: path.into(),
        service: service.into(),
        identity: format!("{service}.production.p1.fyrtal.internal"),
        h2c: false,
    };
    spec.routes = vec![route("/api", "api"), route("/api/admin", "web"), route("/app", "web")];
    assert_eq!(select_target(&spec, "APP.example.com.", "/app/x"), Target::Local);
    assert_eq!(select_target(&spec, "app.example.com", "/api/admin/users"), Target::Local);
    assert!(matches!(select_target(&spec, "app.example.com", "/api/v1"), Target::Peer(r) if r.service == "api"));
    assert_eq!(select_target(&spec, "app.example.com", "/apiv2"), Target::NotFound);
    assert_eq!(select_target(&spec, "app.example.com", "/"), Target::NotFound);
    assert_eq!(select_target(&spec, "other.example.com", "/apiv2"), Target::Local, "routes of another hostname");
}

#[tokio::test]
async fn public_listener_serves_routes_and_refuses_oversized_bodies() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let project_ca = fyrtal_pki::create_ca("project p1").unwrap();
    let public_ca = fyrtal_pki::create_ca("public").unwrap();
    let fn_identity = "web.production.p1.fyrtal.internal";
    let api_identity = "api.production.p1.fyrtal.internal";
    let hostname = "site.production.p1.fyrtal.internal";
    let fn_cert = fyrtal_pki::issue_leaf(&project_ca, fn_identity, Duration::from_secs(3600)).unwrap();
    let api_cert = fyrtal_pki::issue_leaf(&project_ca, api_identity, Duration::from_secs(3600)).unwrap();
    let public_cert = fyrtal_pki::issue_leaf(&public_ca, hostname, Duration::from_secs(3600)).unwrap();

    // The `api` service: a mesh server that says which path and trigger header it was sent.
    let api_acceptor = build_mesh_acceptor(&MeshCertEntry {
        identity: api_identity.into(),
        ca_pem: project_ca.cert_pem.clone(),
        cert_pem: api_cert.cert_pem.clone(),
        key_pem: api_cert.key_pem.clone(),
    })
    .unwrap();
    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = api_listener.accept().await.unwrap();
            let acceptor = api_acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else { return };
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let seen = format!(
                        "api saw {} trigger={:?}",
                        req.uri().path(),
                        req.headers().get("x-fyrtal-trigger").map(|v| v.to_str().unwrap().to_string())
                    );
                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(seen))))
                });
                let _ = http1::Builder::new().serve_connection(TokioIo::new(tls), svc).await;
            });
        }
    });

    let tmp = TempDir::new().unwrap();
    let engine = WasmEngine::new(tmp.path().join("cache")).unwrap();
    let _ticker = engine.spawn_epoch_ticker();
    let linker = Arc::new(engine.build_linker().unwrap());
    let mut func = handler_function(&engine, "fn-web", fn_identity, &[]);
    let route = |path: &str, service: &str, identity: &str| fyrtal_spec::pod::PublicRoute {
        hostname: hostname.into(),
        path: path.into(),
        service: service.into(),
        identity: identity.into(),
        h2c: false,
    };
    func.spec.routes = vec![route("/", "web", fn_identity), route("/api", "api", api_identity)];
    func.outbound = OutboundPolicy::new(
        vec![],
        HashMap::from([("api".to_string(), vec![api_addr.to_string()])]),
        Some(build_mesh_client_config(&project_ca.cert_pem, &fn_cert.cert_pem, &fn_cert.key_pem).unwrap()),
        &[],
    )
    .unwrap();

    // One good certificate and one that cannot be read: the bad one is reported, the good one serves.
    let (public_acceptor, rejected) = serve::build_public_acceptor(&[
        serve::PublicCertEntry {
            hostname: hostname.into(),
            cert_pem: public_cert.cert_pem.clone(),
            key_pem: public_cert.key_pem.clone(),
        },
        serve::PublicCertEntry {
            hostname: "broken.production.p1.fyrtal.internal".into(),
            cert_pem: public_cert.cert_pem.clone(),
            key_pem: "not a key".into(),
        },
    ])
    .unwrap();
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[0].0, "broken.production.p1.fyrtal.internal");

    let mut table = RouterTable {
        public_acceptor,
        ..Default::default()
    };
    table.by_hostname.insert(hostname.into(), "fn-web".into());
    table.functions.insert("fn-web".into(), Arc::new(func));
    let shared: SharedRouter = Arc::new(RwLock::new(Arc::new(table)));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let srv = tokio::spawn(serve::run_public_listener(addr, shared, engine, linker));
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut public_ca.cert_pem.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let client = Arc::new(rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth());
    let send = |req: Request<Full<Bytes>>| {
        let client = Arc::clone(&client);
        async move {
            let stream = TcpStream::connect(addr).await.unwrap();
            let tls = TlsConnector::from(client)
                .connect(ServerName::try_from(hostname.to_string()).unwrap(), stream)
                .await
                .unwrap();
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await.unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let resp = sender.send_request(req).await.unwrap();
            let status = resp.status();
            let body = http_body_util::BodyExt::collect(resp.into_body()).await.unwrap().to_bytes();
            (status, body)
        }
    };
    let get = |path: &str| {
        Request::builder()
            .uri(path)
            .header("host", hostname)
            .header("x-fyrtal-trigger", "cron")
            .body(Full::new(Bytes::new()))
            .unwrap()
    };

    // `/` is the function's own: the guest answers.
    let (status, body) = send(get("/")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.len(), HANDLER_BODY_BYTES);

    // `/api` belongs to the `api` service: forwarded over project mTLS, path kept, and the
    // trigger header a public caller sent does not get through.
    let (status, body) = send(get("/api/v1/users")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_ref(), b"api saw /api/v1/users trigger=None");

    // A body past the limit is refused before the function sees it.
    let big = Request::builder()
        .method("POST")
        .uri("/")
        .header("host", hostname)
        .body(Full::new(Bytes::from(vec![0u8; fyrtal_wasm::runtime::MAX_BODY_BYTES + 1])))
        .unwrap();
    let (status, _) = send(big).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    srv.abort();
}
