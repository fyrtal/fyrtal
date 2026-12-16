//! Shared Wasmtime engine with AOT `.cwasm` caching and epoch interruption.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};
use wasmtime::component::{Component, Linker};
use wasmtime::{Config, Engine};

/// Interval between epoch increments (10 ms resolution for `timeoutMs`).
pub const EPOCH_TICK_MS: u64 = 10;

/// Guard that stops the background OS epoch-ticker thread when dropped.
pub struct EpochTicker {
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for EpochTicker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Shared Wasmtime engine + AOT disk cache + in-memory compiled `Component` map.
#[derive(Clone)]
pub struct WasmEngine {
    engine: Engine,
    cache_dir: PathBuf,
    components: Arc<RwLock<HashMap<String, Arc<Component>>>>,
}

impl WasmEngine {
    pub fn new(cache_dir: PathBuf) -> Result<Self> {
        let mut cfg = Config::new();
        cfg.wasm_component_model(true);
        cfg.epoch_interruption(true);
        cfg.consume_fuel(false);
        let engine = Engine::new(&cfg).map_err(|e| anyhow::anyhow!("creating Wasmtime engine: {e:#}"))?;
        let aot_dir = cache_dir.join("aot");
        fs::create_dir_all(&aot_dir).with_context(|| format!("creating {}", aot_dir.display()))?;
        Ok(Self {
            engine,
            cache_dir,
            components: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    /// Spawns a dedicated OS thread ticking the engine epoch every 10 ms.
    ///
    /// Running on its own OS thread (rather than a Tokio task) guarantees that
    /// even if Wasm guests saturate Tokio worker threads in tight CPU loops,
    /// `timeoutMs` still interrupts them on schedule.
    pub fn spawn_epoch_ticker(&self) -> EpochTicker {
        let engine = self.engine.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("fyrtal-wasm-epoch".into())
            .spawn(move || {
                while !stop_bg.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(EPOCH_TICK_MS));
                    engine.increment_epoch();
                }
            })
            .expect("spawning epoch ticker thread");
        EpochTicker {
            stop,
            handle: Some(handle),
        }
    }

    /// Loads a compiled `Component` for `(sha256, wasm_path)`, using:
    /// 1. in-memory cache
    /// 2. on-disk AOT `.cwasm` cache (`<cache_dir>/aot/<sha256>.cwasm`)
    /// 3. fresh AOT compilation via `Engine::precompile_component`
    pub async fn load_or_compile(&self, sha256: &str, wasm_path: &Path) -> Result<Arc<Component>> {
        if let Some(existing) = self.components.read().unwrap().get(sha256).cloned() {
            return Ok(existing);
        }

        let engine = self.engine.clone();
        let aot_path = self.cache_dir.join("aot").join(format!("{sha256}.cwasm"));
        let wasm_path = wasm_path.to_path_buf();

        let component = tokio::task::spawn_blocking(move || -> Result<Component> {
            if aot_path.exists() {
                // SAFETY: `.cwasm` files live inside our private cache directory and were
                // precompiled by this exact `Engine` version; if version mismatches, recompile.
                if let Ok(c) = unsafe { Component::deserialize_file(&engine, &aot_path) } {
                    return Ok(c);
                }
                let _ = fs::remove_file(&aot_path);
            }

            let wasm_bytes = fs::read(&wasm_path)
                .with_context(|| format!("reading wasm {}", wasm_path.display()))?;
            let precompiled = engine
                .precompile_component(&wasm_bytes)
                .map_err(|e| anyhow::anyhow!("compiling Wasm component {}: {e:#}", wasm_path.display()))?;
            let tmp = aot_path.with_extension("cwasm.tmp");
            fs::write(&tmp, &precompiled).with_context(|| format!("writing {}", tmp.display()))?;
            fs::rename(&tmp, &aot_path).with_context(|| format!("renaming {}", aot_path.display()))?;

            // SAFETY: just precompiled by `engine` above.
            unsafe { Component::deserialize(&engine, &precompiled) }
                .map_err(|e| anyhow::anyhow!("deserializing freshly precompiled component: {e:#}"))
        })
        .await??;

        let arc = Arc::new(component);
        self.components.write().unwrap().insert(sha256.to_string(), Arc::clone(&arc));
        Ok(arc)
    }

    /// Compiles raw `.wasm` / `.wat` component bytes in-memory (for tests).
    pub fn compile_bytes(&self, bytes: &[u8]) -> Result<Arc<Component>> {
        let component = Component::new(&self.engine, bytes)
            .map_err(|e| anyhow::anyhow!("compiling component bytes: {e:#}"))?;
        Ok(Arc::new(component))
    }

    /// Builds a WASI 0.2 + `wasi:http` + `fyrtal:data` linker bound to `T`.
    pub fn build_linker<
        T: wasmtime_wasi::WasiView
            + wasmtime_wasi_http::WasiHttpView
            + crate::data::PostgresHost
            + crate::data::RedisHost
            + crate::data::SqliteHost
            + Send
            + 'static,
    >(
        &self,
    ) -> Result<Linker<T>> {
        let mut linker = Linker::new(&self.engine);
        wasmtime_wasi::p2::add_to_linker_async(&mut linker).map_err(|e| anyhow::anyhow!("{e:#}"))?;
        wasmtime_wasi_http::p2::add_only_http_to_linker_async(&mut linker)
            .map_err(|e| anyhow::anyhow!("{e:#}"))?;
        crate::data::DataBindings::add_to_linker(&mut linker)?;
        Ok(linker)
    }
}
