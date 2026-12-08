//! `fyrtal-wasm`: host-side scale-to-zero WebAssembly function runtime.
//!
//! Runs WASI 0.2 (`wasi:http/proxy`) and Spin OCI components inside isolated
//! Wasmtime instances with sub-millisecond cold starts, strict memory & epoch
//! CPU limits, per-project mTLS (`uses:`), and deny-by-default external `egress:`.

pub mod control;
pub mod data;
pub mod engine;
pub mod logs;
pub mod oci;
pub mod outbound;
pub mod runtime;
pub mod serve;
