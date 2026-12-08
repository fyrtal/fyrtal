//! Fyrtal specifications.
//!
//! - [`app`]: the application spec a user writes, in YAML. It describes services,
//!   jobs and databases, not individual pods.
//! - [`pod`]: the pod spec a supervisor runs, in JSON. The control plane compiles
//!   an application into these.

pub mod app;
pub mod cron;
pub mod func;
pub mod hash;
pub mod pod;
pub mod terminal;
