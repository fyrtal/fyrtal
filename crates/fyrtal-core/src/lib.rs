//! fyrtal-core: the core control plane library.
//!
//! Contains the orchestrator, scheduler, rollout engine, agent mTLS API,
//! secrets/volumes/jobs/logs/metrics/terminal endpoints, and embedded Console UI.
//! Commercial/hosting features (multi-tenant signup, billing, Mollie payments,
//! EU VAT, SMTP mail, OAuth SSO/OIDC, support tickets) live in `fyrtal-cloud`
//! and plug in through [`hooks`].

pub mod acme_dns;
pub mod agent_api;
pub mod api;
pub mod console;
pub mod cost;
pub mod db;
pub mod db_ha;
pub mod db_tools;
pub mod deploy;
pub mod doctor;
pub mod gitops;
pub mod hooks;
pub mod hosts;
pub mod jobs;
pub mod leader;
pub mod live;
pub mod mcp;
pub mod notify;
pub mod outbound;
pub mod prom;
pub mod proxy;
pub mod public;
pub mod rbac;
pub mod registries;
pub mod requests;
pub mod rollout;
pub mod schedule;
pub mod scheduler;
pub mod secrets_api;
pub mod sqlite;
pub mod standalone_oidc;
pub mod terminal;
pub mod tls;
pub mod tokens_api;
pub mod ui;
pub mod watch;
