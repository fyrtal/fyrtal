//! The application spec: what a user writes.
//!
//! ```yaml
//! apiVersion: fyrtal/v1alpha1
//! kind: Application
//! metadata:
//!   name: acme-shop
//! spec:
//!   zone: eu-de-1
//!   services:
//!     api:
//!       image: ghcr.io/acme/shop:v42
//!       port: 8080
//!       replicas: 2
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv6Addr;

use serde::{Deserialize, Serialize};

use crate::hash::fnv1a;
use crate::pod;

pub const API_VERSION: &str = "fyrtal/v1alpha1";
pub const KIND: &str = "Application";

/// Smallest reservation a pod may make.
pub const MIN_CPU: f64 = 0.1;
pub const MIN_MEMORY_MB: u64 = 128;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Application {
    pub api_version: String,
    pub kind: String,
    pub metadata: Metadata,
    pub spec: AppSpec,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AppSpec {
    #[serde(default = "default_environment")]
    pub environment: String,
    pub zone: String,
    /// Pins the host architecture. Without it the scheduler chooses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Arch>,
    #[serde(default)]
    pub services: BTreeMap<String, Service>,
    #[serde(default)]
    pub jobs: BTreeMap<String, Job>,
    #[serde(default)]
    pub databases: BTreeMap<String, Database>,
    /// Serverless scale-to-zero Wasm functions (`wasi:http/proxy` / Spin OCI artifacts).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub functions: BTreeMap<String, Function>,
    /// S3-compatible object storage buckets: platform-managed or 3rd-party (AWS S3, R2, Hetzner, B2, Garage).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub buckets: BTreeMap<String, Bucket>,
    /// Names of secrets delivered to every pod as environment variables.
    #[serde(default)]
    pub secrets: Vec<String>,
    /// Where the logs of every pod are sent besides the host's disk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logs: Option<Logs>,
    /// Path-based public routing: `hostname -> { "/prefix" -> service_name }`.
    /// Longest path prefix wins; requests are dispatched over the project's mTLS mesh.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub routes: BTreeMap<String, BTreeMap<String, String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// Loki HTTP push JSON (`{"streams":[{"stream":{...},"values":[[ns,line]]}]}`).
    #[default]
    Loki,
    /// VictoriaLogs JSON line stream (`/insert/jsonline`, one JSON object per line).
    VictoriaLogs,
    /// OpenTelemetry OTLP/HTTP JSON (`{"resourceLogs":[...]}`).
    Otlp,
    /// Generic JSON webhook (`{"labels":{...},"entries":[{"ts":...,"stream":...,"line":...}]}`).
    Json,
}

impl LogFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            LogFormat::Loki => "loki",
            LogFormat::VictoriaLogs => "victorialogs",
            LogFormat::Otlp => "otlp",
            LogFormat::Json => "json",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Logs {
    /// A service of this project that takes logs the way Loki does, on its port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loki: Option<String>,
    /// A service of this project that takes logs the way VictoriaLogs does, on its port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub victoria_logs: Option<String>,
    /// An external HTTPS URL to ship logs to (Grafana Cloud, VictoriaLogs, Axiom, Better Stack, OTLP, webhook).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Payload format for `url`: `loki` (default), `victorialogs`, `otlp`, or `json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<LogFormat>,
    /// Optional secret from `spec.secrets` sent as an auth header on `url` requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_secret: Option<String>,
    /// Optional HTTP header name for `tokenSecret` (default: `Authorization` with `Bearer ` prefix).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_header: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Arch {
    Amd64,
    Arm64,
}

impl Arch {
    pub fn as_str(self) -> &'static str {
        match self {
            Arch::Amd64 => "amd64",
            Arch::Arm64 => "arm64",
        }
    }
}

impl std::str::FromStr for Arch {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "amd64" | "x86_64" => Ok(Arch::Amd64),
            "arm64" | "aarch64" => Ok(Arch::Arm64),
            other => Err(format!("unknown architecture {other:?}")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Service {
    pub image: String,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default = "default_replicas")]
    pub replicas: u32,
    #[serde(default)]
    pub resources: Resources,
    /// Public hostname routed to this service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Gives the service a public hostname under the platform's own domain.
    #[serde(default, skip_serializing_if = "is_false")]
    pub public: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<HealthCheck>,
    /// Other services and databases this one connects to.
    #[serde(default)]
    pub uses: Uses,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Where the application serves metrics in the Prometheus text format.
    /// Nothing reads them unless a service of the project has `scrapes: true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics: Option<Metrics>,
    /// Lets this service read the metrics of every pod in the project that
    /// declares `metrics`, on a port of its own `localhost`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub scrapes: bool,
    /// Optional persistent volume mounted into this service (pins `replicas: 0` or `1` to the volume's host).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<ServiceVolume>,
    /// Read-only config files mounted into the container (`container path -> content`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub files: BTreeMap<String, String>,
    /// Secrets mounted as read-only files (`container path -> secret name from spec.secrets`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secret_files: BTreeMap<String, String>,
    /// Application protocol on `port`: `http` (HTTP/1.1, default), `h2c`, or `grpc`.
    /// Public clients always negotiate HTTP/2 or HTTP/1.1 over TLS with the supervisor.
    #[serde(default, skip_serializing_if = "Protocol::is_default")]
    pub protocol: Protocol,
    /// Multi-host replica placement intent: `spread` (default soft-spread),
    /// `strict-spread` (hard anti-affinity), or `near-db` (prefer database host).
    #[serde(default, skip_serializing_if = "PlacementMode::is_default")]
    pub placement: PlacementMode,
    /// Optional operator-defined host hardware class (e.g. `gpu-l4`, `high-mem`, `nvme`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PlacementMode {
    /// Soft-spread replicas across distinct hosts in the zone (default).
    #[default]
    Spread,
    /// Hard anti-affinity: refuses to place two replicas of this service on the same host.
    StrictSpread,
    /// Prefer placing pods on the same host as the project's database/volume host.
    NearDb,
}

impl PlacementMode {
    fn is_default(&self) -> bool {
        matches!(self, PlacementMode::Spread)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    #[default]
    Http,
    H2c,
    Grpc,
}

impl Protocol {
    fn is_default(&self) -> bool {
        matches!(self, Protocol::Http)
    }

    pub fn is_h2c(self) -> bool {
        matches!(self, Protocol::H2c | Protocol::Grpc)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ServiceVolume {
    /// Absolute mount path inside the container (e.g. `/loki` or `/data`).
    pub mount: String,
    /// Volume size, for example `20Gi`.
    pub size: String,
    /// Optional numeric UID to own the volume's data directory when created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    /// Optional numeric GID to own the volume's data directory when created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Metrics {
    /// The path to ask, such as `/metrics`.
    pub path: String,
    /// The port that answers; the service's own port when not set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Resources {
    /// Reserved vCPU. Reserved means billed.
    #[serde(default = "default_cpu")]
    pub cpu: f64,
    /// Reserved memory, for example `512Mi` or `2Gi`. Also the hard limit.
    #[serde(default = "default_memory")]
    pub memory: String,
    /// Optional ceiling for bursting above the reservation. Not billed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_limit: Option<f64>,
}

impl Default for Resources {
    fn default() -> Self {
        Self {
            cpu: default_cpu(),
            memory: default_memory(),
            cpu_limit: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct HealthCheck {
    /// Run inside the container; exit code 0 means healthy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
    /// HTTP path requested on the service's port; any answer below 400 means healthy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retries: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_period_seconds: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Job {
    pub image: String,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub run: JobRun,
    /// For `run: schedule`: when, as five cron fields in UTC, such as `0 3 * * *`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<String>,
    /// How long a run may take before it counts as failed. 15 minutes when not set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u64>,
    #[serde(default)]
    pub resources: Resources,
    #[serde(default)]
    pub uses: Uses,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Read-only config files mounted into the job container.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub files: BTreeMap<String, String>,
    /// Secrets mounted as read-only files into the job container.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secret_files: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum JobRun {
    /// Only when started by hand.
    #[default]
    Manual,
    /// To completion before every deploy; a failure stops the deploy.
    BeforeDeploy,
    /// At the times `schedule` names.
    Schedule,
}

/// Maximum number of streaming read replicas per database.
pub const MAX_READ_REPLICAS: u32 = 10;

/// Maximum number of PgBouncer pooler replicas per database.
pub const MAX_POOLER_REPLICAS: u32 = 5;

/// Mesh port exposed by PgBouncer connection pooler pods.
pub const POOLER_PORT: u16 = 6432;

/// Default PgBouncer container image.
pub const POOLER_IMAGE: &str = "docker.io/edoburu/pgbouncer:v1.24.1-p0";

/// Lightweight resource reservation per PgBouncer pooler pod.
pub const POOLER_CPU: f64 = 0.1;
pub const POOLER_MEMORY_MB: u64 = 128;

/// Mesh service name for a database's read replicas (e.g. `main` -> `main-read`).
pub fn read_replica_service_name(database: &str) -> String {
    format!("{database}-read")
}

/// Mesh service name for a database's PgBouncer connection pooler (e.g. `main` -> `main-pooler`).
pub fn pooler_service_name(database: &str) -> String {
    format!("{database}-pooler")
}

/// Persistent volume name for a single read replica pod (e.g. `main-read-0`).
pub fn read_replica_volume_name(database: &str, index: u32) -> String {
    format!("{database}-read-{index}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PoolerMode {
    Transaction,
    Session,
}

impl PoolerMode {
    pub fn as_str(self) -> &'static str {
        match self {
            PoolerMode::Transaction => "transaction",
            PoolerMode::Session => "session",
        }
    }
}

/// Built-in PgBouncer connection pooler settings for PostgreSQL databases.
/// Accepts either shorthand (`pooler: transaction` or `pooler: session`) or a
/// mapping (`pooler: { mode: transaction, maxClientConn: 1000, defaultPoolSize: 25 }`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabasePooler {
    pub mode: PoolerMode,
    pub max_client_conn: u32,
    pub default_pool_size: Option<u32>,
    pub replicas: u32,
}

impl Default for DatabasePooler {
    fn default() -> Self {
        Self {
            mode: PoolerMode::Transaction,
            max_client_conn: 500,
            default_pool_size: None,
            replicas: 1,
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PoolerInput {
    Mode(PoolerMode),
    Full(PoolerFull),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PoolerFull {
    #[serde(default = "default_pooler_mode")]
    mode: PoolerMode,
    #[serde(default = "default_max_client_conn")]
    max_client_conn: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_pool_size: Option<u32>,
    #[serde(default = "default_replicas")]
    replicas: u32,
}

fn default_pooler_mode() -> PoolerMode {
    PoolerMode::Transaction
}

fn default_max_client_conn() -> u32 {
    500
}

impl<'de> Deserialize<'de> for DatabasePooler {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match PoolerInput::deserialize(d)? {
            PoolerInput::Mode(mode) => Ok(DatabasePooler { mode, ..Default::default() }),
            PoolerInput::Full(f) => Ok(DatabasePooler {
                mode: f.mode,
                max_client_conn: f.max_client_conn,
                default_pool_size: f.default_pool_size,
                replicas: f.replicas,
            }),
        }
    }
}

impl Serialize for DatabasePooler {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.max_client_conn == 500 && self.default_pool_size.is_none() && self.replicas == 1 {
            self.mode.serialize(s)
        } else {
            PoolerFull {
                mode: self.mode,
                max_client_conn: self.max_client_conn,
                default_pool_size: self.default_pool_size,
                replicas: self.replicas,
            }
            .serialize(s)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Database {
    pub engine: Engine,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Optional explicit container image override (e.g. a custom Postgres image with extra extensions).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Volume size, for example `20Gi`.
    pub storage: String,
    #[serde(default = "default_database_resources")]
    pub resources: Resources,
    /// Number of streaming read-only replicas to run on separate hosts (0–10).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub read_replicas: u32,
    /// Optional built-in PgBouncer connection pooler (PostgreSQL only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pooler: Option<DatabasePooler>,
    /// Optional PostgreSQL extensions to enable (e.g. `[pgvector]`, `[postgis]`, `[pg_trgm, uuid-ossp]`).
    /// Selecting `pgvector` or `postgis` automatically switches to the vetted official extension image.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<String>,
    /// Optional automated off-host backups to any bucket in `spec.buckets` (managed or 3rd-party S3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<DatabaseBackup>,
    /// Optional engine configuration overrides (e.g. Postgres `max_connections`, `work_mem`,
    /// or Redis `maxmemory-policy`). Applied on top of Fyrtal's resource-based auto-tuning.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub config: BTreeMap<String, String>,
}

/// Automated database backups to an S3-compatible bucket declared in `spec.buckets`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DatabaseBackup {
    /// Name of a bucket in `spec.buckets` (platform-managed or 3rd-party S3).
    pub bucket: String,
    /// Five-field UTC cron schedule (defaults to daily at 02:00 UTC: `"0 2 * * *"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<String>,
    /// Optional key prefix inside the bucket (defaults to `<project>/<database>/`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// Optional retention in days.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_days: Option<u32>,
    /// PostgreSQL only: archive the write-ahead log to the bucket as it is written, and
    /// take a base backup with every scheduled backup, so the database can be brought
    /// back to any second since the first base backup.
    #[serde(default, skip_serializing_if = "is_false")]
    pub point_in_time: bool,
}

/// Default daily backup schedule: 02:00 UTC.
pub const DEFAULT_BACKUP_SCHEDULE: &str = "0 2 * * *";

impl DatabaseBackup {
    pub fn schedule(&self) -> &str {
        self.schedule.as_deref().unwrap_or(DEFAULT_BACKUP_SCHEDULE)
    }
}

/// An S3-compatible object storage bucket: either platform-managed or backed by
/// any 3rd-party S3 provider (AWS S3, Cloudflare R2, Hetzner Object Storage, B2, Scaleway, MinIO).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Bucket {
    /// Third-party S3 endpoint URL (e.g. `https://s3.eu-central-1.amazonaws.com`).
    /// When omitted, the bucket is managed by the platform's own S3 backend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// External bucket name (required when `endpoint` is set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket: Option<String>,
    /// S3 region (e.g. `eu-central-1`, `auto`, `fsn1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Optional key prefix inside the bucket (e.g. `prod/uploads/`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// Name of a secret in `spec.secrets` holding the S3 access key ID (for 3rd-party buckets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_key_secret: Option<String>,
    /// Name of a secret in `spec.secrets` holding the S3 secret access key (for 3rd-party buckets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_key_secret: Option<String>,
    /// Use path-style S3 URLs (`endpoint/bucket/key`) instead of virtual-hosted style.
    #[serde(default, skip_serializing_if = "is_false")]
    pub force_path_style: bool,
    /// Name of a secret in `spec.secrets` holding the PEM certificate of the authority that
    /// signed the endpoint's certificate, for S3 behind a private CA (MinIO or Garage on
    /// premises). Pods that use the bucket find it at the path in `AWS_CA_BUNDLE`, which
    /// the AWS SDKs read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_secret: Option<String>,
    /// Managed buckets only: expose objects publicly read-only.
    #[serde(default, skip_serializing_if = "is_false")]
    pub public: bool,
    /// Managed buckets only: storage quota, for example `50Gi`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_size: Option<String>,
    /// Optional object expiry in days.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_days: Option<u32>,
    /// Managed buckets only: allowed browser origins for direct presigned uploads.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cors_origins: Vec<String>,
}

impl Bucket {
    /// True when backed by a user-supplied 3rd-party S3 provider rather than platform storage.
    pub fn is_external(&self) -> bool {
        self.endpoint.is_some()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Engine {
    Postgres,
    /// Redis, keeping its data: every write is appended to a file on the volume.
    Redis,
    /// SQLite behind a server (libSQL's `sqld`), so that many pods can share one
    /// database file. Applications reach it over HTTP with a libSQL client; nothing
    /// but the server opens the file.
    Sqlite,
}

impl Engine {
    pub fn as_str(self) -> &'static str {
        match self {
            Engine::Postgres => "postgres",
            Engine::Redis => "redis",
            Engine::Sqlite => "sqlite",
        }
    }

    pub fn default_version(self) -> &'static str {
        match self {
            Engine::Postgres => DEFAULT_POSTGRES_VERSION,
            Engine::Redis => DEFAULT_REDIS_VERSION,
            Engine::Sqlite => DEFAULT_SQLITE_VERSION,
        }
    }

    fn port(self) -> u16 {
        match self {
            Engine::Postgres => POSTGRES_PORT,
            Engine::Redis => REDIS_PORT,
            Engine::Sqlite => SQLITE_PORT,
        }
    }

    /// Where the engine's image keeps its data.
    fn mount(self) -> &'static str {
        match self {
            Engine::Postgres => POSTGRES_MOUNT,
            Engine::Redis => "/data",
            Engine::Sqlite => "/var/lib/sqld",
        }
    }

    /// The variable the engine's own pod finds its password in. For SQLite it is the
    /// key the server checks tokens against, not a password: see `Derived::SqliteAuthKey`.
    fn password_var(self) -> &'static str {
        match self {
            Engine::Postgres => "POSTGRES_PASSWORD",
            Engine::Redis => "REDIS_PASSWORD",
            Engine::Sqlite => "SQLD_AUTH_JWT_KEY",
        }
    }

    /// The variable applications conventionally read this engine's address from.
    fn url_var(self) -> &'static str {
        match self {
            Engine::Postgres => "DATABASE_URL",
            Engine::Redis => "REDIS_URL",
            Engine::Sqlite => "SQLITE_URL",
        }
    }

    /// The image the engine runs from when the spec names none.
    pub fn stock_image(self, version: &str) -> String {
        match self {
            Engine::Postgres | Engine::Redis => format!("docker.io/library/{}:{version}", self.as_str()),
            Engine::Sqlite => format!("ghcr.io/tursodatabase/libsql-server:{version}"),
        }
    }

    /// The conventional read-replica URL variable for this engine.
    fn read_url_var(self) -> &'static str {
        match self {
            Engine::Postgres => "DATABASE_READ_URL",
            Engine::Redis => "REDIS_READ_URL",
            Engine::Sqlite => "SQLITE_READ_URL",
        }
    }
}

/// Computes resource-aware PostgreSQL GUC parameters (`-c key=value`) with
/// `pg_stat_statements` enabled out of the box, merged with user overrides.
pub fn postgres_tuning(memory_mb: u64, cpu: f64, overrides: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let shared_buffers_mb = (memory_mb / 4).clamp(32, 16_384);
    let effective_cache_mb = ((memory_mb.saturating_mul(7)) / 10).clamp(64, 49_152);
    let maintenance_work_mb = (memory_mb / 16).clamp(16, 2_048);
    let max_connections = (memory_mb / 10).clamp(40, 500);
    let work_mem_mb = ((memory_mb / 4) / max_connections.max(1)).clamp(2, 64);
    let cpus = (cpu.ceil().max(1.0) as u32).clamp(1, 32);
    let max_worker_processes = cpus.clamp(4, 32);
    let max_parallel_workers = cpus.clamp(1, 16);
    let max_parallel_per_gather = (cpus / 2).clamp(1, 4);

    let mut params = BTreeMap::from([
        ("shared_buffers".to_string(), format!("{shared_buffers_mb}MB")),
        ("effective_cache_size".to_string(), format!("{effective_cache_mb}MB")),
        ("maintenance_work_mem".to_string(), format!("{maintenance_work_mb}MB")),
        ("work_mem".to_string(), format!("{work_mem_mb}MB")),
        ("max_connections".to_string(), max_connections.to_string()),
        ("checkpoint_completion_target".to_string(), "0.9".to_string()),
        ("random_page_cost".to_string(), "1.1".to_string()),
        ("effective_io_concurrency".to_string(), "200".to_string()),
        ("max_worker_processes".to_string(), max_worker_processes.to_string()),
        ("max_parallel_workers".to_string(), max_parallel_workers.to_string()),
        ("max_parallel_workers_per_gather".to_string(), max_parallel_per_gather.to_string()),
        ("shared_preload_libraries".to_string(), "pg_stat_statements".to_string()),
        ("pg_stat_statements.track".to_string(), "all".to_string()),
        ("pg_stat_statements.max".to_string(), "5000".to_string()),
        ("track_io_timing".to_string(), "on".to_string()),
    ]);
    for (k, v) in overrides {
        params.insert(k.clone(), v.clone());
    }
    params
}

/// Normalizes friendly extension aliases to their PostgreSQL `CREATE EXTENSION` name.
pub fn canonical_extension_name(ext: &str) -> &str {
    match ext {
        "pgvector" => "vector",
        other => other,
    }
}

impl Database {
    /// The version in use: the one the spec names, or the engine's default.
    pub fn version(&self) -> &str {
        self.version.as_deref().unwrap_or(self.engine.default_version())
    }

    /// Resolves the container image for this database, automatically selecting
    /// vetted official extension images for `pgvector` or `postgis` unless an
    /// explicit `image:` override is provided.
    pub fn resolved_image(&self) -> Result<String, String> {
        if let Some(custom) = self.image.as_deref().filter(|s| !s.is_empty()) {
            return Ok(custom.to_string());
        }
        if self.engine == Engine::Postgres {
            let needs_vector = self.extensions.iter().any(|e| matches!(e.as_str(), "pgvector" | "vector"));
            let needs_postgis = self
                .extensions
                .iter()
                .any(|e| matches!(e.as_str(), "postgis" | "postgis_topology" | "postgis_raster"));
            if needs_vector && needs_postgis {
                return Err("combining postgis and pgvector requires an explicit databases.<name>.image containing both extensions".into());
            }
            if needs_postgis {
                let major = postgres_major(self.version()).unwrap_or(17);
                return Ok(format!("docker.io/postgis/postgis:{major}-3.5"));
            }
            if needs_vector {
                let major = postgres_major(self.version()).unwrap_or(17);
                return Ok(format!("docker.io/pgvector/pgvector:pg{major}"));
            }
        }
        Ok(self.engine.stock_image(self.version()))
    }
}

fn default_environment() -> String {
    "production".to_string()
}
fn default_replicas() -> u32 {
    1
}
fn default_cpu() -> f64 {
    MIN_CPU
}
fn default_memory() -> String {
    format!("{MIN_MEMORY_MB}Mi")
}
fn default_database_resources() -> Resources {
    Resources {
        cpu: 0.5,
        memory: "512Mi".to_string(),
        cpu_limit: None,
    }
}

/// A serverless scale-to-zero WebAssembly function (`wasi:http/proxy` / Spin OCI artifact).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Function {
    /// OCI Wasm / Spin registry image reference.
    pub image: String,
    /// Public hostname routed to this function.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Gives the function a public hostname under the platform's own domain.
    #[serde(default, skip_serializing_if = "is_false")]
    pub public: bool,
    /// Project services, functions, or S3 buckets this function connects to.
    #[serde(default)]
    pub uses: Uses,
    /// Explicit external HTTP/HTTPS origins this function is allowed to call (deny-by-default).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egress: Vec<String>,
    /// Plain environment variables injected into `wasi:cli/environment`.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Maximum Wasm linear memory per invocation (default `"32Mi"`, range `4Mi..=256Mi`).
    #[serde(default = "default_function_memory")]
    pub max_memory: String,
    /// Maximum wall-clock / epoch timeout per invocation in milliseconds (default `5000`, range `100..=30000`).
    #[serde(default = "default_function_timeout_ms")]
    pub timeout_ms: u64,
    /// Maximum concurrent invocations per host (default `64`, range `1..=1024`).
    #[serde(default = "default_function_concurrency")]
    pub max_concurrency: u32,
    /// Optional 5-field UTC cron schedule (e.g. `"*/5 * * * *"`). Fires `POST /.fyrtal/cron`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<String>,
}

impl Function {
    /// Whether the function is reachable from the internet directly.
    pub fn is_public(&self) -> bool {
        self.public || self.host.is_some()
    }
}

fn default_function_memory() -> String {
    format!("{}Mi", crate::func::DEFAULT_FUNCTION_MEMORY_MB)
}
fn default_function_timeout_ms() -> u64 {
    crate::func::DEFAULT_FUNCTION_TIMEOUT_MS
}
fn default_function_concurrency() -> u32 {
    crate::func::DEFAULT_FUNCTION_CONCURRENCY
}

/// A compiled function ready to be stored and sent to a host's `fyrtal-wasm` daemon.
#[derive(Debug, Clone, PartialEq)]
pub struct CompiledFunction {
    pub spec: crate::func::FunctionSpec,
    /// Variable name to the way its value is derived (e.g. managed bucket credentials).
    pub derived: BTreeMap<String, Derived>,
}

/// What a service or job connects to: other services and databases, each
/// reached on a port of the pod's own `localhost`.
///
/// ```yaml
/// uses: [api, main]     # ports are assigned: api 10000, main 10001
/// uses:                 # or each with the port the application expects
///   api: 10000
///   main: 5432
/// ```
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Uses(pub Vec<Use>);

#[derive(Debug, Clone, PartialEq)]
pub struct Use {
    pub name: String,
    /// The port the spec names, if it names one.
    pub port: Option<u16>,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum UsesForm {
    Names(Vec<String>),
    Ports(BTreeMap<String, u16>),
}

impl<'de> Deserialize<'de> for Uses {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Uses(match UsesForm::deserialize(d)? {
            UsesForm::Names(names) => names.into_iter().map(|name| Use { name, port: None }).collect(),
            UsesForm::Ports(ports) => ports.into_iter().map(|(name, port)| Use { name, port: Some(port) }).collect(),
        }))
    }
}

impl Serialize for Uses {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.0.iter().all(|u| u.port.is_none()) {
            UsesForm::Names(self.names().cloned().collect()).serialize(s)
        } else {
            UsesForm::Ports(self.ports().into_iter().map(|(name, port)| (name.to_string(), port)).collect()).serialize(s)
        }
    }
}

impl Uses {
    pub fn names(&self) -> impl Iterator<Item = &String> {
        self.0.iter().map(|u| &u.name)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Every dependency with the port it is reached on. One that names no port
    /// gets, in order, the lowest port from [`pod::LOCAL_PORT_FIRST`] up that
    /// no other dependency has.
    pub fn ports(&self) -> Vec<(&str, u16)> {
        let mut taken: Vec<u16> = self.0.iter().filter_map(|u| u.port).collect();
        self.0
            .iter()
            .map(|u| {
                let port = u.port.unwrap_or_else(|| {
                    let free = (pod::LOCAL_PORT_FIRST..=u16::MAX).find(|p| !taken.contains(p)).unwrap_or(0);
                    taken.push(free);
                    free
                });
                (u.name.as_str(), port)
            })
            .collect()
    }
}

/// More dependencies than this in one service is a mistake, not a design.
const MAX_USES: usize = 1000;

/// Every problem found in a spec, not just the first.
#[derive(Debug, Clone, PartialEq)]
pub struct SpecErrors(pub Vec<String>);

impl fmt::Display for SpecErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.join("; "))
    }
}

impl std::error::Error for SpecErrors {}

/// What a project reserves on its host.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Reservation {
    pub cpu: f64,
    pub memory_mb: u64,
    pub volume_mb: u64,
}

/// User and database every managed PostgreSQL starts with.
pub const DATABASE_USER: &str = "app";
pub const DATABASE_NAME: &str = "app";
const POSTGRES_PORT: u16 = 5432;
const REDIS_PORT: u16 = 6379;
pub const DEFAULT_REDIS_VERSION: &str = "7";
/// libSQL's server speaks HTTP here.
pub const SQLITE_PORT: u16 = 8080;
/// A version of libSQL's server, which is what `engine: sqlite` runs.
pub const DEFAULT_SQLITE_VERSION: &str = "v0.24.33";
/// In a SQLite database's own pod: tokens for the server beside it.
pub const SQLITE_POD_TOKEN: &str = "FYRTAL_SQLITE_TOKEN";
pub const SQLITE_POD_READ_TOKEN: &str = "FYRTAL_SQLITE_READ_TOKEN";
/// The directory, below the mount point, the server keeps the database in.
const SQLITE_DATA: &str = "/var/lib/sqld/data";
const POSTGRES_MOUNT: &str = "/var/lib/postgresql/data";

/// A volume a pod needs. It belongs to the project, not to the pod: pods come
/// and go with every change, the volume stays.
#[derive(Debug, Clone, PartialEq)]
pub struct VolumeClaim {
    pub id: String,
    /// The database or service it serves.
    pub name: String,
    pub size_mb: u64,
    /// Absolute mount path inside the container.
    pub mount: String,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

/// A secret value the platform works out itself, as opposed to one a user sets.
/// The pod's spec holds only the variable's name; this says how to produce the value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Derived {
    /// The password the platform generated for a database.
    DatabasePassword { database: String },
    /// `postgres://app:<password>@<address>/app`, where `address` is the pod's
    /// own local port leading to the database.
    PostgresUrl { database: String, address: String },
    /// `redis://default:<password>@<address>/0`, likewise. The user is named because
    /// Redis's own client does not sign in with a password alone in an address.
    RedisUrl { database: String, address: String },
    /// What a SQLite database's server checks tokens against: the public half of a
    /// key pair worked out from the database's password, in URL-safe base64.
    SqliteAuthKey { database: String },
    /// A token signed with the private half of that pair, which the server takes
    /// as proof that the caller may read and, unless `read_only`, write.
    SqliteToken {
        database: String,
        #[serde(default)]
        read_only: bool,
    },
    /// A value the platform keeps for the pod under this name, such as the
    /// address of the database an import copies from.
    Kept { name: String },
    /// Copies the value of a user-provided secret from `spec.secrets` under another env var name
    /// (used to wire 3rd-party S3 bucket credentials into standard `<NAME>_ACCESS_KEY_ID` / `AWS_*` vars).
    SecretAlias { secret: String },
    /// Platform-managed S3 bucket endpoint URL.
    BucketEndpoint { bucket: String },
    /// Platform-managed S3 bucket physical name.
    BucketName { bucket: String },
    /// Platform-managed S3 bucket region.
    BucketRegion { bucket: String },
    /// Platform-managed S3 bucket scoped access key ID.
    BucketAccessKey { bucket: String },
    /// Platform-managed S3 bucket scoped secret access key.
    BucketSecretKey { bucket: String },
}

/// A pod ready to be stored and sent to a host.
#[derive(Debug, Clone, PartialEq)]
pub struct Compiled {
    pub spec: pod::PodSpec,
    /// Variable name to the way its value is derived. Every name here is also in `spec.secrets`.
    pub derived: BTreeMap<String, Derived>,
}

/// What a pod is for. It decides how a deploy treats the pod.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PodKind {
    /// Replaced without interruption: the new pod is healthy before the old one stops.
    Service,
    /// Owns a volume, so the old pod stops before the new one starts.
    Database,
    /// Runs once to completion.
    Job,
}

impl PodKind {
    pub fn as_str(self) -> &'static str {
        match self {
            PodKind::Service => "service",
            PodKind::Database => "database",
            PodKind::Job => "job",
        }
    }
}

/// How long a job may run when its spec does not say.
pub const DEFAULT_JOB_TIMEOUT_SECS: u64 = 15 * 60;

/// One pod of a service, a database or a job, before it has addresses.
#[derive(Debug, Clone, PartialEq)]
pub struct PodTemplate {
    pub id: String,
    /// The service, database or job this pod belongs to.
    pub service: String,
    pub kind: PodKind,
    pub index: u32,
    pub cpu: f64,
    pub memory_mb: u64,
    cpu_limit: Option<f64>,
    /// Whether the edge routes public traffic to this pod.
    pub public: bool,
    /// What this pod connects to: the name, the engine if it is a database,
    /// and the port on the pod's `localhost` that leads there.
    pub uses: Vec<(String, Option<Engine>, u16)>,
    /// Read-replica upstream service name (`main-read`) -> primary database name (`main`).
    read_sources: BTreeMap<String, String>,
    /// Connection-pooler upstream service name (`main-pooler`) -> primary database name (`main`).
    pool_sources: BTreeMap<String, String>,
    pub volume: Option<VolumeClaim>,
    /// Set for a database pod: the database's name and engine.
    database: Option<(String, Engine)>,
    secrets: Vec<String>,
    environment: String,
    port: Option<u16>,
    image: String,
    command: Vec<String>,
    env: BTreeMap<String, String>,
    health: Option<pod::Health>,
    stop_grace_secs: u64,
    /// Variables whose values the platform keeps for this pod: variable to the name it is kept under.
    kept: BTreeMap<String, String>,
    metrics: Option<pod::Metrics>,
    scrapes: bool,
    files: Vec<pod::FileMount>,
    h2c: bool,
    /// Path routes owned by this pod's public listener: `(hostname, path, target_service, target_h2c)`.
    routes: Vec<(String, String, String, bool)>,
    /// Multi-host placement mode for this pod.
    pub placement: PlacementMode,
    /// Optional host hardware class required for this pod.
    pub class: Option<String>,
    /// Total replicas of this service in the spec.
    pub replicas: u32,
    /// Optional shared host-spreading group (used to spread a database's read
    /// replicas away from its primary and from each other).
    pub spread_group: Option<String>,
    /// S3 buckets this pod uses (`(logical_name, bucket_spec)`).
    pub buckets: Vec<(String, Bucket)>,
    /// Whether the pod gets Fyrtal's database tool mounted.
    pub tools: bool,
}

/// `main-db` becomes `MAIN_DB`.
fn env_prefix(name: &str) -> String {
    name.to_ascii_uppercase().replace('-', "_")
}

impl PodTemplate {
    /// Completes the pod with its addresses and its identity inside the project.
    ///
    /// `identity_of` turns `(environment, service)` into the name that appears in
    /// certificates. Every dependency gets a local port and `<NAME>_ADDR`. A
    /// service also gets `<NAME>_URL` with an `http://` address. A database gets
    /// `<NAME>_URL` with a full `postgres://` address including the password, and,
    /// when it is the only database the pod uses, `DATABASE_URL` as well; those
    /// two are secrets. A variable the spec sets itself is always left alone.
    pub fn into_pod_spec(
        self,
        address: Ipv6Addr,
        service_address: Ipv6Addr,
        identity_of: impl Fn(&str, &str) -> String,
    ) -> Compiled {
        let mut env = self.env;
        let mut secrets = self.secrets;
        let mut derived = BTreeMap::new();
        let mut uses = Vec::new();
        for (name, engine, local_port) in &self.uses {
            let local_port = *local_port;
            // The same in every pod: the supervisor listens inside the pod's own namespace.
            let addr = format!("localhost:{local_port}");
            let prefix = env_prefix(name);
            if let Some(engine) = engine {
                let is_read = self.read_sources.contains_key(name);
                let is_pool = self.pool_sources.contains_key(name);
                let has_companion_pool = !is_read && !is_pool && self.pool_sources.values().any(|p| p == name);

                let (password_db, names): (&str, Vec<String>) = if let Some(primary_db) = self.read_sources.get(name) {
                    let read_count = self
                        .uses
                        .iter()
                        .filter(|(n, e, _)| e == &Some(*engine) && self.read_sources.contains_key(n))
                        .count();
                    let mut vars = vec![format!("{prefix}_URL")];
                    if read_count == 1 {
                        vars.push(engine.read_url_var().to_string());
                    }
                    (primary_db.as_str(), vars)
                } else if let Some(primary_db) = self.pool_sources.get(name) {
                    // Pooled upstream supplies the primary `DATABASE_URL` and `<DB>_URL` (plus `<DB>_POOLED_URL`)!
                    let primary_prefix = env_prefix(primary_db);
                    let primary_count = self
                        .uses
                        .iter()
                        .filter(|(n, e, _)| {
                            e == &Some(*engine)
                                && !self.read_sources.contains_key(n)
                                && !self.pool_sources.values().any(|p| p == n)
                        })
                        .count();
                    let mut vars = vec![format!("{primary_prefix}_URL"), format!("{primary_prefix}_POOLED_URL")];
                    if primary_count == 1 {
                        vars.push(engine.url_var().to_string());
                    }
                    (primary_db.as_str(), vars)
                } else if has_companion_pool {
                    // Direct primary upstream next to an active pooler supplies `DATABASE_DIRECT_URL` / `<DB>_DIRECT_URL`.
                    let primary_count = self
                        .uses
                        .iter()
                        .filter(|(n, e, _)| e == &Some(*engine) && self.pool_sources.values().any(|p| p == n))
                        .count();
                    let mut vars = vec![format!("{prefix}_DIRECT_URL")];
                    if primary_count == 1 {
                        vars.push("DATABASE_DIRECT_URL".to_string());
                    }
                    (name.as_str(), vars)
                } else {
                    let primary_count = self
                        .uses
                        .iter()
                        .filter(|(n, e, _)| {
                            e == &Some(*engine)
                                && !self.read_sources.contains_key(n)
                                && !self.pool_sources.contains_key(n)
                        })
                        .count();
                    let mut vars = vec![format!("{prefix}_URL")];
                    if primary_count == 1 {
                        vars.push(engine.url_var().to_string());
                    }
                    (name.as_str(), vars)
                };
                for var in names {
                    if env.contains_key(&var) || secrets.contains(&var) {
                        continue;
                    }
                    let how = match engine {
                        Engine::Postgres => Derived::PostgresUrl { database: password_db.to_string(), address: addr.clone() },
                        Engine::Redis => Derived::RedisUrl { database: password_db.to_string(), address: addr.clone() },
                        // A libSQL client takes the address and the token apart, so they come
                        // as two variables: `<NAME>_URL`, which is no secret, and beside it
                        // `<NAME>_AUTH_TOKEN`, which is.
                        Engine::Sqlite => {
                            let token_var = format!("{}_AUTH_TOKEN", var.strip_suffix("_URL").unwrap_or(&var));
                            env.insert(var, format!("http://{addr}"));
                            if !env.contains_key(&token_var) && !secrets.contains(&token_var) {
                                secrets.push(token_var.clone());
                                derived.insert(token_var, Derived::SqliteToken { database: password_db.to_string(), read_only: false });
                            }
                            continue;
                        }
                    };
                    secrets.push(var.clone());
                    derived.insert(var, how);
                }
            } else {
                let url_var = format!("{prefix}_URL");
                if !secrets.contains(&url_var) {
                    env.entry(url_var).or_insert_with(|| format!("http://{addr}"));
                }
            }
            let addr_var = format!("{prefix}_ADDR");
            if !secrets.contains(&addr_var) {
                env.entry(addr_var).or_insert(addr);
            }
            uses.push(pod::Upstream {
                name: name.clone(),
                identity: identity_of(&self.environment, name),
                local_port,
            });
        }

        if self.scrapes && !secrets.iter().any(|s| s == "FYRTAL_SCRAPE_URL") {
            // Where a collector finds the pods to scrape; `/targets` there is what Prometheus reads for HTTP service discovery.
            env.entry("FYRTAL_SCRAPE_URL".to_string()).or_insert_with(|| format!("http://localhost:{}", pod::SCRAPE_PORT));
        }

        for (var, name) in self.kept {
            secrets.push(var.clone());
            derived.insert(var, Derived::Kept { name });
        }

        // Inject S3 bucket endpoints and credentials for every bucket listed in `uses`.
        let mut files = self.files;
        let single_bucket = self.buckets.len() == 1;
        let add_plain = |env: &mut BTreeMap<String, String>, secrets: &[String], key: String, val: String| {
            if !secrets.contains(&key) {
                env.entry(key).or_insert(val);
            }
        };
        let add_derived = |env: &BTreeMap<String, String>,
                           secrets: &mut Vec<String>,
                           derived: &mut BTreeMap<String, Derived>,
                           key: String,
                           how: Derived| {
            if !env.contains_key(&key) && !secrets.contains(&key) {
                secrets.push(key.clone());
                derived.insert(key, how);
            }
        };
        for (name, b) in &self.buckets {
            let prefix = env_prefix(name);
            if b.is_external() {
                let endpoint = b.endpoint.clone().unwrap_or_default();
                let bucket_name = b.bucket.clone().unwrap_or_else(|| name.clone());
                let region = b.region.clone().unwrap_or_else(|| "auto".to_string());
                add_plain(&mut env, &secrets, format!("{prefix}_ENDPOINT"), endpoint.clone());
                add_plain(&mut env, &secrets, format!("{prefix}_BUCKET"), bucket_name.clone());
                add_plain(&mut env, &secrets, format!("{prefix}_REGION"), region.clone());
                if let Some(p) = &b.prefix {
                    add_plain(&mut env, &secrets, format!("{prefix}_PREFIX"), p.clone());
                }
                if b.force_path_style {
                    add_plain(&mut env, &secrets, format!("{prefix}_FORCE_PATH_STYLE"), "true".to_string());
                }
                if let Some(ak) = &b.access_key_secret {
                    add_derived(&env, &mut secrets, &mut derived, format!("{prefix}_ACCESS_KEY_ID"), Derived::SecretAlias { secret: ak.clone() });
                }
                if let Some(sk) = &b.secret_key_secret {
                    add_derived(&env, &mut secrets, &mut derived, format!("{prefix}_SECRET_ACCESS_KEY"), Derived::SecretAlias { secret: sk.clone() });
                }
                if let Some(ca) = &b.ca_secret {
                    let path = format!("/etc/fyrtal/buckets/{name}-ca.pem");
                    if !secrets.contains(ca) {
                        secrets.push(ca.clone());
                    }
                    files.push(pod::FileMount { path: path.clone(), content: None, secret: Some(ca.clone()) });
                    add_plain(&mut env, &secrets, format!("{prefix}_CA_BUNDLE"), path.clone());
                    if single_bucket {
                        add_plain(&mut env, &secrets, "AWS_CA_BUNDLE".to_string(), path);
                    }
                }
                if single_bucket {
                    add_plain(&mut env, &secrets, "AWS_ENDPOINT_URL_S3".to_string(), endpoint);
                    add_plain(&mut env, &secrets, "S3_BUCKET".to_string(), bucket_name);
                    add_plain(&mut env, &secrets, "AWS_REGION".to_string(), region);
                    if let Some(p) = &b.prefix {
                        add_plain(&mut env, &secrets, "S3_PREFIX".to_string(), p.clone());
                    }
                    if b.force_path_style {
                        add_plain(&mut env, &secrets, "AWS_S3_FORCE_PATH_STYLE".to_string(), "true".to_string());
                    }
                    if let Some(ak) = &b.access_key_secret {
                        add_derived(&env, &mut secrets, &mut derived, "AWS_ACCESS_KEY_ID".to_string(), Derived::SecretAlias { secret: ak.clone() });
                    }
                    if let Some(sk) = &b.secret_key_secret {
                        add_derived(&env, &mut secrets, &mut derived, "AWS_SECRET_ACCESS_KEY".to_string(), Derived::SecretAlias { secret: sk.clone() });
                    }
                }
            } else {
                add_derived(&env, &mut secrets, &mut derived, format!("{prefix}_ENDPOINT"), Derived::BucketEndpoint { bucket: name.clone() });
                add_derived(&env, &mut secrets, &mut derived, format!("{prefix}_BUCKET"), Derived::BucketName { bucket: name.clone() });
                add_derived(&env, &mut secrets, &mut derived, format!("{prefix}_REGION"), Derived::BucketRegion { bucket: name.clone() });
                add_derived(&env, &mut secrets, &mut derived, format!("{prefix}_ACCESS_KEY_ID"), Derived::BucketAccessKey { bucket: name.clone() });
                add_derived(&env, &mut secrets, &mut derived, format!("{prefix}_SECRET_ACCESS_KEY"), Derived::BucketSecretKey { bucket: name.clone() });
                if let Some(p) = &b.prefix {
                    add_plain(&mut env, &secrets, format!("{prefix}_PREFIX"), p.clone());
                }
                if b.force_path_style {
                    add_plain(&mut env, &secrets, format!("{prefix}_FORCE_PATH_STYLE"), "true".to_string());
                }
                if single_bucket {
                    add_derived(&env, &mut secrets, &mut derived, "AWS_ENDPOINT_URL_S3".to_string(), Derived::BucketEndpoint { bucket: name.clone() });
                    add_derived(&env, &mut secrets, &mut derived, "S3_BUCKET".to_string(), Derived::BucketName { bucket: name.clone() });
                    add_derived(&env, &mut secrets, &mut derived, "AWS_REGION".to_string(), Derived::BucketRegion { bucket: name.clone() });
                    add_derived(&env, &mut secrets, &mut derived, "AWS_ACCESS_KEY_ID".to_string(), Derived::BucketAccessKey { bucket: name.clone() });
                    add_derived(&env, &mut secrets, &mut derived, "AWS_SECRET_ACCESS_KEY".to_string(), Derived::BucketSecretKey { bucket: name.clone() });
                    if let Some(p) = &b.prefix {
                        add_plain(&mut env, &secrets, "S3_PREFIX".to_string(), p.clone());
                    }
                    if b.force_path_style {
                        add_plain(&mut env, &secrets, "AWS_S3_FORCE_PATH_STYLE".to_string(), "true".to_string());
                    }
                }
            }
        }

        if let Some((database, engine)) = &self.database {
            secrets.push(engine.password_var().to_string());
            let how = match engine {
                Engine::Postgres | Engine::Redis => Derived::DatabasePassword { database: database.clone() },
                Engine::Sqlite => Derived::SqliteAuthKey { database: database.clone() },
            };
            derived.insert(engine.password_var().to_string(), how);
            // The server's own pod holds a token of each kind as well, for what the
            // console asks it: nothing that reaches a host's command line carries one.
            if *engine == Engine::Sqlite {
                for (var, read_only) in [(SQLITE_POD_TOKEN, false), (SQLITE_POD_READ_TOKEN, true)] {
                    secrets.push(var.to_string());
                    derived.insert(var.to_string(), Derived::SqliteToken { database: database.clone(), read_only });
                }
            }
        }

        let public_routes: Vec<pod::PublicRoute> = self
            .routes
            .into_iter()
            .map(|(hostname, path, target_service, h2c)| pod::PublicRoute {
                hostname,
                path,
                identity: identity_of(&self.environment, &target_service),
                service: target_service,
                h2c,
            })
            .collect();

        let spec = pod::PodSpec {
            mesh: Some(pod::Mesh {
                identity: identity_of(&self.environment, &self.service),
                app_port: self.port,
                uses,
                public: self.public,
                metrics: self.metrics,
                scrapes: self.scrapes,
                h2c: self.h2c,
                routes: public_routes,
            }),
            id: self.id,
            image: self.image,
            command: self.command,
            env,
            secrets,
            network: pod::Network {
                address,
                service_address: Some(service_address),
            },
            volumes: self
                .volume
                .iter()
                .map(|v| pod::VolumeMount { id: v.id.clone(), path: v.mount.clone() })
                .collect(),
            files,
            resources: pod::Resources {
                cpu: Some(self.cpu),
                memory_mb: Some(self.memory_mb),
                cpu_limit: self.cpu_limit,
            },
            health: self.health,
            restart: if self.kind == PodKind::Job { pod::Restart::Never } else { pod::Restart::Always },
            stop_grace_secs: self.stop_grace_secs,
            tools: self.tools,
        };
        Compiled { spec, derived }
    }
}

/// Rejects YAML documents that contain excessive alias references (YAML bombs).
fn check_yaml_limits(yaml: &str) -> Result<(), String> {
    if yaml.len() > 512 * 1024 {
        return Err("application spec exceeds 512 KiB".to_string());
    }
    let aliases = yaml
        .split(|c: char| c.is_whitespace() || matches!(c, '[' | ']' | '{' | '}' | ',' | ':'))
        .filter(|tok| tok.len() > 1 && tok.starts_with('*') && tok.as_bytes()[1].is_ascii_alphanumeric())
        .count();
    if aliases > 16 {
        return Err("YAML aliases are not allowed in application specs".to_string());
    }
    Ok(())
}

struct CompiledUses {
    uses: Vec<(String, Option<Engine>, u16)>,
    read_sources: BTreeMap<String, String>,
    pool_sources: BTreeMap<String, String>,
}

impl Application {
    /// Parses and validates a spec. On failure, lists every problem found.
    pub fn parse(yaml: &str) -> Result<Self, SpecErrors> {
        check_yaml_limits(yaml).map_err(|e| SpecErrors(vec![e]))?;
        let app: Application = serde_yaml_ng::from_str(yaml)
            .map_err(|e| SpecErrors(vec![format!("not a valid application spec: {e}")]))?;
        let problems = app.problems();
        if problems.is_empty() {
            Ok(app)
        } else {
            Err(SpecErrors(problems))
        }
    }

    pub fn name(&self) -> &str {
        &self.metadata.name
    }

    /// Produces an isolated ephemeral preview spec from this application:
    /// - names the project `<base>-<slug>` and sets `spec.environment: preview-<slug>`
    ///   (isolated by mTLS scope and RBAC from production),
    /// - removes custom `host:` / `spec.routes` (promoting `host:` services to `public: true`
    ///   so they receive automatic installation preview URLs without colliding with prod),
    /// - clamps service replicas > 1 down to 1, drops database read replicas, and drops
    ///   cron schedules on jobs.
    pub fn for_preview(&self, raw_slug: &str) -> Result<Application, String> {
        let slug: String = raw_slug
            .trim()
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let slug = slug.trim_matches('-').to_string();
        if slug.is_empty() || slug.len() > 24 {
            return Err(format!("preview slug {raw_slug:?} must be 1..24 alphanumeric/hyphen characters"));
        }
        let max_base = 48usize.saturating_sub(slug.len() + 1);
        let base = self.metadata.name.trim_end_matches('-');
        let base_cut = if base.len() > max_base {
            base[..max_base].trim_end_matches('-')
        } else {
            base
        };
        let preview_name = format!("{base_cut}-{slug}");
        let mut preview = self.clone();
        preview.metadata.name = preview_name;
        preview.spec.environment = format!("preview-{slug}");
        preview.spec.routes.clear();
        for svc in preview.spec.services.values_mut() {
            if svc.host.take().is_some() && svc.port.is_some() {
                svc.public = true;
            }
            if svc.replicas > 1 {
                svc.replicas = 1;
            }
        }
        for func in preview.spec.functions.values_mut() {
            if func.host.take().is_some() {
                func.public = true;
            }
        }
        for db in preview.spec.databases.values_mut() {
            db.read_replicas = 0;
        }
        for job in preview.spec.jobs.values_mut() {
            job.schedule = None;
        }
        let yaml = preview.to_yaml()?;
        Application::parse(&yaml).map_err(|e| e.0.join("; "))
    }

    fn problems(&self) -> Vec<String> {
        let mut p = Vec::new();
        if self.api_version != API_VERSION {
            p.push(format!("apiVersion must be {API_VERSION}, found {:?}", self.api_version));
        }
        if self.kind != KIND {
            p.push(format!("kind must be {KIND}, found {:?}", self.kind));
        }
        check_name(&mut p, "metadata.name", &self.metadata.name, 40);
        check_name(&mut p, "spec.environment", &self.spec.environment, 30);
        check_name(&mut p, "spec.zone", &self.spec.zone, 30);

        let s = &self.spec;
        if s.services.is_empty() && s.jobs.is_empty() && s.databases.is_empty() && s.functions.is_empty() {
            p.push("spec declares no services, jobs, databases or functions".to_string());
        }

        // A name identifies one resource across all kinds, because `uses` refers to it.
        let mut seen: BTreeMap<&str, &str> = BTreeMap::new();
        for (kind, names) in [
            ("service", s.services.keys().collect::<Vec<_>>()),
            ("job", s.jobs.keys().collect()),
            ("database", s.databases.keys().collect()),
            ("function", s.functions.keys().collect()),
            ("bucket", s.buckets.keys().collect()),
        ] {
            for name in names {
                check_name(&mut p, &format!("{kind} name"), name, 30);
                if let Some(other) = seen.insert(name, kind) {
                    p.push(format!("{name:?} is declared as both a {other} and a {kind}"));
                }
            }
        }

        let mut read_targets: Vec<String> = Vec::new();
        let mut pool_targets: Vec<String> = Vec::new();
        for (name, db) in &s.databases {
            if db.read_replicas > 0 {
                let rname = read_replica_service_name(name);
                if let Some(other) = seen.get(rname.as_str()) {
                    p.push(format!("{rname:?} is reserved for read replicas of database {name:?}, but is also declared as a {other}"));
                }
                read_targets.push(rname);
            }
            if db.pooler.is_some() {
                let pname = pooler_service_name(name);
                if let Some(other) = seen.get(pname.as_str()) {
                    p.push(format!("{pname:?} is reserved for the connection pooler of database {name:?}, but is also declared as a {other}"));
                }
                pool_targets.push(pname);
            }
        }

        if let Some(logs) = &s.logs {
            match (&logs.loki, &logs.victoria_logs, &logs.url) {
                (Some(loki), None, None) => {
                    match s.services.get(loki) {
                        None => p.push(format!("spec.logs.loki names {loki:?}, which is not a service of this project")),
                        Some(service) if service.port.is_none() => p.push(format!("spec.logs.loki: services.{loki} declares no port to send logs to")),
                        Some(_) => {}
                    }
                    if logs.format.is_some() || logs.token_secret.is_some() || logs.token_header.is_some() {
                        p.push("spec.logs: format, tokenSecret, and tokenHeader apply only when spec.logs.url is set".to_string());
                    }
                }
                (None, Some(vlogs), None) => {
                    match s.services.get(vlogs) {
                        None => p.push(format!("spec.logs.victoriaLogs names {vlogs:?}, which is not a service of this project")),
                        Some(service) if service.port.is_none() => p.push(format!("spec.logs.victoriaLogs: services.{vlogs} declares no port to send logs to")),
                        Some(_) => {}
                    }
                    if logs.format.is_some() || logs.token_secret.is_some() || logs.token_header.is_some() {
                        p.push("spec.logs: format, tokenSecret, and tokenHeader apply only when spec.logs.url is set".to_string());
                    }
                }
                (None, None, Some(url)) => {
                    let trimmed = url.trim();
                    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) || trimmed.len() <= 8 || trimmed.chars().any(char::is_whitespace) {
                        p.push(format!("spec.logs.url {url:?} must be an https:// (or http://) URL without spaces"));
                    }
                    if let Some(secret) = &logs.token_secret {
                        if !s.secrets.iter().any(|declared| declared == secret) {
                            p.push(format!("spec.logs.tokenSecret names {secret:?}, which is not in spec.secrets"));
                        }
                    }
                    if let Some(header) = &logs.token_header {
                        if header.is_empty()
                            || header.len() > 128
                            || !header.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                        {
                            p.push(format!("spec.logs.tokenHeader {header:?} must be a valid HTTP header name"));
                        }
                    }
                }
                (None, None, None) => {
                    p.push("spec.logs: set one of loki, victoriaLogs, or url".to_string());
                }
                _ => {
                    p.push("spec.logs: set only one of loki, victoriaLogs, or url, not both".to_string());
                }
            }
        }

        let targets: Vec<&str> = s
            .services
            .keys()
            .chain(s.functions.keys())
            .chain(s.databases.keys())
            .chain(s.buckets.keys())
            .chain(read_targets.iter())
            .chain(pool_targets.iter())
            .map(String::as_str)
            .collect();

        let mut hosts_seen: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        for (name, svc) in &s.services {
            let at = format!("services.{name}");
            check_image(&mut p, &at, &svc.image);
            check_resources(&mut p, &at, &svc.resources);
            check_env(&mut p, &at, &svc.env);
            check_uses(&mut p, &at, name, &svc.uses, &targets, svc.port);
            if svc.replicas > 1000 {
                p.push(format!("{at}.replicas must be between 0 and 1000"));
            }
            if svc.port == Some(0) {
                p.push(format!("{at}.port must not be 0"));
            }
            if let Some(host) = &svc.host {
                check_hostname(&mut p, &at, host);
                if !hosts_seen.insert(host.as_str()) {
                    p.push(format!("{at}.host {host:?} is already used by another service"));
                }
                if svc.port.is_none() {
                    p.push(format!("{at}.host needs {at}.port"));
                }
            }
            if svc.public && svc.port.is_none() {
                p.push(format!("{at}.public needs {at}.port"));
            }
            if let Some(h) = &svc.health {
                check_health(&mut p, &at, h);
                if h.path.is_some() && svc.port.is_none() {
                    p.push(format!("{at}.health.path needs {at}.port"));
                }
            }
            if let Some(m) = &svc.metrics {
                if !m.path.starts_with('/') || m.path.chars().any(|c| c.is_whitespace() || c.is_control()) {
                    p.push(format!("{at}.metrics.path {:?} must start with / and contain no spaces", m.path));
                }
                match (m.port, svc.port) {
                    (Some(0), _) => p.push(format!("{at}.metrics.port must not be 0")),
                    (None, None) => p.push(format!("{at}.metrics needs a port: set {at}.metrics.port or {at}.port")),
                    _ => {}
                }
                if let Some(mport) = m.port.or(svc.port) {
                    if svc.uses.ports().iter().any(|(_, used)| *used == mport) {
                        p.push(format!("{at}.metrics.port {mport} is already used for a dependency in {at}.uses"));
                    }
                    if svc.scrapes && mport == pod::SCRAPE_PORT {
                        p.push(format!("{at}.metrics.port {mport} collides with the scrape proxy port {}", pod::SCRAPE_PORT));
                    }
                }
            }
            if svc.scrapes {
                let port = pod::SCRAPE_PORT;
                if svc.port == Some(port) || svc.uses.ports().iter().any(|(_, used)| *used == port) {
                    p.push(format!("{at}.scrapes: the metrics of the project are served on port {port} of its localhost, which the service already uses"));
                }
            }
            if let Some(vol) = &svc.volume {
                if !is_safe_mount_path(&vol.mount) {
                    p.push(format!("{at}.volume.mount {:?} must be an absolute path without ':', '..' or spaces", vol.mount));
                }
                if let Err(e) = parse_size_mb(&vol.size) {
                    p.push(format!("{at}.volume.size: {e}"));
                }
                if svc.replicas > 1 {
                    p.push(format!("{at}.volume: a service with a persistent volume must have replicas: 0 or 1"));
                }
            }
            if let Some(cls) = &svc.class {
                check_name(&mut p, &format!("{at}.class"), cls, 30);
            }
            check_files(&mut p, &at, &svc.files, &svc.secret_files, &s.secrets, svc.volume.as_ref().map(|v| v.mount.as_str()));
        }
        for (name, func) in &s.functions {
            let at = format!("functions.{name}");
            check_image(&mut p, &at, &func.image);
            check_env(&mut p, &at, &func.env);
            check_uses(&mut p, &at, name, &func.uses, &targets, None);
            if let Some(sched) = &func.schedule {
                if let Err(e) = crate::cron::Schedule::parse(sched) {
                    p.push(format!("{at}.schedule: {e}"));
                }
            }
            if let Some(host) = &func.host {
                check_hostname(&mut p, &at, host);
                if !hosts_seen.insert(host.as_str()) {
                    p.push(format!("{at}.host {host:?} is already used by another service or function"));
                }
            }
            match parse_size_mb(&func.max_memory) {
                Ok(mb) if (crate::func::MIN_FUNCTION_MEMORY_MB..=crate::func::MAX_FUNCTION_MEMORY_MB).contains(&mb) => {}
                Ok(mb) => p.push(format!(
                    "{at}.maxMemory ({mb}Mi) must be between {}Mi and {}Mi",
                    crate::func::MIN_FUNCTION_MEMORY_MB,
                    crate::func::MAX_FUNCTION_MEMORY_MB
                )),
                Err(e) => p.push(format!("{at}.maxMemory: {e}")),
            }
            if !(crate::func::MIN_FUNCTION_TIMEOUT_MS..=crate::func::MAX_FUNCTION_TIMEOUT_MS).contains(&func.timeout_ms) {
                p.push(format!(
                    "{at}.timeoutMs ({}) must be between {} and {}",
                    func.timeout_ms,
                    crate::func::MIN_FUNCTION_TIMEOUT_MS,
                    crate::func::MAX_FUNCTION_TIMEOUT_MS
                ));
            }
            if func.max_concurrency == 0 || func.max_concurrency > crate::func::MAX_FUNCTION_CONCURRENCY {
                p.push(format!(
                    "{at}.maxConcurrency ({}) must be between 1 and {}",
                    func.max_concurrency,
                    crate::func::MAX_FUNCTION_CONCURRENCY
                ));
            }
            for origin in &func.egress {
                check_egress_origin(&mut p, &at, origin);
            }
        }
        for (hostname, paths) in &s.routes {
            let at = format!("routes.{hostname}");
            check_hostname(&mut p, &at, hostname);
            if !hosts_seen.insert(hostname.as_str()) {
                p.push(format!("{at}: hostname {hostname:?} is already declared on a service, function or another route"));
            }
            if paths.is_empty() {
                p.push(format!("{at}: must map at least one path prefix to a service or function"));
            }
            for (path, target) in paths {
                if !path.starts_with('/')
                    || path.contains('?')
                    || path.contains('#')
                    || path.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    p.push(format!("{at}: path {path:?} must start with / and contain no spaces, '?' or '#'"));
                }
                if let Some(svc) = s.services.get(target) {
                    if svc.port.is_none() {
                        p.push(format!("{at}: path {path:?} targets service {target:?}, which declares no port"));
                    }
                } else if !s.functions.contains_key(target) {
                    p.push(format!("{at}: path {path:?} targets unknown service or function {target:?}"));
                }
            }
        }
        // Whoever is used must accept connections somewhere; buckets use HTTPS endpoints, not local ports.
        for (owner, uses) in s
            .services
            .iter()
            .map(|(n, svc)| (format!("services.{n}"), &svc.uses))
            .chain(s.jobs.iter().map(|(n, job)| (format!("jobs.{n}"), &job.uses)))
            .chain(s.functions.iter().map(|(n, f)| (format!("functions.{n}"), &f.uses)))
        {
            for u in &uses.0 {
                if s.services.get(&u.name).is_some_and(|t| t.port.is_none()) {
                    p.push(format!("{owner}.uses {:?}, but services.{} declares no port", u.name, u.name));
                }
                if s.buckets.contains_key(&u.name) && u.port.is_some() {
                    p.push(format!("{owner}.uses {:?}: buckets are reached over HTTPS and do not take a local port", u.name));
                }
            }
        }
        for (name, job) in &s.jobs {
            let at = format!("jobs.{name}");
            if let Some(db) = name.strip_prefix("import-") {
                if s.databases.contains_key(db) {
                    p.push(format!("{at}: the name {name:?} is reserved for importing into database {db:?}"));
                }
            }
            if let Some(db) = name.strip_prefix("backup-") {
                if s.databases.contains_key(db) {
                    p.push(format!("{at}: the name {name:?} is reserved for backing up database {db:?}"));
                }
            }
            check_image(&mut p, &at, &job.image);
            check_resources(&mut p, &at, &job.resources);
            check_env(&mut p, &at, &job.env);
            check_uses(&mut p, &at, name, &job.uses, &targets, None);
            if job.timeout_seconds == Some(0) {
                p.push(format!("{at}.timeoutSeconds must be above zero"));
            }
            match (&job.schedule, job.run) {
                (Some(schedule), JobRun::Schedule) => match crate::cron::Schedule::parse(schedule) {
                    Ok(parsed) if parsed.next_after(0).is_none() => p.push(format!("{at}.schedule {schedule:?} names a time that never comes")),
                    Ok(_) => {}
                    Err(e) => p.push(format!("{at}.schedule: {e}")),
                },
                (None, JobRun::Schedule) => p.push(format!("{at}: run: schedule needs a schedule, such as \"0 3 * * *\" for every night at three (UTC)")),
                (Some(_), _) => p.push(format!("{at}.schedule is only for run: schedule")),
                (None, _) => {}
            }
            check_files(&mut p, &at, &job.files, &job.secret_files, &s.secrets, None);
        }
        for (name, db) in &s.databases {
            let at = format!("databases.{name}");
            check_resources(&mut p, &at, &db.resources);
            if db.engine == Engine::Sqlite {
                if db.read_replicas > 0 {
                    p.push(format!("{at}.readReplicas is not built for SQLite yet; the database runs as one server"));
                }
                if !db.config.is_empty() {
                    p.push(format!("{at}.config is for PostgreSQL and Redis; a SQLite database takes none"));
                }
            }
            if db.read_replicas > MAX_READ_REPLICAS {
                p.push(format!("{at}.readReplicas must be between 0 and {MAX_READ_REPLICAS}"));
            }
            if let Err(e) = parse_size_mb(&db.storage) {
                p.push(format!("{at}.storage: {e}"));
            }
            // The version becomes an image tag; Postgres versions must start with a numeric major version.
            if let Some(v) = &db.version {
                if v.is_empty() || !v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') {
                    p.push(format!("{at}.version {v:?} is not a version"));
                } else if db.engine == Engine::Postgres && postgres_major(v).is_none() {
                    p.push(format!("{at}.version {v:?} must start with a PostgreSQL major version number, such as 17"));
                }
            }
            if let Some(backup) = &db.backup {
                if !s.buckets.contains_key(&backup.bucket) {
                    p.push(format!("{at}.backup.bucket names {:?}, which is not declared in spec.buckets", backup.bucket));
                }
                if let Some(sched) = &backup.schedule {
                    match crate::cron::Schedule::parse(sched) {
                        Ok(parsed) if parsed.next_after(0).is_none() => {
                            p.push(format!("{at}.backup.schedule {sched:?} names a time that never comes"));
                        }
                        Ok(_) => {}
                        Err(e) => p.push(format!("{at}.backup.schedule: {e}")),
                    }
                }
                if let Some(prefix) = &backup.prefix {
                    if prefix.len() > 256
                        || prefix.contains("..")
                        || prefix.chars().any(|c| c.is_whitespace() || c.is_control())
                    {
                        p.push(format!("{at}.backup.prefix {prefix:?} is not a valid object prefix"));
                    }
                }
                if backup.retention_days == Some(0) {
                    p.push(format!("{at}.backup.retentionDays must be at least 1"));
                }
                if backup.point_in_time && db.engine != Engine::Postgres {
                    p.push(format!("{at}.backup.pointInTime is for PostgreSQL; other databases are brought back from a dump or a snapshot"));
                }
            }
            const RESERVED_DB_CONFIG: &[&str] = &[
                "data_directory",
                "hba_file",
                "ident_file",
                "port",
                "listen_addresses",
                "ssl",
                "archive_command",
                "archive_mode",
                "hot_standby",
                "requirepass",
                "masterauth",
                "dir",
                "replicaof",
            ];
            for (k, v) in &db.config {
                let valid_key = !k.is_empty()
                    && k.len() <= 64
                    && k.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.'));
                if !valid_key {
                    p.push(format!("{at}.config.{k:?} must use lowercase letters, digits, '_', '-' or '.'"));
                } else if RESERVED_DB_CONFIG.contains(&k.as_str()) {
                    p.push(format!("{at}.config.{k} is managed by Fyrtal and cannot be overridden"));
                }
                let valid_val = !v.is_empty()
                    && v.len() <= 128
                    && !v.chars().any(|c| c.is_control() || matches!(c, '\'' | '"' | ';' | '`' | '$'));
                if !valid_val {
                    p.push(format!("{at}.config.{k} has an invalid value"));
                }
            }
            if let Some(img) = &db.image {
                check_image(&mut p, &at, img);
            }
            if !db.extensions.is_empty() {
                if db.engine != Engine::Postgres {
                    p.push(format!("{at}.extensions is for PostgreSQL databases only"));
                }
                for ext in &db.extensions {
                    let valid_ext = !ext.is_empty()
                        && ext.len() <= 64
                        && ext.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'));
                    if !valid_ext {
                        p.push(format!("{at}.extensions: {ext:?} must use lowercase letters, digits, '_' or '-'"));
                    }
                }
            }
            if let Err(err) = db.resolved_image() {
                p.push(format!("{at}: {err}"));
            }
            if let Some(pooler) = &db.pooler {
                if db.engine != Engine::Postgres {
                    p.push(format!("{at}.pooler is for PostgreSQL databases only"));
                }
                if !(10..=10_000).contains(&pooler.max_client_conn) {
                    p.push(format!("{at}.pooler.maxClientConn must be between 10 and 10000"));
                }
                if let Some(sz) = pooler.default_pool_size {
                    if !(1..=1000).contains(&sz) {
                        p.push(format!("{at}.pooler.defaultPoolSize must be between 1 and 1000"));
                    }
                }
                if !(1..=MAX_POOLER_REPLICAS).contains(&pooler.replicas) {
                    p.push(format!("{at}.pooler.replicas must be between 1 and {MAX_POOLER_REPLICAS}"));
                }
            }
        }
        for (name, b) in &s.buckets {
            let at = format!("buckets.{name}");
            if let Some(prefix) = &b.prefix {
                if prefix.len() > 256
                    || prefix.contains("..")
                    || prefix.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    p.push(format!("{at}.prefix {prefix:?} is not a valid object prefix"));
                }
            }
            if let Some(region) = &b.region {
                if region.is_empty()
                    || region.len() > 40
                    || !region.bytes().all(|ch| ch.is_ascii_alphanumeric() || ch == b'-')
                {
                    p.push(format!("{at}.region {region:?} must contain only letters, digits and '-'"));
                }
            }
            if b.retention_days == Some(0) {
                p.push(format!("{at}.retentionDays must be at least 1"));
            }
            if let Some(endpoint) = &b.endpoint {
                if !endpoint.starts_with("https://")
                    || endpoint.len() <= "https://".len()
                    || endpoint.len() > 256
                    || endpoint.contains('?')
                    || endpoint.contains('#')
                    || endpoint.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    p.push(format!("{at}.endpoint {endpoint:?} must be an https:// URL"));
                }
                match &b.bucket {
                    None => p.push(format!("{at}.bucket is required when {at}.endpoint is set")),
                    Some(bname) => {
                        let valid = (3..=63).contains(&bname.len())
                            && bname.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'.')
                            && bname.as_bytes()[0].is_ascii_alphanumeric()
                            && bname.as_bytes()[bname.len() - 1].is_ascii_alphanumeric();
                        if !valid {
                            p.push(format!("{at}.bucket {bname:?} is not a valid S3 bucket name"));
                        }
                    }
                }
                match &b.access_key_secret {
                    None => p.push(format!("{at}.accessKeySecret is required when {at}.endpoint is set")),
                    Some(sec) if !s.secrets.iter().any(|x| x == sec) => {
                        p.push(format!("{at}.accessKeySecret references {sec:?}, which is not listed in spec.secrets"));
                    }
                    _ => {}
                }
                match &b.secret_key_secret {
                    None => p.push(format!("{at}.secretKeySecret is required when {at}.endpoint is set")),
                    Some(sec) if !s.secrets.iter().any(|x| x == sec) => {
                        p.push(format!("{at}.secretKeySecret references {sec:?}, which is not listed in spec.secrets"));
                    }
                    _ => {}
                }
                if let Some(sec) = &b.ca_secret {
                    if !s.secrets.iter().any(|x| x == sec) {
                        p.push(format!("{at}.caSecret references {sec:?}, which is not listed in spec.secrets"));
                    }
                }
                if b.public || b.max_size.is_some() || !b.cors_origins.is_empty() {
                    p.push(format!("{at}: public, maxSize and corsOrigins apply only to platform-managed buckets (omit endpoint)"));
                }
            } else {
                if b.ca_secret.is_some() {
                    p.push(format!("{at}.caSecret applies only to 3rd-party buckets (with an endpoint)"));
                }
                if b.bucket.is_some() || b.access_key_secret.is_some() || b.secret_key_secret.is_some() {
                    p.push(format!("{at}: bucket, accessKeySecret and secretKeySecret require {at}.endpoint (3rd-party S3)"));
                }
                if let Some(sz) = &b.max_size {
                    if let Err(e) = parse_size_mb(sz) {
                        p.push(format!("{at}.maxSize: {e}"));
                    }
                }
                for origin in &b.cors_origins {
                    let ok = origin == "*"
                        || origin.starts_with("https://")
                        || origin.starts_with("http://localhost");
                    if !ok || origin.chars().any(|c| c.is_whitespace() || c.is_control()) {
                        p.push(format!("{at}.corsOrigins: {origin:?} must be '*', https://... or http://localhost..."));
                    }
                }
            }
        }

        let mut secrets = s.secrets.clone();
        secrets.sort();
        for pair in secrets.windows(2) {
            if pair[0] == pair[1] {
                p.push(format!("secret {:?} is listed twice", pair[0]));
            }
        }
        for name in &s.secrets {
            if !is_env_name(name) {
                p.push(format!("secret name {name:?} must match [A-Za-z_][A-Za-z0-9_]*"));
            }
            for (kind, envs) in [
                ("services", s.services.iter().map(|(n, x)| (n, &x.env)).collect::<Vec<_>>()),
                ("jobs", s.jobs.iter().map(|(n, x)| (n, &x.env)).collect()),
            ] {
                for (owner, env) in envs {
                    if env.contains_key(name) {
                        p.push(format!("{name} is a secret and also set in {kind}.{owner}.env"));
                    }
                }
            }
        }
        p
    }

    /// Parts of a valid spec that the platform accepts but does not act on yet.
    pub fn not_yet_applied(&self) -> Vec<String> {
        let s = &self.spec;
        let mut w = Vec::new();
        if s.databases.values().any(|db| db.backup.is_none()) {
            w.push("database volumes are not copied to a second host yet; configure databases.<name>.backup with an S3 bucket for off-host backups".to_string());
        }
        w
    }

    /// What the project reserves: services times replicas, plus databases.
    pub fn reservation(&self) -> Reservation {
        let mut r = Reservation::default();
        for svc in self.spec.services.values() {
            let n = f64::from(svc.replicas);
            r.cpu += svc.resources.cpu * n;
            r.memory_mb = r.memory_mb.saturating_add(memory_mb(&svc.resources).saturating_mul(u64::from(svc.replicas)));
            if let Some(vol) = &svc.volume {
                r.volume_mb = r.volume_mb.saturating_add(parse_size_mb(&vol.size).unwrap_or(0));
            }
        }
        for db in self.spec.databases.values() {
            let total = 1u64 + u64::from(db.read_replicas);
            r.cpu += db.resources.cpu * (total as f64);
            r.memory_mb = r.memory_mb.saturating_add(memory_mb(&db.resources).saturating_mul(total));
            r.volume_mb = r.volume_mb.saturating_add(parse_size_mb(&db.storage).unwrap_or(0).saturating_mul(total));
            if let Some(pooler) = &db.pooler {
                let n = u64::from(pooler.replicas);
                r.cpu += POOLER_CPU * (n as f64);
                r.memory_mb = r.memory_mb.saturating_add(POOLER_MEMORY_MB.saturating_mul(n));
            }
        }
        r
    }

    /// If `service` is a database read-replica service name (`<db>-read`) for a
    /// database with `readReplicas > 0`, returns the primary database's name.
    pub fn read_replica_primary(&self, service: &str) -> Option<&str> {
        self.spec
            .databases
            .iter()
            .find(|(name, db)| db.read_replicas > 0 && read_replica_service_name(name) == service)
            .map(|(name, _)| name.as_str())
    }

    /// If `service` is a database connection-pooler service name (`<db>-pooler`)
    /// for a database with `pooler` enabled, returns the primary database's name.
    pub fn pooler_primary(&self, service: &str) -> Option<&str> {
        self.spec
            .databases
            .iter()
            .find(|(name, db)| db.pooler.is_some() && pooler_service_name(name) == service)
            .map(|(name, _)| name.as_str())
    }

    /// Compiles non-bucket `uses` into mesh upstream tuples, read-replica mappings,
    /// and connection-pooler mappings.
    ///
    /// - Any primary database with `readReplicas > 0` automatically gets a companion
    ///   `<db>-read` upstream so callers receive `DATABASE_READ_URL`.
    /// - When `use_pooler` is true (services, not migration jobs), any Postgres
    ///   database with `pooler` enabled routes its primary port (`DATABASE_URL`)
    ///   through `<db>-pooler` while adding a companion direct upstream for
    ///   `DATABASE_DIRECT_URL`.
    fn compile_mesh_uses(&self, uses: &Uses, reserved_ports: &[u16], use_pooler: bool) -> CompiledUses {
        let tcp_only = Uses(
            uses.0
                .iter()
                .filter(|u| !self.spec.buckets.contains_key(&u.name))
                .cloned()
                .collect(),
        );
        let mut read_sources = BTreeMap::new();
        let mut pool_sources = BTreeMap::new();
        let mut out: Vec<(String, Option<Engine>, u16)> = Vec::new();
        let mut taken: Vec<u16> = reserved_ports.to_vec();
        let mut pooled_direct_to_add: Vec<(String, Engine)> = Vec::new();
        let mut primary_dbs_with_replicas: Vec<(String, Engine)> = Vec::new();

        for (u, port) in tcp_only.ports() {
            taken.push(port);
            if let Some(db) = self.spec.databases.get(u) {
                if db.read_replicas > 0 {
                    primary_dbs_with_replicas.push((u.to_string(), db.engine));
                }
                if use_pooler && db.pooler.is_some() {
                    // Pooler takes the caller's primary port so both `DATABASE_URL` and any
                    // explicit `uses: { main: 5432 }` route through PgBouncer automatically.
                    let pname = pooler_service_name(u);
                    pool_sources.insert(pname.clone(), u.to_string());
                    out.push((pname, Some(db.engine), port));
                    pooled_direct_to_add.push((u.to_string(), db.engine));
                } else {
                    out.push((u.to_string(), Some(db.engine), port));
                }
            } else if let Some(primary) = self.read_replica_primary(u) {
                let engine = self.spec.databases[primary].engine;
                read_sources.insert(u.to_string(), primary.to_string());
                out.push((u.to_string(), Some(engine), port));
            } else if let Some(primary) = self.pooler_primary(u) {
                let engine = self.spec.databases[primary].engine;
                pool_sources.insert(u.to_string(), primary.to_string());
                out.push((u.to_string(), Some(engine), port));
            } else {
                out.push((u.to_string(), None, port));
            }
        }
        // Companion direct primary upstreams for pooled databases (`DATABASE_DIRECT_URL`).
        for (db_name, engine) in pooled_direct_to_add {
            if out.iter().any(|(n, _, _)| n == &db_name) {
                continue;
            }
            let free = (pod::LOCAL_PORT_FIRST..=u16::MAX).find(|p| !taken.contains(p)).unwrap_or(0);
            taken.push(free);
            out.push((db_name, Some(engine), free));
        }
        // Companion read-replica upstreams (`DATABASE_READ_URL`).
        for (db_name, engine) in primary_dbs_with_replicas {
            let read_name = read_replica_service_name(&db_name);
            if out.iter().any(|(n, _, _)| n == &read_name) {
                continue;
            }
            let free = (pod::LOCAL_PORT_FIRST..=u16::MAX).find(|p| !taken.contains(p)).unwrap_or(0);
            taken.push(free);
            read_sources.insert(read_name.clone(), db_name);
            out.push((read_name, Some(engine), free));
        }
        CompiledUses {
            uses: out,
            read_sources,
            pool_sources,
        }
    }

    /// One template per replica of every service.
    ///
    /// The pod id is derived from everything that defines the pod, so a change to
    /// the image, command, environment or resources produces a new pod instead of
    /// modifying a running one. `salt` separates projects that happen to share a
    /// name and a spec; the control plane passes the project's unique id.
    ///
    /// `secret_versions` holds the current version of every secret the spec
    /// lists. It is part of the pod's identity, so giving a secret a new value
    /// replaces the pods that receive it.
    pub fn service_pods(&self, salt: &str, secret_versions: &BTreeMap<String, i32>) -> Vec<PodTemplate> {
        self.service_pods_with_volume_salt(salt, salt, secret_versions, &BTreeMap::new())
    }

    fn service_pods_with_volume_salt(
        &self,
        salt: &str,
        volume_salt: &str,
        secret_versions: &BTreeMap<String, i32>,
        service_restarts: &BTreeMap<String, i32>,
    ) -> Vec<PodTemplate> {
        let secrets = self.secret_fingerprint(secret_versions);
        let mut pods = Vec::new();
        for (name, svc) in &self.spec.services {
            let memory_mb = memory_mb(&svc.resources);
            let health = svc.health.as_ref().and_then(|h| to_pod_health(h, svc.port));
            let fingerprint = serde_json::json!({
                "salt": salt,
                "project": self.metadata.name,
                "environment": self.spec.environment,
                "service": name,
                "image": svc.image,
                "command": svc.command,
                "env": svc.env,
                "cpu": svc.resources.cpu,
                "cpu_limit": svc.resources.cpu_limit,
                "memory_mb": memory_mb,
                "health": health,
                "port": svc.port,
                "public": svc.is_public(),
                "uses": svc.uses,
                "secrets": secrets,
            })
            .to_string();
            // Added only when set: a spec without them gives the pod ids it always gave.
            let metrics = svc.metrics.as_ref().and_then(|m| Some(pod::Metrics { port: m.port.or(svc.port)?, path: m.path.clone() }));
            let mut fingerprint = match (&metrics, svc.scrapes) {
                (None, false) => fingerprint,
                (m, scrapes) => format!("{fingerprint}{}", serde_json::json!({ "metrics": m.as_ref().map(|m| (m.port, &m.path)), "scrapes": scrapes })),
            };
            if let Some(restart) = service_restarts.get(name).copied().filter(|&n| n > 0) {
                fingerprint = format!("{fingerprint}{}", serde_json::json!({ "restart": restart }));
            }
            if let Some(vol) = &svc.volume {
                fingerprint = format!("{fingerprint}{}", serde_json::json!({ "volume": (&vol.mount, vol.uid, vol.gid) }));
            }
            if !svc.files.is_empty() || !svc.secret_files.is_empty() {
                fingerprint = format!("{fingerprint}{}", serde_json::json!({ "files": &svc.files, "secret_files": &svc.secret_files }));
            }
            let h2c = svc.protocol.is_h2c();
            if h2c {
                fingerprint = format!("{fingerprint}{}", serde_json::json!({ "h2c": true }));
            }
            let mut owned_routes: Vec<(String, String, String, bool)> = Vec::new();
            for (hostname, owner) in self.route_owners() {
                if owner == *name {
                    if let Some(paths) = self.spec.routes.get(&hostname) {
                        for (path, target) in paths {
                            let target_h2c = self.spec.services.get(target).is_some_and(|t| t.protocol.is_h2c());
                            owned_routes.push((hostname.clone(), path.clone(), target.clone(), target_h2c));
                        }
                    }
                }
            }
            if !owned_routes.is_empty() {
                fingerprint = format!("{fingerprint}{}", serde_json::json!({ "routes": &owned_routes }));
            }
            let used_buckets: Vec<(String, Bucket)> = svc
                .uses
                .names()
                .filter_map(|u| self.spec.buckets.get(u).map(|b| (u.clone(), b.clone())))
                .collect();
            if !used_buckets.is_empty() {
                fingerprint = format!("{fingerprint}{}", serde_json::json!({ "buckets": &used_buckets }));
            }
            let mut reserved_ports = Vec::new();
            if let Some(p) = svc.port {
                reserved_ports.push(p);
            }
            if let Some(m) = &metrics {
                reserved_ports.push(m.port);
            }
            if svc.scrapes {
                reserved_ports.push(pod::SCRAPE_PORT);
            }
            let compiled = self.compile_mesh_uses(&svc.uses, &reserved_ports, true);
            if !compiled.read_sources.is_empty() {
                fingerprint = format!("{fingerprint}{}", serde_json::json!({ "read_sources": &compiled.read_sources }));
            }
            if !compiled.pool_sources.is_empty() {
                fingerprint = format!("{fingerprint}{}", serde_json::json!({ "pool_sources": &compiled.pool_sources }));
            }
            let is_public = svc.is_public() || !owned_routes.is_empty();
            let volume = svc.volume.as_ref().map(|v| VolumeClaim {
                id: Self::volume_id(volume_salt, name),
                name: name.clone(),
                size_mb: parse_size_mb(&v.size).unwrap_or(0),
                mount: v.mount.clone(),
                uid: v.uid,
                gid: v.gid,
            });
            let files = compile_files(&svc.files, &svc.secret_files);
            for index in 0..svc.replicas {
                let hash = fnv1a(format!("{fingerprint}#{index}").as_bytes());
                pods.push(PodTemplate {
                    id: pod_id(name, hash),
                    service: name.clone(),
                    kind: PodKind::Service,
                    index,
                    cpu: svc.resources.cpu,
                    memory_mb,
                    cpu_limit: svc.resources.cpu_limit,
                    public: is_public,
                    uses: compiled.uses.clone(),
                    read_sources: compiled.read_sources.clone(),
                    pool_sources: compiled.pool_sources.clone(),
                    volume: volume.clone(),
                    database: None,
                    stop_grace_secs: if volume.is_some() { 30 } else { 10 },
                    kept: BTreeMap::new(),
                    secrets: self.spec.secrets.clone(),
                    environment: self.spec.environment.clone(),
                    port: svc.port,
                    image: svc.image.clone(),
                    command: svc.command.clone(),
                    env: svc.env.clone(),
                    health: health.clone(),
                    metrics: metrics.clone(),
                    scrapes: svc.scrapes,
                    files: files.clone(),
                    h2c,
                    routes: owned_routes.clone(),
                    placement: svc.placement,
                    class: svc.class.clone(),
                    replicas: svc.replicas,
                    spread_group: None,
                    buckets: used_buckets.clone(),
                    tools: false,
                });
            }
        }
        pods
    }

    /// The id of the volume behind one of the project's databases or stateful services.
    /// It depends only on the project and the resource's name, so it stays the same
    /// while pods are replaced or paused at `replicas: 0`.
    pub fn volume_id(salt: &str, database: &str) -> String {
        pod_id(database, fnv1a(format!("volume/{salt}/{database}").as_bytes()))
    }

    /// Serializes this validated application spec back to YAML.
    pub fn to_yaml(&self) -> Result<String, String> {
        serde_yaml_ng::to_string(self).map_err(|e| format!("cannot serialize spec: {e}"))
    }

    /// Every volume id currently declared in the spec (databases, read replicas,
    /// and stateful services, including services paused at `replicas: 0`).
    pub fn declared_volume_ids(&self, volume_salt: &str) -> Vec<String> {
        self.declared_volume_ids_with_overrides(volume_salt, &BTreeMap::new())
    }

    /// Like [`Application::declared_volume_ids`], honoring `volume_overrides`
    /// created by database replica promotions (`logical_name -> volume_id`).
    pub fn declared_volume_ids_with_overrides(
        &self,
        volume_salt: &str,
        volume_overrides: &BTreeMap<String, String>,
    ) -> Vec<String> {
        let mut ids = Vec::new();
        for (name, db) in &self.spec.databases {
            ids.push(
                volume_overrides
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| Self::volume_id(volume_salt, name)),
            );
            for index in 0..db.read_replicas {
                let rname = read_replica_volume_name(name, index);
                ids.push(
                    volume_overrides
                        .get(&rname)
                        .cloned()
                        .unwrap_or_else(|| Self::volume_id(volume_salt, &rname)),
                );
            }
        }
        for (name, svc) in &self.spec.services {
            if svc.volume.is_some() {
                ids.push(Self::volume_id(volume_salt, name));
            }
        }
        ids
    }

    /// One pod per database: PostgreSQL on a persistent volume.
    ///
    /// Users' secrets are not given to database pods; they get only the password
    /// the platform generated for them.
    ///
    /// `volume_salt` identifies the project for good; `salt` may change when
    /// the project's pods are placed anew.
    pub fn database_pods(&self, salt: &str, volume_salt: &str) -> Vec<PodTemplate> {
        self.database_pods_with_overrides(salt, volume_salt, &BTreeMap::new())
    }

    pub fn database_pods_with_overrides(
        &self,
        salt: &str,
        volume_salt: &str,
        volume_overrides: &BTreeMap<String, String>,
    ) -> Vec<PodTemplate> {
        let mut pods = Vec::new();
        for (name, db) in &self.spec.databases {
            let image = db
                .resolved_image()
                .unwrap_or_else(|_| db.engine.stock_image(db.version()));
            let memory_mb = memory_mb(&db.resources);
            let fingerprint = serde_json::json!({
                "salt": salt,
                "project": self.metadata.name,
                "environment": self.spec.environment,
                "database": name,
                "image": image,
                "cpu": db.resources.cpu,
                "memory_mb": memory_mb,
            })
            .to_string();
            let fingerprint = match db.resources.cpu_limit {
                Some(limit) => format!("{fingerprint}{}", serde_json::json!({ "cpu_limit": limit })),
                None => fingerprint,
            };
            // Archiving the write-ahead log: PostgreSQL hands every finished segment to the
            // database tool, which encrypts it into the backup bucket.
            let archive = db
                .backup
                .as_ref()
                .filter(|b| b.point_in_time && db.engine == Engine::Postgres)
                .and_then(|b| Some((b, self.spec.buckets.get(&b.bucket)?.clone())));
            let point_in_time = archive.is_some();
            let has_replicas = db.read_replicas > 0;
            // Added only when on, so the pods of databases without it keep their ids.
            let fingerprint = if point_in_time { format!("{fingerprint}{}", serde_json::json!({ "point_in_time": true })) } else { fingerprint };
            let fingerprint = if !db.config.is_empty() {
                format!("{fingerprint}{}", serde_json::json!({ "config": db.config }))
            } else {
                fingerprint
            };
            let fingerprint = if !db.extensions.is_empty() {
                format!("{fingerprint}{}", serde_json::json!({ "extensions": db.extensions }))
            } else {
                fingerprint
            };
            let primary_fingerprint = if has_replicas && db.engine == Engine::Postgres {
                format!("{fingerprint}{}", serde_json::json!({ "read_replicas": true }))
            } else {
                fingerprint.clone()
            };
            let pg_params = (db.engine == Engine::Postgres).then(|| postgres_tuning(memory_mb, db.resources.cpu, &db.config));
            let redis_extra: String = if db.engine == Engine::Redis {
                db.config
                    .iter()
                    .map(|(k, v)| format!(" --{k} {v}"))
                    .collect()
            } else {
                String::new()
            };
            let (env, command, check): (Vec<(&str, String)>, Vec<String>, Vec<String>) = match db.engine {
                Engine::Postgres => {
                    let mut cmd = vec!["postgres".to_string()];
                    if let Some(params) = &pg_params {
                        for (k, v) in params {
                            cmd.push("-c".to_string());
                            cmd.push(format!("{k}={v}"));
                        }
                    }
                    (
                        vec![
                            ("POSTGRES_USER", DATABASE_USER.to_string()),
                            ("POSTGRES_DB", DATABASE_NAME.to_string()),
                            // A directory below the mount point, so the volume's root may hold other things.
                            ("PGDATA", "/var/lib/postgresql/data/pgdata".to_string()),
                        ],
                        cmd,
                        ["pg_isready", "-q", "-U", DATABASE_USER, "-d", DATABASE_NAME].map(String::from).to_vec(),
                    )
                }
                Engine::Redis => (
                    Vec::new(),
                    // Every write is appended to a file on the volume, so a restart or a
                    // restored snapshot comes back with the data. When memory is full,
                    // writes are refused; nothing is thrown away silently and the pod is
                    // not killed for growing past its limit.
                    vec![
                        "sh".to_string(),
                        "-c".to_string(),
                        format!(
                            "exec redis-server --dir /data --appendonly yes --requirepass \"$REDIS_PASSWORD\" --maxmemory {}mb --maxmemory-policy noeviction{redis_extra}",
                            (memory_mb.saturating_mul(3) / 4).max(1)
                        ),
                    ],
                    ["sh", "-c", "redis-cli --no-auth-warning -a \"$REDIS_PASSWORD\" ping | grep -q PONG"].map(String::from).to_vec(),
                ),
                // The image's own start: it hands the volume to the server's user, then
                // runs the server as that user. One server and nothing replicating from
                // it; whether it is healthy is asked over HTTP, below.
                Engine::Sqlite => (
                    vec![
                        ("SQLD_NODE", "standalone".to_string()),
                        ("SQLD_DB_PATH", SQLITE_DATA.to_string()),
                        // Every address of the pod, as the other engines listen.
                        ("SQLD_HTTP_LISTEN_ADDR", format!("[::]:{SQLITE_PORT}")),
                    ],
                    Vec::new(),
                    Vec::new(),
                ),
            };
            let http_check = (db.engine == Engine::Sqlite).then(|| pod::HttpCheck { port: SQLITE_PORT, path: "/health".to_string() });
            let mut env: BTreeMap<String, String> = env.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
            let mut command = command;
            let mut kept = BTreeMap::new();
            let mut files = Vec::new();
            let mut buckets = Vec::new();
            if db.engine == Engine::Postgres && (point_in_time || has_replicas) {
                command.extend([
                    "-c".to_string(), "wal_level=replica".to_string(),
                    "-c".to_string(), format!("hba_file={PG_HBA_PATH}"),
                ]);
                if has_replicas {
                    command.extend([
                        "-c".to_string(), "max_wal_senders=24".to_string(),
                        "-c".to_string(), "max_replication_slots=24".to_string(),
                    ]);
                }
                if let Some((backup, bucket)) = &archive {
                    command.extend([
                        "-c".to_string(), "archive_mode=on".to_string(),
                        "-c".to_string(), format!("archive_command={} wal-push %p", pod::DBTOOL_PATH),
                        // A quiet database still has its log archived at least once a minute.
                        "-c".to_string(), "archive_timeout=60".to_string(),
                    ]);
                    env.insert("FYRTAL_BACKUP_PREFIX".to_string(), self.backup_prefix(name, backup, bucket));
                    env.insert("FYRTAL_BACKUP_ENGINE".to_string(), "postgres".to_string());
                    kept.insert("FYRTAL_BACKUP_KEY".to_string(), backup_key_name(name));
                    buckets.push((backup.bucket.clone(), bucket.clone()));
                }
                files.push(pod::FileMount { path: PG_HBA_PATH.to_string(), content: Some(PG_HBA.to_string()), secret: None });
            }
            if db.engine == Engine::Postgres && !db.extensions.is_empty() {
                let mut init_sql = String::new();
                for ext in &db.extensions {
                    let cname = canonical_extension_name(ext);
                    init_sql.push_str(&format!("CREATE EXTENSION IF NOT EXISTS \"{cname}\";\n"));
                }
                files.push(pod::FileMount {
                    path: "/docker-entrypoint-initdb.d/99-fyrtal-extensions.sql".to_string(),
                    content: Some(init_sql),
                    secret: None,
                });
            }
            let total_pods = 1 + db.read_replicas;
            let spread_group = has_replicas.then(|| name.clone());
            let storage_mb = parse_size_mb(&db.storage).unwrap_or(0);
            let primary_vol_id = volume_overrides
                .get(name)
                .cloned()
                .unwrap_or_else(|| Self::volume_id(volume_salt, name));
            let primary_fingerprint = match volume_overrides.get(name) {
                Some(ov) => format!("{primary_fingerprint}{}", serde_json::json!({ "volume_override": ov })),
                None => primary_fingerprint,
            };
            pods.push(PodTemplate {
                metrics: None,
                scrapes: false,
                id: pod_id(name, fnv1a(primary_fingerprint.as_bytes())),
                service: name.clone(),
                kind: PodKind::Database,
                index: 0,
                cpu: db.resources.cpu,
                memory_mb,
                cpu_limit: db.resources.cpu_limit,
                public: false,
                uses: Vec::new(),
                read_sources: BTreeMap::new(),
                pool_sources: BTreeMap::new(),
                volume: Some(VolumeClaim {
                    id: primary_vol_id,
                    name: name.clone(),
                    size_mb: storage_mb,
                    mount: db.engine.mount().to_string(),
                    uid: None,
                    gid: None,
                }),
                database: Some((name.clone(), db.engine)),
                secrets: Vec::new(),
                environment: self.spec.environment.clone(),
                port: Some(db.engine.port()),
                image: image.clone(),
                command,
                env,
                health: Some(pod::Health {
                    http: http_check,
                    command: check,
                    interval_secs: 5,
                    timeout_secs: 5,
                    retries: 3,
                    start_period_secs: 0,
                }),
                // PostgreSQL needs time to finish what it is writing.
                stop_grace_secs: 60,
                kept,
                files,
                h2c: false,
                routes: Vec::new(),
                placement: if has_replicas { PlacementMode::Spread } else { PlacementMode::NearDb },
                class: None,
                replicas: total_pods,
                spread_group: spread_group.clone(),
                buckets,
                tools: point_in_time,
            });

            // Streaming read replicas: each replica gets its own persistent volume,
            // spreads away from the primary and sibling replicas across hosts, and
            // replicates from the primary over Fyrtal's mTLS mesh.
            let replica_service = read_replica_service_name(name);
            for r_idx in 0..db.read_replicas {
                let vol_name = read_replica_volume_name(name, r_idx);
                let replica_vol_id = volume_overrides
                    .get(&vol_name)
                    .cloned()
                    .unwrap_or_else(|| Self::volume_id(volume_salt, &vol_name));
                let mut replica_fp = format!("{fingerprint}{}", serde_json::json!({ "read_replica": r_idx }));
                if let Some(ov) = volume_overrides.get(&vol_name) {
                    replica_fp = format!("{replica_fp}{}", serde_json::json!({ "volume_override": ov }));
                }
                let (r_env, r_cmd, r_check, r_files) = match db.engine {
                    // Refused when the spec is checked: there is nothing to replicate to yet.
                    Engine::Sqlite => continue,
                    Engine::Postgres => {
                        let tuning_args: String = pg_params
                            .as_ref()
                            .map(|p| p.iter().map(|(k, v)| format!(" -c {k}={v}")).collect())
                            .unwrap_or_default();
                        (
                        BTreeMap::from([
                            ("PGDATA".to_string(), "/var/lib/postgresql/data/pgdata".to_string()),
                        ]),
                        vec![
                            "sh".to_string(),
                            "-ec".to_string(),
                            format!(
                                "PGDATA=/var/lib/postgresql/data/pgdata\n\
                                 mkdir -p \"$PGDATA\"\n\
                                 chown -R postgres:postgres /var/lib/postgresql/data\n\
                                 chmod 700 \"$PGDATA\"\n\
                                 RUN_AS=\"gosu postgres\"\n\
                                 command -v gosu >/dev/null 2>&1 || RUN_AS=\"su-exec postgres\"\n\
                                 if [ ! -f \"$PGDATA/PG_VERSION\" ]; then\n\
                                   rm -rf \"$PGDATA\"\n\
                                   i=0\n\
                                   until $RUN_AS pg_basebackup -R -X stream -D \"$PGDATA\" -d \"$DATABASE_URL\"; do\n\
                                     i=$((i + 1))\n\
                                     [ \"$i\" -ge 30 ] && exit 1\n\
                                     rm -rf \"$PGDATA\"\n\
                                     sleep 2\n\
                                   done\n\
                                   chmod 700 \"$PGDATA\"\n\
                                 fi\n\
                                 exec $RUN_AS postgres -D \"$PGDATA\" -c hot_standby=on -c \"hba_file={PG_HBA_PATH}\"{tuning_args}"
                            ),
                        ],
                        vec![
                            "sh".to_string(),
                            "-c".to_string(),
                            format!(
                                "pg_isready -q -U {DATABASE_USER} -d {DATABASE_NAME} && \
                                 [ \"$(psql -U {DATABASE_USER} -d {DATABASE_NAME} -tAc 'SELECT pg_is_in_recovery()')\" = t ]"
                            ),
                        ],
                        vec![pod::FileMount { path: PG_HBA_PATH.to_string(), content: Some(PG_HBA.to_string()), secret: None }],
                    )
                    }
                    Engine::Redis => (
                        BTreeMap::new(),
                        vec![
                            "sh".to_string(),
                            "-c".to_string(),
                            format!(
                                "exec redis-server --dir /data --appendonly yes --requirepass \"$REDIS_PASSWORD\" --masterauth \"$REDIS_PASSWORD\" --replicaof 127.0.0.1 {} --replica-read-only yes --maxmemory {}mb --maxmemory-policy noeviction{redis_extra}",
                                pod::LOCAL_PORT_FIRST,
                                (memory_mb.saturating_mul(3) / 4).max(1)
                            ),
                        ],
                        ["sh", "-c", "redis-cli --no-auth-warning -a \"$REDIS_PASSWORD\" ping | grep -q PONG"].map(String::from).to_vec(),
                        Vec::new(),
                    ),
                };
                pods.push(PodTemplate {
                    metrics: None,
                    scrapes: false,
                    id: pod_id(&replica_service, fnv1a(replica_fp.as_bytes())),
                    service: replica_service.clone(),
                    kind: PodKind::Database,
                    index: r_idx,
                    cpu: db.resources.cpu,
                    memory_mb,
                    cpu_limit: db.resources.cpu_limit,
                    public: false,
                    uses: vec![(name.clone(), Some(db.engine), pod::LOCAL_PORT_FIRST)],
                    read_sources: BTreeMap::new(),
                    pool_sources: BTreeMap::new(),
                    volume: Some(VolumeClaim {
                        id: replica_vol_id,
                        name: vol_name,
                        size_mb: storage_mb,
                        mount: db.engine.mount().to_string(),
                        uid: None,
                        gid: None,
                    }),
                    database: Some((name.clone(), db.engine)),
                    secrets: Vec::new(),
                    environment: self.spec.environment.clone(),
                    port: Some(db.engine.port()),
                    image: image.clone(),
                    command: r_cmd,
                    env: r_env,
                    health: Some(pod::Health {
                        http: None,
                        command: r_check,
                        interval_secs: 5,
                        timeout_secs: 5,
                        retries: 3,
                        start_period_secs: 0,
                    }),
                    stop_grace_secs: 60,
                    kept: BTreeMap::new(),
                    files: r_files,
                    h2c: false,
                    routes: Vec::new(),
                    placement: PlacementMode::Spread,
                    class: None,
                    replicas: total_pods,
                    spread_group: spread_group.clone(),
                    buckets: Vec::new(),
                    tools: false,
                });
            }

            // Built-in PgBouncer connection pooler (PostgreSQL only).
            if let Some(pooler) = db.pooler.as_ref().filter(|_| db.engine == Engine::Postgres) {
                let pooler_service = pooler_service_name(name);
                let pg_max_conn: u32 = pg_params
                    .as_ref()
                    .and_then(|p| p.get("max_connections"))
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(100);
                let default_pool_size = pooler
                    .default_pool_size
                    .unwrap_or_else(|| (pg_max_conn / 2).clamp(10, 100));
                let mode = pooler.mode.as_str();
                let max_client_conn = pooler.max_client_conn;
                let script = format!(
                    "cat >/tmp/userlist.txt <<EOF\n\
                     \"{DATABASE_USER}\" \"$POSTGRES_PASSWORD\"\n\
                     EOF\n\
                     cat >/tmp/pgbouncer.ini <<EOF\n\
                     [databases]\n\
                     {DATABASE_NAME} = host=127.0.0.1 port={} dbname={DATABASE_NAME}\n\
                     [pgbouncer]\n\
                     listen_addr = 0.0.0.0\n\
                     listen_port = {POOLER_PORT}\n\
                     auth_type = scram-sha-256\n\
                     auth_file = /tmp/userlist.txt\n\
                     pool_mode = {mode}\n\
                     max_client_conn = {max_client_conn}\n\
                     default_pool_size = {default_pool_size}\n\
                     reserve_pool_size = 5\n\
                     ignore_startup_parameters = extra_float_digits,options\n\
                     admin_users = {DATABASE_USER}\n\
                     EOF\n\
                     exec pgbouncer /tmp/pgbouncer.ini",
                    pod::LOCAL_PORT_FIRST
                );
                let pooler_base_fp = serde_json::json!({
                    "salt": salt,
                    "project": self.metadata.name,
                    "environment": self.spec.environment,
                    "pooler_for": name,
                    "image": POOLER_IMAGE,
                    "mode": mode,
                    "max_client_conn": max_client_conn,
                    "default_pool_size": default_pool_size,
                })
                .to_string();
                for p_idx in 0..pooler.replicas {
                    let fp = format!("{pooler_base_fp}#{p_idx}");
                    pods.push(PodTemplate {
                        metrics: None,
                        scrapes: false,
                        id: pod_id(&pooler_service, fnv1a(fp.as_bytes())),
                        service: pooler_service.clone(),
                        kind: PodKind::Database,
                        index: p_idx,
                        cpu: POOLER_CPU,
                        memory_mb: POOLER_MEMORY_MB,
                        cpu_limit: None,
                        public: false,
                        uses: vec![(name.clone(), Some(Engine::Postgres), pod::LOCAL_PORT_FIRST)],
                        read_sources: BTreeMap::new(),
                        pool_sources: BTreeMap::new(),
                        volume: None,
                        database: Some((name.clone(), Engine::Postgres)),
                        secrets: Vec::new(),
                        environment: self.spec.environment.clone(),
                        port: Some(POOLER_PORT),
                        image: POOLER_IMAGE.to_string(),
                        command: vec!["sh".to_string(), "-ec".to_string(), script.clone()],
                        env: BTreeMap::new(),
                        // Built-in supervisor TCP readiness probe on port 6432.
                        health: None,
                        stop_grace_secs: 15,
                        kept: BTreeMap::new(),
                        files: Vec::new(),
                        h2c: false,
                        routes: Vec::new(),
                        placement: if pooler.replicas > 1 { PlacementMode::Spread } else { PlacementMode::NearDb },
                        class: None,
                        replicas: pooler.replicas,
                        spread_group: None,
                        buckets: Vec::new(),
                        tools: false,
                    });
                }
            }
        }
        pods
    }

    /// Every lasting pod of the project: its databases and its services.
    ///
    /// `project` is the project's unique id. `placement` counts how often the
    /// project was moved to another host; it is part of every pod's id, so the
    /// pods on the new host are new pods and can run next to the old ones while
    /// the project moves. Volumes keep their ids.
    pub fn pods(&self, project: &str, placement: i32, secret_versions: &BTreeMap<String, i32>) -> Vec<PodTemplate> {
        self.pods_with_restarts(project, placement, secret_versions, &BTreeMap::new())
    }

    pub fn pods_with_restarts(
        &self,
        project: &str,
        placement: i32,
        secret_versions: &BTreeMap<String, i32>,
        service_restarts: &BTreeMap<String, i32>,
    ) -> Vec<PodTemplate> {
        self.pods_with_state(project, placement, secret_versions, service_restarts, &BTreeMap::new())
    }

    pub fn pods_with_state(
        &self,
        project: &str,
        placement: i32,
        secret_versions: &BTreeMap<String, i32>,
        service_restarts: &BTreeMap<String, i32>,
        volume_overrides: &BTreeMap<String, String>,
    ) -> Vec<PodTemplate> {
        let salt = pod_salt(project, placement);
        let mut pods = self.database_pods_with_overrides(&salt, project, volume_overrides);
        pods.extend(self.service_pods_with_volume_salt(&salt, project, secret_versions, service_restarts));
        pods
    }

    fn secret_fingerprint<'a>(&'a self, versions: &BTreeMap<String, i32>) -> Vec<(&'a String, i32)> {
        self.spec
            .secrets
            .iter()
            .map(|name| (name, versions.get(name).copied().unwrap_or(0)))
            .collect()
    }

    /// The pod for one run of a job. `run` tells runs apart: every run is a new pod.
    pub fn job_pod(
        &self,
        project: &str,
        placement: i32,
        job: &str,
        run: &str,
    ) -> Option<PodTemplate> {
        let spec = self.spec.jobs.get(job)?;
        let fingerprint = format!("job/{}/{job}/{run}", pod_salt(project, placement));
        // Jobs (e.g. schema migrations) connect directly to the primary DB rather than
        // through PgBouncer transaction pooling, avoiding advisory-lock / prepared-statement issues.
        let compiled = self.compile_mesh_uses(&spec.uses, &[], false);
        let used_buckets: Vec<(String, Bucket)> = spec
            .uses
            .names()
            .filter_map(|u| self.spec.buckets.get(u).map(|b| (u.clone(), b.clone())))
            .collect();
        Some(PodTemplate {
            metrics: None,
            scrapes: false,
            id: pod_id(job, fnv1a(fingerprint.as_bytes())),
            service: job.to_string(),
            kind: PodKind::Job,
            index: 0,
            cpu: spec.resources.cpu,
            memory_mb: memory_mb(&spec.resources),
            cpu_limit: spec.resources.cpu_limit,
            public: false,
            uses: compiled.uses,
            read_sources: compiled.read_sources,
            pool_sources: compiled.pool_sources,
            volume: None,
            database: None,
            secrets: self.spec.secrets.clone(),
            environment: self.spec.environment.clone(),
            port: None,
            image: spec.image.clone(),
            command: spec.command.clone(),
            env: spec.env.clone(),
            health: None,
            stop_grace_secs: 10,
            kept: BTreeMap::new(),
            files: compile_files(&spec.files, &spec.secret_files),
            h2c: false,
            routes: Vec::new(),
            placement: PlacementMode::NearDb,
            class: None,
            replicas: 1,
            spread_group: None,
            buckets: used_buckets,
            tools: false,
        })
    }

    /// The pod that copies another PostgreSQL database into one of this
    /// application's. It is a job nobody wrote in the spec: it uses the
    /// database like any service would, is given the address to copy from
    /// under [`IMPORT_SOURCE_VAR`], and runs the client programs of the
    /// database's own version.
    pub fn import_pod(&self, project: &str, placement: i32, database: &str, run: &str) -> Option<PodTemplate> {
        // Copying in is built for PostgreSQL only.
        let db = self.spec.databases.get(database).filter(|db| db.engine == Engine::Postgres)?;
        let version = db.version();
        let job = import_job_name(database);
        let fingerprint = format!("import/{}/{database}/{run}", pod_salt(project, placement));
        Some(PodTemplate {
            metrics: None,
            scrapes: false,
            id: pod_id(&job, fnv1a(fingerprint.as_bytes())),
            service: job,
            kind: PodKind::Job,
            index: 0,
            cpu: 0.5,
            memory_mb: 512,
            cpu_limit: None,
            public: false,
            uses: vec![(database.to_string(), Some(Engine::Postgres), POSTGRES_PORT)],
            read_sources: BTreeMap::new(),
            pool_sources: BTreeMap::new(),
            volume: None,
            database: None,
            secrets: Vec::new(),
            environment: self.spec.environment.clone(),
            port: None,
            image: format!("docker.io/library/postgres:{version}"),
            command: vec!["bash".to_string(), "-c".to_string(), IMPORT_SCRIPT.to_string()],
            env: BTreeMap::new(),
            health: None,
            stop_grace_secs: 10,
            kept: BTreeMap::from([(IMPORT_SOURCE_VAR.to_string(), import_source_name(database))]),
            files: Vec::new(),
            h2c: false,
            routes: Vec::new(),
            placement: PlacementMode::NearDb,
            class: None,
            replicas: 1,
            spread_group: None,
            buckets: Vec::new(),
            tools: false,
        })
    }

    /// Where a database's backups go in its bucket: the backup's own prefix, the
    /// bucket's, or `<project>/<database>/`.
    pub fn backup_prefix(&self, database: &str, backup: &DatabaseBackup, bucket: &Bucket) -> String {
        backup.prefix.clone().or_else(|| bucket.prefix.clone()).unwrap_or_else(|| format!("{}/{database}/", self.metadata.name))
    }

    /// The built-in job that backs `database` up to its bucket: a dump, a base backup
    /// with point-in-time recovery, then retention. See `fyrtal-dbtool`.
    pub fn backup_pod(&self, project: &str, placement: i32, database: &str, run: &str) -> Option<PodTemplate> {
        self.dbtool_pod(project, placement, database, run, &backup_job_name(database), &["backup".to_string()], 512)
    }

    /// The built-in job that brings `database` back from its bucket. `point` is what
    /// `fyrtal-dbtool restore` takes: `--latest`, `--dump NAME` or `--time TIME`.
    pub fn restore_pod(&self, project: &str, placement: i32, database: &str, run: &str, point: &[String]) -> Option<PodTemplate> {
        let mut args = vec!["restore".to_string()];
        args.extend(point.iter().cloned());
        // A point-in-time recovery runs a PostgreSQL of its own beside the copy it makes.
        self.dbtool_pod(project, placement, database, run, &restore_job_name(database), &args, 1024)
    }

    #[allow(clippy::too_many_arguments)]
    fn dbtool_pod(&self, project: &str, placement: i32, database: &str, run: &str, job: &str, args: &[String], memory_mb: u64) -> Option<PodTemplate> {
        let db = self.spec.databases.get(database)?;
        let backup = db.backup.as_ref()?;
        let bucket = self.spec.buckets.get(&backup.bucket)?.clone();
        let version = db.version();
        let job = job.to_string();
        let fingerprint = format!("{job}/{}/{database}/{run}", pod_salt(project, placement));
        let mut env = BTreeMap::new();
        env.insert("FYRTAL_BACKUP_DB".to_string(), database.to_string());
        env.insert("FYRTAL_BACKUP_ENGINE".to_string(), db.engine.as_str().to_string());
        env.insert("FYRTAL_BACKUP_PREFIX".to_string(), self.backup_prefix(database, backup, &bucket));
        env.insert("FYRTAL_DB_USER".to_string(), DATABASE_USER.to_string());
        env.insert("FYRTAL_DB_NAME".to_string(), DATABASE_NAME.to_string());
        if let Some(days) = backup.retention_days {
            env.insert("FYRTAL_BACKUP_RETENTION_DAYS".to_string(), days.to_string());
        }
        if backup.point_in_time {
            env.insert("FYRTAL_BACKUP_POINT_IN_TIME".to_string(), "true".to_string());
        }
        let (image, port) = match db.engine {
            Engine::Postgres => (format!("docker.io/library/postgres:{version}"), POSTGRES_PORT),
            Engine::Redis => (format!("docker.io/library/redis:{version}"), REDIS_PORT),
            Engine::Sqlite => (format!("ghcr.io/tursodatabase/libsql-server:{version}"), SQLITE_PORT),
        };
        let mut command = vec![pod::DBTOOL_PATH.to_string()];
        command.extend(args.iter().cloned());
        Some(PodTemplate {
            metrics: None,
            scrapes: false,
            id: pod_id(&job, fnv1a(fingerprint.as_bytes())),
            service: job,
            kind: PodKind::Job,
            index: 0,
            cpu: 0.5,
            memory_mb,
            cpu_limit: None,
            public: false,
            uses: vec![(database.to_string(), Some(db.engine), port)],
            read_sources: BTreeMap::new(),
            pool_sources: BTreeMap::new(),
            volume: None,
            database: None,
            secrets: Vec::new(),
            environment: self.spec.environment.clone(),
            port: None,
            image,
            command,
            env,
            health: None,
            stop_grace_secs: 30,
            kept: BTreeMap::from([("FYRTAL_BACKUP_KEY".to_string(), backup_key_name(database))]),
            files: Vec::new(),
            h2c: false,
            routes: Vec::new(),
            placement: PlacementMode::NearDb,
            class: None,
            replicas: 1,
            spread_group: None,
            buckets: vec![(backup.bucket.clone(), bucket)],
            tools: true,
        })
    }

    /// Returns `(hostname, primary_service)` for each path-routed hostname in `spec.routes`.
    /// The service mapped to `/` receives edge traffic for the hostname (or, if `/` is absent,
    /// the shortest path prefix).
    pub fn route_owners(&self) -> Vec<(String, String)> {
        let is_active = |target: &str| {
            self.spec.services.get(target).is_some_and(|s| s.replicas > 0)
                || self.spec.functions.contains_key(target)
        };
        let mut out = Vec::with_capacity(self.spec.routes.len());
        for (hostname, paths) in &self.spec.routes {
            if let Some(root_svc) = paths.get("/").filter(|s| is_active(s)) {
                out.push((hostname.clone(), root_svc.clone()));
            } else if let Some((_, svc)) = paths
                .iter()
                .filter(|(_, s)| is_active(s))
                .min_by_key(|(p, _)| (p.len(), p.as_str()))
            {
                out.push((hostname.clone(), svc.clone()));
            } else if let Some(root_svc) = paths.get("/") {
                out.push((hostname.clone(), root_svc.clone()));
            } else if let Some((_, svc)) = paths.iter().min_by_key(|(p, _)| (p.len(), p.as_str())) {
                out.push((hostname.clone(), svc.clone()));
            }
        }
        out
    }

    /// Compiles every declared `spec.functions` entry into a deterministic [`CompiledFunction`].
    pub fn compile_functions(
        &self,
        salt: &str,
        secret_versions: &BTreeMap<String, i32>,
        identity_of: impl Fn(&str, &str) -> String,
    ) -> Vec<CompiledFunction> {
        let owners = self.route_owners();
        let mut out = Vec::with_capacity(self.spec.functions.len());
        for (name, func) in &self.spec.functions {
            let mut env = func.env.clone();
            let mut secrets = self.spec.secrets.clone();
            let mut derived = BTreeMap::new();
            let mut uses = Vec::new();
            let mut databases = Vec::new();

            // Non-bucket dependencies become mTLS upstreams. Databases additionally get
            // direct Postgres/Redis WIT host bindings with derived database passwords.
            let non_bucket = Uses(
                func.uses
                    .0
                    .iter()
                    .filter(|u| !self.spec.buckets.contains_key(&u.name))
                    .cloned()
                    .collect(),
            );
            for (dep, local_port) in non_bucket.ports() {
                let dep_identity = identity_of(&self.spec.environment, dep);
                let db_target = self
                    .spec
                    .databases
                    .get(dep)
                    .map(|db| (dep, db.engine))
                    .or_else(|| {
                        self.read_replica_primary(dep)
                            .and_then(|p| self.spec.databases.get(p).map(|db| (p, db.engine)))
                    })
                    .or_else(|| {
                        self.pooler_primary(dep)
                            .and_then(|p| self.spec.databases.get(p).map(|db| (p, db.engine)))
                    });
                if let Some((primary_db, Engine::Sqlite)) = db_target {
                    // Expose both HTTP env vars (for guests using a libSQL client) and a
                    // host-managed `fyrtal:data/sqlite` binding with its own internal token.
                    let prefix = env_prefix(dep);
                    env.entry(format!("{prefix}_URL")).or_insert_with(|| format!("http://localhost:{local_port}"));
                    let token_var = format!("{prefix}_AUTH_TOKEN");
                    if !env.contains_key(&token_var) && !secrets.contains(&token_var) {
                        derived.insert(token_var.clone(), Derived::SqliteToken { database: primary_db.to_string(), read_only: false });
                        secrets.push(token_var);
                    }
                    let secret_name = format!("FYRTAL_DB_PASSWORD_{prefix}");
                    derived.insert(
                        secret_name.clone(),
                        Derived::SqliteToken { database: primary_db.to_string(), read_only: false },
                    );
                    if !secrets.iter().any(|s| s == &secret_name) {
                        secrets.push(secret_name.clone());
                    }
                    databases.push(crate::func::DatabaseBinding {
                        name: dep.to_string(),
                        engine: Engine::Sqlite.as_str().to_string(),
                        identity: dep_identity.clone(),
                        password_secret: secret_name,
                        user: String::new(),
                        database: String::new(),
                    });
                } else if let Some((primary_db, engine)) = db_target {
                    let prefix = env_prefix(dep);
                    let secret_name = format!("FYRTAL_DB_PASSWORD_{prefix}");
                    derived.insert(
                        secret_name.clone(),
                        Derived::DatabasePassword { database: primary_db.to_string() },
                    );
                    if !secrets.iter().any(|s| s == &secret_name) {
                        secrets.push(secret_name.clone());
                    }
                    let (user, database) = match engine {
                        Engine::Postgres => (DATABASE_USER.to_string(), DATABASE_NAME.to_string()),
                        Engine::Redis | Engine::Sqlite => (String::new(), String::new()),
                    };
                    databases.push(crate::func::DatabaseBinding {
                        name: dep.to_string(),
                        engine: engine.as_str().to_string(),
                        identity: dep_identity.clone(),
                        password_secret: secret_name,
                        user,
                        database,
                    });
                } else {
                    let prefix = env_prefix(dep);
                    let addr = format!("localhost:{local_port}");
                    env.entry(format!("{prefix}_ADDR")).or_insert_with(|| addr.clone());
                    env.entry(format!("{prefix}_URL")).or_insert_with(|| format!("http://{addr}"));
                }
                uses.push(pod::Upstream {
                    name: dep.to_string(),
                    identity: dep_identity,
                    local_port,
                });
            }

            // S3 bucket dependencies inject the exact same `AWS_*` / `<BUCKET>_*` env vars & secrets as pods.
            let used_buckets: Vec<(&str, &Bucket)> = func
                .uses
                .names()
                .filter_map(|u| self.spec.buckets.get(u).map(|b| (u.as_str(), b)))
                .collect();
            let single_bucket = used_buckets.len() == 1;
            for (bname, b) in used_buckets {
                let prefix = env_prefix(bname);
                if b.is_external() {
                    if let Some(ep) = &b.endpoint {
                        env.entry(format!("{prefix}_ENDPOINT")).or_insert_with(|| ep.clone());
                        if single_bucket {
                            env.entry("AWS_ENDPOINT_URL_S3".into()).or_insert_with(|| ep.clone());
                        }
                    }
                    if let Some(bn) = &b.bucket {
                        env.entry(format!("{prefix}_BUCKET")).or_insert_with(|| bn.clone());
                        if single_bucket {
                            env.entry("S3_BUCKET".into()).or_insert_with(|| bn.clone());
                        }
                    }
                    let region = b.region.clone().unwrap_or_else(|| "auto".into());
                    env.entry(format!("{prefix}_REGION")).or_insert_with(|| region.clone());
                    if single_bucket {
                        env.entry("AWS_REGION".into()).or_insert_with(|| region.clone());
                    }
                    if let Some(ak) = &b.access_key_secret {
                        if !secrets.iter().any(|s| s == ak) {
                            secrets.push(ak.clone());
                        }
                        for var in [
                            format!("{prefix}_ACCESS_KEY_ID"),
                            if single_bucket { "AWS_ACCESS_KEY_ID".into() } else { String::new() },
                        ] {
                            if !var.is_empty() && !env.contains_key(&var) {
                                derived.insert(var.clone(), Derived::SecretAlias { secret: ak.clone() });
                                if !secrets.iter().any(|s| s == &var) {
                                    secrets.push(var);
                                }
                            }
                        }
                    }
                    if let Some(sk) = &b.secret_key_secret {
                        if !secrets.iter().any(|s| s == sk) {
                            secrets.push(sk.clone());
                        }
                        for var in [
                            format!("{prefix}_SECRET_ACCESS_KEY"),
                            if single_bucket { "AWS_SECRET_ACCESS_KEY".into() } else { String::new() },
                        ] {
                            if !var.is_empty() && !env.contains_key(&var) {
                                derived.insert(var.clone(), Derived::SecretAlias { secret: sk.clone() });
                                if !secrets.iter().any(|s| s == &var) {
                                    secrets.push(var);
                                }
                            }
                        }
                    }
                } else {
                    for (var, kind) in [
                        (format!("{prefix}_ENDPOINT"), Derived::BucketEndpoint { bucket: bname.into() }),
                        (format!("{prefix}_BUCKET"), Derived::BucketName { bucket: bname.into() }),
                        (format!("{prefix}_REGION"), Derived::BucketRegion { bucket: bname.into() }),
                        (format!("{prefix}_ACCESS_KEY_ID"), Derived::BucketAccessKey { bucket: bname.into() }),
                        (format!("{prefix}_SECRET_ACCESS_KEY"), Derived::BucketSecretKey { bucket: bname.into() }),
                    ] {
                        if !env.contains_key(&var) {
                            derived.insert(var.clone(), kind);
                            if !secrets.iter().any(|s| s == &var) {
                                secrets.push(var);
                            }
                        }
                    }
                    if single_bucket {
                        for (var, kind) in [
                            ("AWS_ENDPOINT_URL_S3".to_string(), Derived::BucketEndpoint { bucket: bname.into() }),
                            ("S3_BUCKET".to_string(), Derived::BucketName { bucket: bname.into() }),
                            ("AWS_REGION".to_string(), Derived::BucketRegion { bucket: bname.into() }),
                            ("AWS_ACCESS_KEY_ID".to_string(), Derived::BucketAccessKey { bucket: bname.into() }),
                            ("AWS_SECRET_ACCESS_KEY".to_string(), Derived::BucketSecretKey { bucket: bname.into() }),
                        ] {
                            if !env.contains_key(&var) {
                                derived.insert(var.clone(), kind);
                                if !secrets.iter().any(|s| s == &var) {
                                    secrets.push(var);
                                }
                            }
                        }
                    }
                }
            }

            let mut routes = Vec::new();
            let mut owns_route = false;
            for (hostname, owner) in &owners {
                if owner != name {
                    continue;
                }
                owns_route = true;
                if let Some(paths) = self.spec.routes.get(hostname) {
                    for (path, target) in paths {
                        let target_h2c = self.spec.services.get(target).is_some_and(|s| s.protocol.is_h2c());
                        routes.push(pod::PublicRoute {
                            hostname: hostname.clone(),
                            path: path.clone(),
                            service: target.clone(),
                            identity: identity_of(&self.spec.environment, target),
                            h2c: target_h2c,
                        });
                    }
                }
            }

            let max_memory_mb = parse_size_mb(&func.max_memory).unwrap_or(crate::func::DEFAULT_FUNCTION_MEMORY_MB);
            let mut hash_input = format!(
                "{salt}|fn|{name}|{}|{}|{}|{}|{}|{}",
                self.spec.environment,
                func.image,
                max_memory_mb,
                func.timeout_ms,
                func.max_concurrency,
                func.is_public() || owns_route
            );
            for (k, v) in &env {
                hash_input.push_str(&format!("|e:{k}={v}"));
            }
            for e in &func.egress {
                hash_input.push_str(&format!("|g:{e}"));
            }
            for u in &uses {
                hash_input.push_str(&format!("|u:{}:{}", u.name, u.local_port));
            }
            for db in &databases {
                hash_input.push_str(&format!("|db:{}:{}", db.name, db.engine));
            }
            if let Some(sched) = &func.schedule {
                hash_input.push_str(&format!("|sched:{sched}"));
            }
            for sname in &secrets {
                let ver = secret_versions.get(sname).copied().unwrap_or(0);
                hash_input.push_str(&format!("|s:{sname}@{ver}"));
            }
            let h = fnv1a(hash_input.as_bytes());
            let prefix: String = name.chars().take(26).collect();
            let id = format!("fn-{}-{:010x}", prefix.trim_end_matches('-'), h & 0xff_ffff_ffff);

            out.push(CompiledFunction {
                spec: crate::func::FunctionSpec {
                    id,
                    project: self.metadata.name.clone(),
                    name: name.clone(),
                    environment: self.spec.environment.clone(),
                    image: func.image.clone(),
                    env,
                    secrets,
                    max_memory_mb,
                    timeout_ms: func.timeout_ms,
                    max_concurrency: func.max_concurrency,
                    egress: func.egress.clone(),
                    public: func.is_public() || owns_route,
                    routes,
                    identity: identity_of(&self.spec.environment, name),
                    uses,
                    databases,
                    schedule: func.schedule.clone(),
                },
                derived,
            });
        }
        out
    }

    /// Names of the jobs that run before every deploy, in the order they run.
    pub fn jobs_before_deploy(&self) -> Vec<&str> {
        self.spec
            .jobs
            .iter()
            .filter(|(_, job)| job.run == JobRun::BeforeDeploy)
            .map(|(name, _)| name.as_str())
            .collect()
    }

    /// Services in the order a deploy replaces them: a service after the
    /// services it uses, so a new version never meets an older version of
    /// something it depends on. Services that use each other in a circle
    /// follow in name order.
    pub fn rollout_order(&self) -> Vec<&str> {
        let services = &self.spec.services;
        let mut order: Vec<&str> = Vec::new();
        while order.len() < services.len() {
            let ready = services.iter().find(|(name, svc)| {
                !order.contains(&name.as_str())
                    && svc.uses.names().all(|u| !services.contains_key(u) || order.contains(&u.as_str()))
            });
            let next = match ready {
                Some((name, _)) => name.as_str(),
                // A circle: take the first one left.
                None => services.keys().map(String::as_str).find(|n| !order.contains(n)).expect("some service is left"),
            };
            order.push(next);
        }
        order
    }
}

impl Service {
    /// Whether the service is reachable from the internet.
    pub fn is_public(&self) -> bool {
        self.public || self.host.is_some()
    }
}

fn pod_salt(project: &str, placement: i32) -> String {
    if placement == 0 {
        project.to_string()
    } else {
        format!("{project}#{placement}")
    }
}

pub const DEFAULT_POSTGRES_VERSION: &str = "17";

/// The variable an import finds the other database's address in.
pub const IMPORT_SOURCE_VAR: &str = "FYRTAL_IMPORT_SOURCE";
/// An import may take this long; a large database over a slow line needs hours.
pub const IMPORT_TIMEOUT_SECS: u64 = 12 * 3600;

/// The name an import's runs are listed under.
pub fn import_job_name(database: &str) -> String {
    format!("import-{database}")
}

/// The name a database backup's scheduled/manual runs are listed under.
pub fn backup_job_name(database: &str) -> String {
    format!("backup-{database}")
}

/// How long a database backup run may take (6 hours).
pub const BACKUP_TIMEOUT_SECS: u64 = 6 * 3600;

/// Where a database that archives its log reads who may connect: as the image's own,
/// plus replication over the network, which base backups need. Every connection
/// still comes through the database's supervisor, from the pods that use it.
pub const PG_HBA_PATH: &str = "/etc/fyrtal/pg_hba.conf";
const PG_HBA: &str = "local all all trust\nlocal replication all trust\nhost all all all scram-sha-256\nhost replication all all scram-sha-256\n";

/// The job that brings a database back from its bucket.
pub fn restore_job_name(database: &str) -> String {
    format!("restore-{database}")
}

/// The name the platform keeps a database's backup key under. Backups are encrypted with it.
pub fn backup_key_name(database: &str) -> String {
    format!("backup-key/{database}")
}

/// The name the platform keeps the address to copy from under.
pub fn import_source_name(database: &str) -> String {
    format!("import-source/{database}")
}

/// Copies everything from the other database into this one.
///
/// The dump is taken in one transaction, so it is the other database as it was
/// at one moment. Owners and grants are left behind: here everything belongs to
/// the one user the platform made. What exists here under the same name is
/// replaced; an error ends the copy instead of leaving half of it unnoticed.
/// Nothing is written to disk on the way: the dump is piped straight in, so a
/// large database cannot fill the host. The other database's address is never
/// printed, because it holds a password.
const IMPORT_SCRIPT: &str = r#"set -euo pipefail
echo "copying into the database with PostgreSQL $(pg_dump --version | grep -o '[0-9.]*$') client programs"
pg_dump --format=custom --no-owner --no-privileges --dbname="$FYRTAL_IMPORT_SOURCE" \
  | pg_restore --no-owner --no-privileges --clean --if-exists --exit-on-error --dbname "$DATABASE_URL"
echo "tables here now: $(psql "$DATABASE_URL" -Atc "select count(*) from information_schema.tables where table_schema not in ('pg_catalog', 'information_schema')")"
echo "the copy is complete"
"#;

/// The major version in a PostgreSQL version or image tag: 16 for "16", "16.4" or "16-alpine".
fn postgres_major(version: &str) -> Option<u32> {
    let digits: String = version.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

impl Application {
    /// Changes to databases that would make the data unusable, given the spec
    /// that runs now. PostgreSQL does not start on the files of another major
    /// version, in either direction, so such a change is refused instead of
    /// being found out when the new pod fails on the old volume.
    pub fn unsafe_database_changes(&self, running: &Application) -> Vec<String> {
        let mut problems = Vec::new();
        for (name, new) in &self.spec.databases {
            let Some(old) = running.spec.databases.get(name) else {
                continue;
            };
            if old.engine != new.engine {
                problems.push(format!(
                    "databases.{name}: this changes the engine from {} to {}; neither can read the other's data. Add a database under another name instead",
                    old.engine.as_str(),
                    new.engine.as_str()
                ));
                continue;
            }
            // Redis reads the files of its earlier versions; PostgreSQL does not.
            if new.engine != Engine::Postgres {
                continue;
            }
            if let (Some(from), Some(to)) = (postgres_major(old.version()), postgres_major(new.version())) {
                if from != to {
                    problems.push(format!(
                        "databases.{name}: this changes PostgreSQL from {from} to {to}. PostgreSQL {to} cannot open the files PostgreSQL {from} wrote, \
                         so the database would not start. To move, add a second database with version {to}, copy the data into it, then point the services at it"
                    ));
                }
            }
        }
        problems
    }

    /// Changes that can lose data or disrupt stateful databases/volumes, requiring
    /// human approval when requested by an AI agent token:
    /// - removing a database
    /// - changing a database's engine or version
    /// - removing a service that owns a persistent volume, or removing its volume
    pub fn destructive_changes(&self, running: &Application) -> Vec<String> {
        let mut reasons = Vec::new();
        for (name, old) in &running.spec.databases {
            match self.spec.databases.get(name) {
                None => reasons.push(format!("removes database {name:?} ({} {})", old.engine.as_str(), old.version())),
                Some(new) => {
                    if old.engine != new.engine {
                        reasons.push(format!(
                            "changes database {name:?} engine from {} to {}",
                            old.engine.as_str(),
                            new.engine.as_str()
                        ));
                    } else if old.version() != new.version() {
                        reasons.push(format!(
                            "changes database {name:?} version from {} to {}",
                            old.version(),
                            new.version()
                        ));
                    }
                }
            }
        }
        for (name, old) in &running.spec.services {
            if old.volume.is_none() {
                continue;
            }
            match self.spec.services.get(name) {
                None => reasons.push(format!("removes service {name:?} and detaches its persistent volume")),
                Some(new) if new.volume.is_none() => {
                    reasons.push(format!("removes persistent volume from service {name:?}"));
                }
                _ => {}
            }
        }
        reasons
    }
}

/// `<service>-<10 hex digits>`, at most 40 characters.
fn pod_id(service: &str, hash: u64) -> String {
    let prefix: String = service.chars().take(29).collect();
    format!("{}-{:010x}", prefix.trim_end_matches('-'), hash & 0xff_ffff_ffff)
}

fn to_pod_health(h: &HealthCheck, port: Option<u16>) -> Option<pod::Health> {
    let http = match (&h.path, port) {
        (Some(path), Some(port)) => Some(pod::HttpCheck { port, path: path.clone() }),
        _ => None,
    };
    if http.is_none() && h.command.is_none() {
        return None;
    }
    Some(pod::Health {
        command: h.command.clone().unwrap_or_default(),
        http,
        interval_secs: h.interval_seconds.unwrap_or(10),
        timeout_secs: h.timeout_seconds.unwrap_or(5),
        retries: h.retries.unwrap_or(3),
        start_period_secs: h.start_period_seconds.unwrap_or(0),
    })
}

fn memory_mb(r: &Resources) -> u64 {
    parse_size_mb(&r.memory).unwrap_or(MIN_MEMORY_MB)
}

/// Parses `512Mi`, `2Gi`, `500M` or `1G` into mebibytes, rounding up.
pub fn parse_size_mb(text: &str) -> Result<u64, String> {
    let text = text.trim();
    let split = text
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let value: f64 = number
        .parse()
        .map_err(|_| format!("{text:?} is not a size; use for example 512Mi or 2Gi"))?;
    let bytes_per_unit: f64 = match unit {
        "Mi" => 1024.0 * 1024.0,
        "Gi" => 1024.0 * 1024.0 * 1024.0,
        "M" => 1e6,
        "G" => 1e9,
        _ => return Err(format!("{text:?} has an unknown unit; use Mi, Gi, M or G")),
    };
    let mb = (value * bytes_per_unit / (1024.0 * 1024.0)).ceil();
    // Cap at 100 TiB (in MiB) so arithmetic cannot overflow or saturate.
    const MAX_SIZE_MB: f64 = 100.0 * 1024.0 * 1024.0;
    if !mb.is_finite() || mb < 1.0 {
        return Err(format!("{text:?} is too small"));
    }
    if mb > MAX_SIZE_MB {
        return Err(format!("{text:?} is too large"));
    }
    Ok(mb as u64)
}

fn is_name(name: &str, max: usize) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= max
        && bytes[0].is_ascii_lowercase()
        && !name.ends_with('-')
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn check_name(p: &mut Vec<String>, what: &str, name: &str, max: usize) {
    if !is_name(name, max) {
        p.push(format!(
            "{what} {name:?} must be 1-{max} characters of a-z, 0-9 and '-', start with a letter and not end with '-'"
        ));
    }
}

fn check_image(p: &mut Vec<String>, at: &str, image: &str) {
    if image.is_empty()
        || image.starts_with('-')
        || image.contains("://")
        || image.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        p.push(format!("{at}.image {image:?} is not a valid image reference"));
    }
}

fn check_resources(p: &mut Vec<String>, at: &str, r: &Resources) {
    if !r.cpu.is_finite() || r.cpu < MIN_CPU || r.cpu > 1024.0 {
        p.push(format!("{at}.resources.cpu must be between {MIN_CPU} and 1024"));
    }
    match parse_size_mb(&r.memory) {
        Ok(mb) if mb < MIN_MEMORY_MB => {
            p.push(format!("{at}.resources.memory must be at least {MIN_MEMORY_MB}Mi"));
        }
        Ok(_) => {}
        Err(e) => p.push(format!("{at}.resources.memory: {e}")),
    }
    if let Some(limit) = r.cpu_limit {
        if !limit.is_finite() || limit < r.cpu || limit > 1024.0 {
            p.push(format!("{at}.resources.cpuLimit must be between cpu and 1024"));
        }
    }
}

fn is_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn check_env(p: &mut Vec<String>, at: &str, env: &BTreeMap<String, String>) {
    for (key, value) in env {
        if !is_env_name(key) {
            p.push(format!("{at}.env key {key:?} must match [A-Za-z_][A-Za-z0-9_]*"));
        }
        if value.contains('\n') || value.contains('\r') || value.contains('\0') {
            p.push(format!("{at}.env.{key}: values containing newlines are not supported yet"));
        }
    }
}

fn is_safe_mount_path(path: &str) -> bool {
    path.starts_with('/')
        && path != "/"
        && !path.ends_with('/')
        && path.len() <= 255
        && !path.contains(':')
        && !path.split('/').any(|part| part == "..")
        && !path.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn check_files(
    p: &mut Vec<String>,
    at: &str,
    files: &BTreeMap<String, String>,
    secret_files: &BTreeMap<String, String>,
    declared_secrets: &[String],
    volume_mount: Option<&str>,
) {
    let mut total_bytes: usize = 0;
    for (path, content) in files {
        if !is_safe_mount_path(path) {
            p.push(format!("{at}.files: {path:?} must be an absolute file path without ':', '..' or spaces"));
        }
        if volume_mount == Some(path.as_str()) {
            p.push(format!("{at}.files: {path:?} collides with {at}.volume.mount"));
        }
        total_bytes = total_bytes.saturating_add(content.len());
    }
    if total_bytes > pod::MAX_INLINE_FILES_BYTES {
        p.push(format!("{at}.files exceeds {} KiB total", pod::MAX_INLINE_FILES_BYTES / 1024));
    }
    for (path, secret) in secret_files {
        if !is_safe_mount_path(path) {
            p.push(format!("{at}.secretFiles: {path:?} must be an absolute file path without ':', '..' or spaces"));
        }
        if files.contains_key(path) {
            p.push(format!("{at}.secretFiles: {path:?} is already mounted in {at}.files"));
        }
        if volume_mount == Some(path.as_str()) {
            p.push(format!("{at}.secretFiles: {path:?} collides with {at}.volume.mount"));
        }
        if !declared_secrets.iter().any(|s| s == secret) {
            p.push(format!("{at}.secretFiles: {path:?} references secret {secret:?} which is not listed in spec.secrets"));
        }
    }
}

fn compile_files(files: &BTreeMap<String, String>, secret_files: &BTreeMap<String, String>) -> Vec<pod::FileMount> {
    let mut out = Vec::with_capacity(files.len() + secret_files.len());
    for (path, content) in files {
        out.push(pod::FileMount {
            path: path.clone(),
            content: Some(content.clone()),
            secret: None,
        });
    }
    for (path, secret) in secret_files {
        out.push(pod::FileMount {
            path: path.clone(),
            content: None,
            secret: Some(secret.clone()),
        });
    }
    out
}

fn check_uses(p: &mut Vec<String>, at: &str, own: &str, uses: &Uses, targets: &[&str], own_port: Option<u16>) {
    if uses.len() > MAX_USES {
        p.push(format!("{at}.uses lists too many dependencies"));
        return;
    }
    for (i, u) in uses.0.iter().enumerate() {
        let target = &u.name;
        if target == own {
            p.push(format!("{at}.uses lists itself"));
        } else if !targets.contains(&target.as_str()) {
            p.push(format!("{at}.uses refers to {target:?}, which is not a service or database"));
        }
        if uses.0[..i].iter().any(|other| &other.name == target) {
            p.push(format!("{at}.uses lists {target:?} twice"));
        }
        if let Some(port) = u.port {
            if port == 0 {
                p.push(format!("{at}.uses.{target}: the port must not be 0"));
            } else if Some(port) == own_port {
                p.push(format!("{at}.uses.{target}: port {port} is the service's own port"));
            } else if uses.0[..i].iter().any(|other| other.port == Some(port)) {
                p.push(format!("{at}.uses.{target}: port {port} is already used for another dependency"));
            }
        }
    }
    // A port that was assigned may fall on the service's own port, too.
    if let Some(own_port) = own_port {
        if uses.0.iter().zip(uses.ports()).any(|(u, (_, port))| u.port.is_none() && port == own_port) {
            p.push(format!(
                "{at}.port {own_port} is in the range dependencies are given by default; name a port for each entry of {at}.uses"
            ));
        }
    }
}

fn check_egress_origin(p: &mut Vec<String>, at: &str, origin: &str) {
    let Some(rest) = origin.strip_prefix("https://").or_else(|| origin.strip_prefix("http://")) else {
        p.push(format!("{at}.egress {origin:?} must start with https:// or http://"));
        return;
    };
    if rest.is_empty() || rest.contains('/') || rest.contains('?') || rest.contains('#') || rest.contains('@') || rest.contains('*') {
        p.push(format!(
            "{at}.egress {origin:?} must be an origin like \"https://api.stripe.com\" without path, credentials or wildcards"
        ));
        return;
    }
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, port_str)) => match port_str.parse::<u16>() {
            Ok(0) | Err(_) => {
                p.push(format!("{at}.egress {origin:?} has an invalid port"));
                return;
            }
            Ok(port) => (h, Some(port)),
        },
        None => (rest, None),
    };
    let _ = port;
    if host.eq_ignore_ascii_case("localhost") || host.parse::<std::net::IpAddr>().is_ok() {
        p.push(format!("{at}.egress {origin:?} must name a public hostname, not localhost or an IP address"));
        return;
    }
    let lower = host.to_ascii_lowercase();
    let ok = lower.len() <= 253
        && lower.contains('.')
        && lower.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
    if !ok {
        p.push(format!("{at}.egress {origin:?} does not contain a valid hostname"));
    }
}

fn check_hostname(p: &mut Vec<String>, at: &str, host: &str) {
    let base = host.strip_prefix("*.").unwrap_or(host);
    let ok = host.len() <= 253
        && base.contains('.')
        && base.parse::<std::net::Ipv4Addr>().is_err()
        && base.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
    if !ok {
        p.push(format!("{at}.host {host:?} is not a valid lowercase hostname"));
    }
}

fn check_health(p: &mut Vec<String>, at: &str, h: &HealthCheck) {
    match (&h.command, &h.path) {
        (Some(_), Some(_)) => p.push(format!("{at}.health: give either command or path, not both")),
        (None, None) => p.push(format!("{at}.health needs a command or a path")),
        (None, Some(path)) => {
            if !path.starts_with('/') || path.chars().any(|c| c.is_whitespace() || c.is_control()) {
                p.push(format!("{at}.health.path {path:?} must start with / and contain no spaces"));
            }
        }
        (Some(cmd), None) if cmd.is_empty() => p.push(format!("{at}.health.command must not be empty")),
        (Some(_), None) => {}
    }
    if h.interval_seconds == Some(0) || h.timeout_seconds == Some(0) || h.retries == Some(0) {
        p.push(format!("{at}.health: intervalSeconds, timeoutSeconds and retries must be above zero"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHOP: &str = r#"
apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: acme-shop
spec:
  zone: eu-de-1
  services:
    api:
      image: ghcr.io/acme/shop:v42
      command: [serve]
      port: 8080
      replicas: 2
      resources:
        cpu: 0.5
        memory: 512Mi
      host: api.example.com
      health:
        command: [/shop, health]
      uses: [main]
    worker:
      image: ghcr.io/acme/shop:v42
      command: [worker]
      uses: [main]
  jobs:
    migrate:
      image: ghcr.io/acme/shop:v42
      command: [migrate, up]
      run: beforeDeploy
      uses: [main]
  databases:
    main:
      engine: postgres
      storage: 20Gi
  secrets: [SESSION_KEY, PAYMENT_API_KEY]
"#;

    fn none() -> BTreeMap<String, i32> {
        BTreeMap::new()
    }

    fn errors(yaml: &str) -> Vec<String> {
        Application::parse(yaml).unwrap_err().0
    }

    #[test]
    fn parses_the_reference_spec() {
        let app = Application::parse(SHOP).unwrap();
        assert_eq!(app.name(), "acme-shop");
        assert_eq!(app.spec.environment, "production");
        assert_eq!(app.spec.services["api"].replicas, 2);
        assert_eq!(app.spec.services["worker"].resources, Resources::default());
        assert_eq!(app.spec.jobs["migrate"].run, JobRun::BeforeDeploy);
    }

    #[test]
    fn reservation_counts_replicas_and_databases() {
        let r = Application::parse(SHOP).unwrap().reservation();
        // api 2 x 0.5, worker 0.1, database 0.5
        assert!((r.cpu - 1.6).abs() < 1e-9);
        assert_eq!(r.memory_mb, 2 * 512 + 128 + 512);
        assert_eq!(r.volume_mb, 20 * 1024);
    }

    #[test]
    fn makes_one_pod_per_replica_with_stable_distinct_ids() {
        let app = Application::parse(SHOP).unwrap();
        let pods = app.service_pods("s", &none());
        assert_eq!(pods.len(), 3);
        let ids: Vec<&str> = pods.iter().map(|p| p.id.as_str()).collect();
        assert!(ids[0].starts_with("api-") && ids[1].starts_with("api-") && ids[2].starts_with("worker-"));
        assert_ne!(ids[0], ids[1]);
        assert_eq!(app.service_pods("s", &none()), pods, "ids must not change between calls");
        assert_ne!(app.service_pods("other", &none())[0].id, pods[0].id, "salt must change ids");
        assert!(ids.iter().all(|id| id.len() <= 40));
    }

    #[test]
    fn metrics_are_served_and_collected_only_where_the_spec_says_so() {
        let plain = Application::parse(SHOP).unwrap().service_pods("s", &none());
        let with = SHOP
            .replace("      uses: [main]\n    worker:", "      uses: [main]\n      metrics: {path: /metrics, port: 9090}\n    worker:")
            .replace("      command: [worker]\n", "      command: [worker]\n      scrapes: true\n");
        let pods = Application::parse(&with).unwrap().service_pods("s", &none());
        let mesh = |t: &PodTemplate| compile(t.clone()).spec.mesh.unwrap();

        let api = mesh(&pods[0]);
        assert_eq!(api.metrics, Some(pod::Metrics { port: 9090, path: "/metrics".into() }));
        assert!(!api.scrapes);
        let worker = compile(pods[2].clone()).spec;
        assert!(worker.mesh.as_ref().unwrap().scrapes);
        assert_eq!(worker.mesh.as_ref().unwrap().metrics, None);
        assert_eq!(worker.env["FYRTAL_SCRAPE_URL"], "http://localhost:9900");

        // Without a port of its own the metrics are on the service's port.
        let own = with.replace(", port: 9090}", "}");
        assert_eq!(mesh(&Application::parse(&own).unwrap().service_pods("s", &none())[0]).metrics.unwrap().port, 8080);

        // Asking for either replaces the pods concerned; a spec that asks for neither keeps the ids it had.
        assert_ne!(pods[0].id, plain[0].id);
        assert_ne!(pods[2].id, plain[2].id);
        let mesh_json = serde_json::to_value(mesh(&plain[0])).unwrap();
        assert!(mesh_json.get("metrics").is_none() && mesh_json.get("scrapes").is_none(), "nothing new in a pod that asked for nothing");
        assert!(!compile(plain[2].clone()).spec.env.contains_key("FYRTAL_SCRAPE_URL"));

        assert!(errors(&with.replace("path: /metrics", "path: metrics")).iter().any(|m| m.contains("services.api.metrics.path")));
        assert!(errors(&with.replace("port: 9090", "port: 0")).iter().any(|m| m.contains("metrics.port must not be 0")));
        let no_port = with.replace("      scrapes: true\n", "      scrapes: true\n      metrics: {path: /metrics}\n");
        assert!(errors(&no_port).iter().any(|m| m.contains("services.worker.metrics needs a port")));
        let clash = with.replace("      scrapes: true\n", "      scrapes: true\n      port: 9900\n");
        assert!(errors(&clash).iter().any(|m| m.contains("services.worker.scrapes")));
        let clash = with.replace("      command: [worker]\n      scrapes: true\n      uses: [main]", "      command: [worker]\n      scrapes: true\n      uses: {main: 9900}");
        assert!(errors(&clash).iter().any(|m| m.contains("services.worker.scrapes")));
    }

    #[test]
    fn logs_go_to_a_service_of_the_project_and_change_no_pod() {
        let with = SHOP.replace("  secrets: [SESSION_KEY, PAYMENT_API_KEY]", "  secrets: [SESSION_KEY, PAYMENT_API_KEY]\n  logs:\n    loki: api");
        let app = Application::parse(&with).unwrap();
        assert_eq!(
            app.spec.logs,
            Some(Logs {
                loki: Some("api".into()),
                victoria_logs: None,
                url: None,
                format: None,
                token_secret: None,
                token_header: None,
            })
        );
        // Where logs go reaches supervisors while pods run, so no pod is replaced for it.
        assert_eq!(app.service_pods("s", &none()), Application::parse(SHOP).unwrap().service_pods("s", &none()));
        assert!(errors(&with.replace("loki: api", "loki: nobody")).iter().any(|m| m.contains("is not a service of this project")));
        assert!(errors(&with.replace("loki: api", "loki: main")).iter().any(|m| m.contains("is not a service")), "a database takes no logs");
        assert!(errors(&with.replace("loki: api", "loki: worker")).iter().any(|m| m.contains("services.worker declares no port")));

        // In-project VictoriaLogs mirrors Loki and changes no pod.
        let vl = SHOP.replace("  secrets: [SESSION_KEY, PAYMENT_API_KEY]", "  secrets: [SESSION_KEY, PAYMENT_API_KEY]\n  logs:\n    victoriaLogs: api");
        let vl_app = Application::parse(&vl).unwrap();
        assert_eq!(
            vl_app.spec.logs,
            Some(Logs {
                loki: None,
                victoria_logs: Some("api".into()),
                url: None,
                format: None,
                token_secret: None,
                token_header: None,
            })
        );
        assert_eq!(vl_app.service_pods("s", &none()), Application::parse(SHOP).unwrap().service_pods("s", &none()));
        assert!(errors(&vl.replace("victoriaLogs: api", "victoriaLogs: nobody")).iter().any(|m| m.contains("is not a service of this project")));
        assert!(errors(&vl.replace("victoriaLogs: api", "victoriaLogs: worker")).iter().any(|m| m.contains("services.worker declares no port")));
        assert!(errors(&vl.replace("victoriaLogs: api", "victoriaLogs: api\n    loki: api")).iter().any(|m| m.contains("not both")));

        // External log shipping (Loki / VictoriaLogs / OTLP / JSON webhook with secret token).
        let ext = SHOP.replace(
            "  secrets: [SESSION_KEY, PAYMENT_API_KEY]",
            "  secrets: [SESSION_KEY, PAYMENT_API_KEY, LOG_TOKEN]\n  logs:\n    url: https://logs.example.com/v1/logs\n    format: otlp\n    tokenSecret: LOG_TOKEN\n    tokenHeader: X-API-Key",
        );
        let ext_app = Application::parse(&ext).unwrap();
        assert_eq!(
            ext_app.spec.logs,
            Some(Logs {
                loki: None,
                victoria_logs: None,
                url: Some("https://logs.example.com/v1/logs".into()),
                format: Some(LogFormat::Otlp),
                token_secret: Some("LOG_TOKEN".into()),
                token_header: Some("X-API-Key".into()),
            })
        );
        let ext_vl = Application::parse(&ext.replace("format: otlp", "format: victorialogs")).unwrap();
        assert_eq!(ext_vl.spec.logs.as_ref().and_then(|l| l.format), Some(LogFormat::VictoriaLogs));
        assert!(errors(&ext.replace("tokenSecret: LOG_TOKEN", "tokenSecret: MISSING")).iter().any(|m| m.contains("not in spec.secrets")));
        assert!(errors(&ext.replace("url: https://logs.example.com/v1/logs", "url: ftp://bad")).iter().any(|m| m.contains("must be an https://")));
        assert!(errors(&ext.replace("format: otlp", "loki: api")).iter().any(|m| m.contains("not both")));
    }

    #[test]
    fn preview_spec_isolates_environment_strips_custom_hosts_and_scales_down() {
        let app = Application::parse(SHOP).unwrap();
        let preview = app.for_preview("PR-42").unwrap();
        assert_eq!(preview.name(), "acme-shop-pr-42");
        assert_eq!(preview.spec.environment, "preview-pr-42");
        assert!(preview.spec.routes.is_empty());
        for (name, svc) in &preview.spec.services {
            assert!(svc.host.is_none(), "{name} should have custom host stripped");
            assert!(svc.replicas <= 1, "{name} should be scaled to <= 1");
            if app.spec.services[name].host.is_some() {
                assert!(svc.public, "{name} should be promoted to public: true");
            }
        }
        for job in preview.spec.jobs.values() {
            assert!(job.schedule.is_none());
        }
        assert!(app.for_preview("!!!").is_err());
    }

    #[test]
    fn changing_the_image_changes_the_pod_ids_of_that_service_only() {
        let before = Application::parse(SHOP).unwrap().service_pods("s", &none());
        let after = Application::parse(&SHOP.replacen("shop:v42", "shop:v43", 1))
            .unwrap()
            .service_pods("s", &none());
        assert_ne!(before[0].id, after[0].id);
        assert_ne!(before[1].id, after[1].id);
        assert_eq!(before[2].id, after[2].id, "worker did not change");
    }

    #[test]
    fn pod_spec_carries_reservation_and_health() {
        let app = Application::parse(SHOP).unwrap();
        let template = app.service_pods("s", &none()).remove(0);
        let spec = template.into_pod_spec(
            "fd00:f::10".parse().unwrap(),
            "fd00:f::11".parse().unwrap(),
            |env, svc| format!("{svc}.{env}.pid.fyrtal.internal"),
        )
        .spec;
        spec.validate().unwrap();
        let mesh = spec.mesh.as_ref().unwrap();
        assert_eq!(mesh.identity, "api.production.pid.fyrtal.internal");
        assert_eq!(mesh.app_port, Some(8080));
        assert_eq!(mesh.uses[0].name, "main");
        assert_eq!(spec.resources.cpu, Some(0.5));
        assert_eq!(spec.resources.memory_mb, Some(512));
        assert_eq!(spec.health.unwrap().command, ["/shop", "health"]);
        assert_eq!(spec.command, ["serve"]);
    }

    #[test]
    fn long_service_names_still_give_valid_pod_ids() {
        let name = "a".repeat(30);
        let yaml = format!(
            "apiVersion: fyrtal/v1alpha1\nkind: Application\nmetadata: {{name: p}}\nspec:\n  zone: z\n  services:\n    {name}: {{image: busybox}}\n"
        );
        let pod = Application::parse(&yaml).unwrap().service_pods("s", &none()).remove(0);
        assert_eq!(pod.id.len(), 40);
        pod.into_pod_spec("fd00::1".parse().unwrap(), "fd00::2".parse().unwrap(), |e, s| format!("{s}.{e}.p.fyrtal.internal"))
            .spec
            .validate()
            .unwrap();
    }

    #[test]
    fn reports_every_problem_at_once() {
        let bad = SHOP
            .replace("replicas: 2", "replicas: 1001")
            .replace("memory: 512Mi", "memory: 12 potatoes")
            .replacen("uses: [main]", "uses: [nothing]", 1);
        let e = errors(&bad);
        assert_eq!(e.len(), 3, "{e:?}");
        assert!(e.iter().any(|m| m.contains("replicas")));
        assert!(e.iter().any(|m| m.contains("memory")));
        assert!(e.iter().any(|m| m.contains("\"nothing\"")));
    }

    #[test]
    fn rejects_unknown_fields_and_wrong_header() {
        assert!(!errors(&SHOP.replace("port: 8080", "prot: 8080")).is_empty());
        assert!(errors(&SHOP.replace("fyrtal/v1alpha1", "asterplane/v1alpha1"))[0].contains("apiVersion"));
    }

    #[test]
    fn rejects_a_name_used_by_two_kinds() {
        let bad = SHOP.replace("    migrate:", "    api:");
        assert!(errors(&bad).iter().any(|m| m.contains("both")));
    }

    #[test]
    fn a_health_path_becomes_an_http_check_on_the_service_port() {
        let yaml = SHOP.replace("command: [/shop, health]", "path: /healthz");
        let app = Application::parse(&yaml).unwrap();
        let api = app.service_pods("s", &none()).into_iter().find(|p| p.service == "api").unwrap();
        let health = api.health.unwrap();
        assert!(health.command.is_empty());
        assert_eq!(health.http, Some(pod::HttpCheck { port: 8080, path: "/healthz".into() }));
        assert!(errors(&SHOP.replace("command: [/shop, health]", "path: healthz"))[0].contains("must start with /"));
    }

    #[test]
    fn a_dependency_can_name_its_port() {
        let named = TWO_SERVICES.replace("uses: [web, cache-api]", "uses: {web: 8081, cache-api: 5432}");
        let app = Application::parse(&named).unwrap();
        let client = app.service_pods("s", &none()).into_iter().find(|p| p.service == "client").unwrap();
        let spec = compile(client).spec;
        let ports: Vec<(String, u16)> = spec.mesh.unwrap().uses.into_iter().map(|u| (u.name, u.local_port)).collect();
        assert_eq!(ports, [("cache-api".to_string(), 5432), ("web".to_string(), 8081)]);
        assert_eq!(spec.env["CACHE_API_URL"], "http://localhost:5432");

        // Without names, ports are given from 10000 in order, around those that are taken.
        let uses = Uses(vec![
            Use { name: "a".into(), port: None },
            Use { name: "b".into(), port: Some(10000) },
            Use { name: "c".into(), port: None },
        ]);
        assert_eq!(uses.ports(), [("a", 10001), ("b", 10000), ("c", 10002)]);

        let problem = |uses: &str| errors(&TWO_SERVICES.replace("uses: [web, cache-api]", uses)).join("; ");
        assert!(problem("uses: {web: 7000, cache-api: 7000}").contains("already used for another dependency"));
        assert!(problem("uses: {web: 0}").contains("must not be 0"));
        assert!(problem("uses: [web, web]").contains("twice"));
        let own = TWO_SERVICES.replace("web: {image: busybox, port: 8080}", "web: {image: busybox, port: 8080, uses: {cache-api: 8080}}");
        assert!(errors(&own).join("; ").contains("is the service's own port"));
        let clash = TWO_SERVICES.replace("web: {image: busybox, port: 8080}", "web: {image: busybox, port: 10000, uses: [cache-api]}");
        assert!(errors(&clash).join("; ").contains("name a port for each entry"));
    }

    #[test]
    fn a_job_run_is_a_pod_that_runs_once() {
        let app = Application::parse(SHOP).unwrap();
        assert_eq!(app.jobs_before_deploy(), ["migrate"]);
        let first = app.job_pod("p", 0, "migrate", "deploy-7").unwrap();
        let again = app.job_pod("p", 0, "migrate", "deploy-8").unwrap();
        assert_ne!(first.id, again.id, "every run is a new pod");
        assert_eq!(first.kind, PodKind::Job);
        assert!(app.job_pod("p", 0, "nope", "x").is_none());
        let compiled = compile(first);
        assert_eq!(compiled.spec.restart, pod::Restart::Never);
        assert!(compiled.spec.secrets.contains(&"DATABASE_URL".to_string()), "a job reaches the database like a service");
        compiled.spec.validate().unwrap();
    }

    #[test]
    fn services_roll_out_after_what_they_use() {
        let yaml = TWO_SERVICES
            .replace("web: {image: busybox, port: 8080}", "web: {image: busybox, port: 8080, uses: [zeta]}")
            .replace("    client:", "    zeta: {image: busybox, port: 1}\n    client:");
        let app = Application::parse(&yaml).unwrap();
        let order = app.rollout_order();
        let at = |n: &str| order.iter().position(|s| *s == n).unwrap();
        assert!(at("zeta") < at("web") && at("web") < at("client"), "{order:?}");
    }

    #[test]
    fn moving_a_project_gives_new_pods_but_the_same_volume() {
        let app = Application::parse(SHOP).unwrap();
        let here = app.pods("p", 0, &none());
        let there = app.pods("p", 1, &none());
        assert!(here.iter().zip(&there).all(|(a, b)| a.id != b.id));
        let volume = |pods: &[PodTemplate]| pods.iter().find_map(|p| p.volume.clone()).unwrap().id;
        assert_eq!(volume(&here), volume(&there));
    }

    #[test]
    fn a_public_service_is_marked_for_the_edge() {
        let app = Application::parse(SHOP).unwrap();
        let pods = app.service_pods("s", &none());
        assert!(pods.iter().find(|p| p.service == "api").unwrap().public, "it has a host");
        assert!(!pods.iter().find(|p| p.service == "worker").unwrap().public);
        let by_flag = SHOP.replace("      host: api.example.com\n", "      public: true\n");
        assert!(Application::parse(&by_flag).unwrap().service_pods("s", &none())[0].public);
        assert!(errors(&SHOP.replace("      command: [worker]\n", "      command: [worker]\n      public: true\n"))[0].contains("needs services.worker.port"));
    }

    #[test]
    fn lists_what_is_accepted_but_not_applied() {
        let w = Application::parse(SHOP).unwrap().not_yet_applied();
        assert!(w.iter().any(|m| m.contains("second host")));
    }

    const TWO_SERVICES: &str = r#"
apiVersion: fyrtal/v1alpha1
kind: Application
metadata: {name: shop}
spec:
  zone: z
  services:
    web: {image: busybox, port: 8080}
    cache-api: {image: busybox, port: 9000}
    client:
      image: busybox
      uses: [web, cache-api]
      env: {WEB_URL: "http://custom"}
"#;

    #[test]
    fn uses_become_local_ports_and_environment_variables() {
        let app = Application::parse(TWO_SERVICES).unwrap();
        let client = app.service_pods("s", &none()).into_iter().find(|p| p.service == "client").unwrap();
        let spec = client.into_pod_spec(
            "fd00::10".parse().unwrap(),
            "fd00::11".parse().unwrap(),
            |env, svc| format!("{svc}.{env}.pid.fyrtal.internal"),
        )
        .spec;
        spec.validate().unwrap();
        let mesh = spec.mesh.unwrap();
        assert_eq!(mesh.app_port, None, "client declares no port, so it accepts nothing");
        assert_eq!(mesh.uses.len(), 2);
        assert_eq!((mesh.uses[0].name.as_str(), mesh.uses[0].local_port), ("web", 10000));
        assert_eq!((mesh.uses[1].name.as_str(), mesh.uses[1].local_port), ("cache-api", 10001));
        assert_eq!(mesh.uses[1].identity, "cache-api.production.pid.fyrtal.internal");
        assert_eq!(spec.env["CACHE_API_URL"], "http://localhost:10001");
        assert_eq!(spec.env["CACHE_API_ADDR"], "localhost:10001");
        assert_eq!(spec.env["WEB_ADDR"], "localhost:10000");
        assert_eq!(spec.env["WEB_URL"], "http://custom", "a variable set in the spec wins");
    }

    #[test]
    fn a_used_service_must_declare_a_port() {
        let bad = TWO_SERVICES.replace("web: {image: busybox, port: 8080}", "web: {image: busybox}");
        assert!(errors(&bad)[0].contains("declares no port"));
    }

    #[test]
    fn every_pod_receives_the_listed_secrets_by_name_only() {
        let app = Application::parse(SHOP).unwrap();
        let spec = app.service_pods("s", &none()).remove(0).into_pod_spec(
            "fd00::10".parse().unwrap(),
            "fd00::11".parse().unwrap(),
            |e, s| format!("{s}.{e}.p.fyrtal.internal"),
        );
        let spec = spec.spec;
        assert_eq!(&spec.secrets[..2], ["SESSION_KEY", "PAYMENT_API_KEY"]);
        assert!(!spec.env.contains_key("SESSION_KEY"), "values are never in the pod spec");
    }

    #[test]
    fn a_new_secret_version_replaces_every_pod() {
        let app = Application::parse(SHOP).unwrap();
        let v1: BTreeMap<String, i32> = [("SESSION_KEY".to_string(), 1), ("PAYMENT_API_KEY".to_string(), 1)].into();
        let mut v2 = v1.clone();
        v2.insert("SESSION_KEY".to_string(), 2);
        let before = app.service_pods("s", &v1);
        let after = app.service_pods("s", &v2);
        assert!(before.iter().zip(&after).all(|(a, b)| a.id != b.id));
        assert_eq!(app.service_pods("s", &v1), before, "same versions, same pods");
        // A secret the spec does not list changes nothing.
        let mut unrelated = v1.clone();
        unrelated.insert("UNUSED".to_string(), 9);
        assert_eq!(app.service_pods("s", &unrelated), before);
    }

    #[test]
    fn a_secret_may_not_also_be_a_plain_variable() {
        let bad = TWO_SERVICES.replace("  services:", "  secrets: [WEB_URL]\n  services:");
        assert!(errors(&bad).iter().any(|m| m.contains("WEB_URL is a secret and also set")));
    }

    fn compile(t: PodTemplate) -> Compiled {
        t.into_pod_spec("fd00::10".parse().unwrap(), "fd00::11".parse().unwrap(), |e, s| {
            format!("{s}.{e}.pid.fyrtal.internal")
        })
    }

    #[test]
    fn a_database_becomes_a_postgres_pod_on_a_volume() {
        let app = Application::parse(SHOP).unwrap();
        let pods = app.database_pods("s", "s");
        assert_eq!(pods.len(), 1);
        let claim = pods[0].volume.clone().unwrap();
        assert_eq!((claim.name.as_str(), claim.size_mb), ("main", 20 * 1024));
        assert_eq!(claim.id, Application::volume_id("s", "main"));

        let c = compile(pods[0].clone());
        c.spec.validate().unwrap();
        assert_eq!(c.spec.image, "docker.io/library/postgres:17");
        assert_eq!(c.spec.volumes, [pod::VolumeMount { id: claim.id, path: "/var/lib/postgresql/data".into() }]);
        assert_eq!(c.spec.mesh.as_ref().unwrap().app_port, Some(5432));
        assert_eq!(c.spec.mesh.as_ref().unwrap().identity, "main.production.pid.fyrtal.internal");
        assert_eq!(c.spec.env["POSTGRES_USER"], "app");
        // It gets its generated password and none of the users' secrets.
        assert_eq!(c.spec.secrets, ["POSTGRES_PASSWORD"]);
        assert_eq!(c.derived["POSTGRES_PASSWORD"], Derived::DatabasePassword { database: "main".into() });
        assert_eq!(c.spec.stop_grace_secs, 60);
        assert!(c.spec.health.is_some());
    }

    #[test]
    fn the_volume_outlives_changes_to_the_database_pod() {
        let before = Application::parse(SHOP).unwrap().database_pods("s", "s").remove(0);
        let after = Application::parse(&SHOP.replace("storage: 20Gi", "storage: 20Gi\n      version: \"16\""))
            .unwrap()
            .database_pods("s", "s")
            .remove(0);
        assert_ne!(before.id, after.id, "a new version is a new pod");
        assert_eq!(before.volume.unwrap().id, after.volume.unwrap().id, "on the same volume");
        assert_ne!(Application::volume_id("s", "main"), Application::volume_id("other", "main"));
    }

    #[test]
    fn a_service_using_one_database_gets_database_url_as_a_secret() {
        let app = Application::parse(SHOP).unwrap();
        let api = app.service_pods("s", &none()).remove(0);
        let c = compile(api);
        c.spec.validate().unwrap();
        let url = Derived::PostgresUrl { database: "main".into(), address: "localhost:10000".into() };
        assert_eq!(c.derived["MAIN_URL"], url);
        assert_eq!(c.derived["DATABASE_URL"], url);
        assert!(c.spec.secrets.contains(&"DATABASE_URL".to_string()));
        assert!(!c.spec.env.contains_key("DATABASE_URL"), "the address with the password is not plain env");
        assert_eq!(c.spec.env["MAIN_ADDR"], "localhost:10000");
    }

    #[test]
    fn a_database_url_set_by_the_user_is_left_alone() {
        let own_secret = SHOP.replace("secrets: [SESSION_KEY, PAYMENT_API_KEY]", "secrets: [DATABASE_URL]");
        let app = Application::parse(&own_secret).unwrap();
        let c = compile(app.service_pods("s", &none()).remove(0));
        assert!(!c.derived.contains_key("DATABASE_URL"));
        assert!(c.derived.contains_key("MAIN_URL"));
        assert_eq!(c.spec.secrets.iter().filter(|s| *s == "DATABASE_URL").count(), 1);
    }

    #[test]
    fn an_import_is_a_job_that_uses_the_database_and_is_given_the_other_address() {
        let app = Application::parse(SHOP).unwrap();
        assert!(app.import_pod("p", 0, "nope", "1").is_none());
        let pod = app.import_pod("p", 0, "main", "1").unwrap();
        assert_eq!((pod.kind, pod.service.as_str()), (PodKind::Job, "import-main"));
        assert_ne!(pod.id, app.import_pod("p", 0, "main", "2").unwrap().id, "every run is a new pod");
        let c = pod.into_pod_spec("fd00::1".parse().unwrap(), "fd00::2".parse().unwrap(), |e, s| format!("{s}.{e}"));
        assert_eq!(c.spec.image, "docker.io/library/postgres:17", "the client programs match the database");
        assert_eq!(c.spec.restart, pod::Restart::Never);
        assert_eq!(c.derived.get(IMPORT_SOURCE_VAR), Some(&Derived::Kept { name: "import-source/main".to_string() }));
        assert!(matches!(c.derived.get("DATABASE_URL"), Some(Derived::PostgresUrl { database, .. }) if database == "main"));
        assert!(c.spec.secrets.contains(&IMPORT_SOURCE_VAR.to_string()));
        // The address holds a password; the script must never print it.
        assert!(!IMPORT_SCRIPT.lines().any(|l| l.starts_with("echo") && l.contains("FYRTAL_IMPORT_SOURCE")));
    }

    const WITH_REDIS: &str = "apiVersion: fyrtal/v1alpha1\nkind: Application\nmetadata: {name: p}\nspec:\n  zone: z\n  services:\n    web: {image: busybox, uses: [cache, main]}\n  jobs:\n    nightly: {image: busybox, run: schedule, schedule: \"0 3 * * *\"}\n  databases:\n    main: {engine: postgres, storage: 1Gi}\n    cache: {engine: redis, storage: 1Gi, resources: {cpu: 0.2, memory: 256Mi}}\n";

    #[test]
    fn redis_is_a_database_with_a_volume_a_password_and_an_address() {
        let app = Application::parse(WITH_REDIS).unwrap();
        let pods = app.pods("p", 0, &BTreeMap::new());
        let compile = |service: &str| {
            pods.iter().find(|p| p.service == service).unwrap().clone().into_pod_spec("fd00::1".parse().unwrap(), "fd00::2".parse().unwrap(), |e, s| format!("{s}.{e}"))
        };
        let cache = compile("cache");
        assert_eq!(cache.spec.image, "docker.io/library/redis:7");
        assert_eq!(cache.spec.volumes[0].path, "/data");
        assert_eq!(cache.spec.mesh.as_ref().unwrap().app_port, Some(6379));
        assert!(cache.spec.command[2].contains("--appendonly yes") && cache.spec.command[2].contains("--maxmemory 192mb"));
        assert_eq!(cache.derived.get("REDIS_PASSWORD"), Some(&Derived::DatabasePassword { database: "cache".to_string() }));
        // PostgreSQL is untouched by all this.
        let main = compile("main");
        assert_eq!((main.spec.image.as_str(), main.spec.volumes[0].path.as_str()), ("docker.io/library/postgres:17", "/var/lib/postgresql/data"));
        // A service that uses one of each gets each under its conventional name.
        let web = compile("web");
        assert!(matches!(web.derived.get("REDIS_URL"), Some(Derived::RedisUrl { database, .. }) if database == "cache"));
        assert!(matches!(web.derived.get("CACHE_URL"), Some(Derived::RedisUrl { .. })));
        assert!(matches!(web.derived.get("DATABASE_URL"), Some(Derived::PostgresUrl { database, .. }) if database == "main"));
        assert!(app.import_pod("p", 0, "cache", "1").is_none(), "copying in is for PostgreSQL");
    }

    const WITH_SQLITE: &str = "apiVersion: fyrtal/v1alpha1\nkind: Application\nmetadata: {name: p}\nspec:\n  zone: z\n  services:\n    web: {image: busybox, replicas: 3, uses: [main]}\n  databases:\n    main: {engine: sqlite, storage: 1Gi}\n";

    #[test]
    fn a_sqlite_database_is_a_server_that_many_pods_share() {
        let app = Application::parse(WITH_SQLITE).unwrap();
        let pods = app.pods("p", 0, &BTreeMap::new());
        let db = pods.iter().find(|p| p.kind == PodKind::Database).unwrap();
        assert_eq!(db.image, format!("ghcr.io/tursodatabase/libsql-server:{DEFAULT_SQLITE_VERSION}"));
        assert_eq!(db.port, Some(8080));
        assert_eq!(db.volume.as_ref().unwrap().mount, "/var/lib/sqld");
        assert_eq!(db.env["SQLD_NODE"], "standalone");
        assert_eq!(db.env["SQLD_DB_PATH"], "/var/lib/sqld/data");
        // The image's own start; whether it is healthy is asked over HTTP.
        assert!(db.command.is_empty());
        let health = db.health.as_ref().unwrap();
        assert!(health.command.is_empty());
        assert_eq!(health.http, Some(pod::HttpCheck { port: 8080, path: "/health".into() }));
        assert_eq!(pods.iter().filter(|p| p.service == "web").count(), 3);

        let address: Ipv6Addr = "fd00::1".parse().unwrap();
        let compiled = db.clone().into_pod_spec(address, address, |_, n| n.to_string());
        // The server is given the key tokens are checked against, never a password.
        assert_eq!(compiled.derived["SQLD_AUTH_JWT_KEY"], Derived::SqliteAuthKey { database: "main".into() });
        assert_eq!(compiled.derived[SQLITE_POD_READ_TOKEN], Derived::SqliteToken { database: "main".into(), read_only: true });
        assert!(!compiled.derived.values().any(|d| matches!(d, Derived::DatabasePassword { .. })));

        let web = pods.iter().find(|p| p.service == "web").unwrap().clone().into_pod_spec(address, address, |_, n| n.to_string());
        // The address is no secret; the token beside it is.
        assert_eq!(web.spec.env["SQLITE_URL"], format!("http://localhost:{}", pod::LOCAL_PORT_FIRST));
        assert_eq!(web.spec.env["MAIN_URL"], web.spec.env["SQLITE_URL"]);
        for var in ["SQLITE_AUTH_TOKEN", "MAIN_AUTH_TOKEN"] {
            assert_eq!(web.derived[var], Derived::SqliteToken { database: "main".into(), read_only: false });
        }
    }

    #[test]
    fn what_is_not_built_for_sqlite_is_refused_with_the_reason() {
        let problems = |extra: &str| Application::parse(&WITH_SQLITE.replace("storage: 1Gi", &format!("storage: 1Gi, {extra}"))).unwrap_err().0.join("\n");
        assert!(problems("readReplicas: 1").contains("readReplicas is not built for SQLite"));
        assert!(problems("config: {a: b}").contains("config is for PostgreSQL and Redis"));
        assert!(problems("pooler: {}").contains("pooler is for PostgreSQL"));
        assert!(problems("extensions: [pgvector]").contains("extensions is for PostgreSQL"));
    }

    #[test]
    fn a_function_using_sqlite_keeps_an_explicit_auth_token() {
        let yaml = "apiVersion: fyrtal/v1alpha1\nkind: Application\nmetadata: {name: p}\nspec:\n  zone: z\n  functions:\n    api:\n      image: ghcr.io/example/api:1\n      uses: [main]\n      env: { MAIN_AUTH_TOKEN: custom }\n  databases:\n    main: {engine: sqlite, storage: 1Gi}\n";
        let app = Application::parse(yaml).unwrap();
        let funcs = app.compile_functions("p", &BTreeMap::new(), |_, n| n.to_string());
        let api = funcs.iter().find(|f| f.spec.name == "api").unwrap();
        assert_eq!(api.spec.env.get("MAIN_AUTH_TOKEN").map(String::as_str), Some("custom"));
        assert!(!api.derived.contains_key("MAIN_AUTH_TOKEN"));
        assert!(!api.spec.secrets.iter().any(|s| s == "MAIN_AUTH_TOKEN"));
    }

    #[test]
    fn an_engine_cannot_be_swapped_under_a_database() {
        let before = Application::parse(WITH_REDIS).unwrap();
        let after = Application::parse(&WITH_REDIS.replace("cache: {engine: redis", "cache: {engine: postgres")).unwrap();
        let problems = after.unsafe_database_changes(&before);
        assert!(problems.len() == 1 && problems[0].contains("from redis to postgres"), "{problems:?}");
        let newer = Application::parse(&WITH_REDIS.replace("cache: {engine: redis,", "cache: {engine: redis, version: \"8\",")).unwrap();
        assert!(newer.unsafe_database_changes(&before).is_empty(), "a newer Redis reads the older one's files");
    }

    #[test]
    fn a_scheduled_job_needs_a_schedule_and_only_it_may_have_one() {
        let app = Application::parse(WITH_REDIS).unwrap();
        assert_eq!(app.spec.jobs["nightly"].run, JobRun::Schedule);
        assert!(app.jobs_before_deploy().is_empty());
        assert!(errors(&WITH_REDIS.replace(", schedule: \"0 3 * * *\"", "")).iter().any(|m| m.contains("needs a schedule")));
        assert!(errors(&WITH_REDIS.replace("0 3 * * *", "every night")).iter().any(|m| m.contains("jobs.nightly.schedule")));
        assert!(errors(&WITH_REDIS.replace("0 3 * * *", "0 0 31 2 *")).iter().any(|m| m.contains("never comes")));
        assert!(errors(&WITH_REDIS.replace("run: schedule", "run: manual")).iter().any(|m| m.contains("only for run: schedule")));
    }

    #[test]
    fn a_change_of_major_database_version_is_called_unsafe() {
        let version = |v: &str| Application::parse(&SHOP.replace("storage: 20Gi", &format!("storage: 20Gi\n      version: \"{v}\""))).unwrap();
        let unset = Application::parse(SHOP).unwrap();
        // The default is 17, so naming it changes nothing; neither does a minor version.
        assert!(version("17").unsafe_database_changes(&unset).is_empty());
        assert!(version("17.2").unsafe_database_changes(&version("17.1")).is_empty());
        assert!(version("16-alpine").unsafe_database_changes(&version("16")).is_empty());
        let up = version("17").unsafe_database_changes(&version("16"));
        assert!(up.len() == 1 && up[0].contains("from 16 to 17"), "{up:?}");
        assert_eq!(unset.unsafe_database_changes(&version("16")).len(), 1, "leaving the version out means the default");
        assert_eq!(version("15").unsafe_database_changes(&version("16")).len(), 1, "going back is as unsafe");
        assert_eq!(version("17").destructive_changes(&version("16")).len(), 1);
    }

    #[test]
    fn destructive_changes_detects_removed_db_and_service_volume() {
        let old = Application::parse(
            "apiVersion: fyrtal/v1alpha1\nkind: Application\nmetadata:\n  name: app\nspec:\n  zone: fsn1\n  services:\n    web:\n      image: nginx:1\n      port: 80\n      volume:\n        mount: /data\n        size: 1Gi\n  databases:\n    main:\n      engine: postgres\n      version: \"17\"\n      storage: 5Gi\n",
        )
        .unwrap();
        let new = Application::parse(
            "apiVersion: fyrtal/v1alpha1\nkind: Application\nmetadata:\n  name: app\nspec:\n  zone: fsn1\n  services:\n    web:\n      image: nginx:2\n      port: 80\n",
        )
        .unwrap();
        let reasons = new.destructive_changes(&old);
        assert_eq!(reasons.len(), 2, "{reasons:?}");
        assert!(reasons.iter().any(|r| r.contains("removes database \"main\"")));
        assert!(reasons.iter().any(|r| r.contains("removes persistent volume from service \"web\"")));
    }

    #[test]
    fn rejects_a_database_version_that_is_not_a_tag() {
        let bad = SHOP.replace("storage: 20Gi", "storage: 20Gi\n      version: \"17 --privileged\"");
        assert!(errors(&bad).iter().any(|m| m.contains("is not a version")));
    }

    #[test]
    fn parses_sizes() {
        assert_eq!(parse_size_mb("512Mi"), Ok(512));
        assert_eq!(parse_size_mb("2Gi"), Ok(2048));
        assert_eq!(parse_size_mb("1.5Gi"), Ok(1536));
        assert_eq!(parse_size_mb("500M"), Ok(477));
        assert!(parse_size_mb("512").is_err());
        assert!(parse_size_mb("lots").is_err());
    }

    #[test]
    fn service_volumes_file_mounts_routes_and_placement_compile_and_validate() {
        let yaml = r#"
apiVersion: fyrtal/v1alpha1
kind: Application
metadata: { name: fullstack }
spec:
  zone: eu-de-1
  secrets: [GCP_SA]
  routes:
    app.example.com:
      /: web
      /api: api
  services:
    web:
      image: nginx:1.27
      port: 80
      replicas: 2
      placement: strict-spread
      files:
        /etc/nginx/conf.d/default.conf: "server { listen 80; }"
    api:
      image: ghcr.io/acme/api:1
      port: 50051
      protocol: grpc
      class: high-mem
      secretFiles:
        /run/secrets/gcp.json: GCP_SA
    loki:
      image: grafana/loki:3.2.1
      port: 3100
      volume:
        mount: /loki
        size: 10Gi
        uid: 10001
        gid: 10001
"#;
        let app = Application::parse(yaml).unwrap();
        assert_eq!(app.reservation().volume_mb, 10 * 1024);
        assert_eq!(app.route_owners(), vec![("app.example.com".to_string(), "web".to_string())]);
        let pods = app.pods("proj1", 0, &BTreeMap::from([("GCP_SA".to_string(), 1)]));

        let web = pods.iter().find(|p| p.service == "web").unwrap().clone();
        assert!(web.public, "route owner becomes public");
        assert_eq!(web.placement, PlacementMode::StrictSpread);
        let web_spec = compile(web).spec;
        web_spec.validate().unwrap();
        assert_eq!(web_spec.files.len(), 1);
        assert_eq!(web_spec.files[0].path, "/etc/nginx/conf.d/default.conf");
        let routes = &web_spec.mesh.as_ref().unwrap().routes;
        assert_eq!(routes.len(), 2);
        assert!(routes.iter().any(|r| r.path == "/api" && r.service == "api" && r.h2c));

        let api = pods.iter().find(|p| p.service == "api").unwrap().clone();
        assert_eq!(api.class.as_deref(), Some("high-mem"));
        let api_spec = compile(api).spec;
        api_spec.validate().unwrap();
        assert!(api_spec.mesh.as_ref().unwrap().h2c);
        assert_eq!(api_spec.files[0].secret.as_deref(), Some("GCP_SA"));

        let loki = pods.iter().find(|p| p.service == "loki").unwrap().clone();
        assert_eq!(loki.volume.as_ref().unwrap().uid, Some(10001));
        let loki_spec = compile(loki).spec;
        loki_spec.validate().unwrap();
        assert_eq!(loki_spec.volumes[0].path, "/loki");

        // Reject service volume with replicas > 1.
        let bad_rep = yaml.replace("uid: 10001", "uid: 10001\n      replicas: 2");
        assert!(Application::parse(&bad_rep).is_err());
        // Reject secretFiles referencing undeclared secret.
        let bad_sec = yaml.replace("GCP_SA", "MISSING_SEC").replace("secrets: [MISSING_SEC]", "secrets: [GCP_SA]");
        assert!(errors(&bad_sec).iter().any(|e| e.contains("not listed in spec.secrets")));
    }

    #[test]
    fn point_in_time_recovery_archives_the_log_and_is_for_postgres_only() {
        let spec = |point_in_time: &str, engine: &str| {
            format!(
                r#"
apiVersion: fyrtal/v1alpha1
kind: Application
metadata: {{ name: store }}
spec:
  zone: eu-de-1
  secrets: [R2_KEY, R2_SECRET]
  buckets:
    backups: {{ endpoint: "https://acct.r2.cloudflarestorage.com", bucket: prod-backups, accessKeySecret: R2_KEY, secretKeySecret: R2_SECRET }}
  databases:
    main:
      engine: {engine}
      storage: 1Gi
      backup: {{ bucket: backups{point_in_time} }}
"#
            )
        };
        let plain = Application::parse(&spec("", "postgres")).unwrap();
        let archiving = Application::parse(&spec(", pointInTime: true", "postgres")).unwrap();
        let before = &plain.database_pods("s", "v")[0];
        let after = &archiving.database_pods("s", "v")[0];
        assert!(!before.tools && before.files.is_empty() && !before.command.iter().any(|a| a.starts_with("archive_mode")), "no archiving without pointInTime");
        assert!(before.command.iter().any(|a| a == "shared_preload_libraries=pg_stat_statements"), "auto-tuning loads pg_stat_statements");
        assert_ne!(before.id, after.id, "switching it on replaces the database's pod");
        let c = compile(after.clone());
        c.spec.validate().unwrap();
        assert!(c.spec.tools);
        assert!(c.spec.command.contains(&"archive_mode=on".to_string()));
        assert!(c.spec.command.contains(&format!("archive_command={} wal-push %p", pod::DBTOOL_PATH)));
        assert!(c.spec.files.iter().any(|f| f.path == PG_HBA_PATH && f.content.as_deref().is_some_and(|t| t.contains("host replication all all scram-sha-256"))));
        assert_eq!(c.spec.env["FYRTAL_BACKUP_PREFIX"], "store/main/");
        assert_eq!(c.derived["FYRTAL_BACKUP_KEY"], Derived::Kept { name: backup_key_name("main") });
        assert_eq!(c.derived["AWS_ACCESS_KEY_ID"], Derived::SecretAlias { secret: "R2_KEY".into() });

        let job = compile(archiving.backup_pod("p1", 0, "main", "1").unwrap());
        assert_eq!(job.spec.env["FYRTAL_BACKUP_POINT_IN_TIME"], "true");
        let restore = compile(archiving.restore_pod("p1", 0, "main", "1", &["--time".into(), "2026-11-28T15:00:00Z".into()]).unwrap());
        assert_eq!(restore.spec.command, vec![pod::DBTOOL_PATH, "restore", "--time", "2026-11-28T15:00:00Z"]);
        assert_eq!(restore.spec.mesh.as_ref().unwrap().identity.split('.').next(), Some("restore-main"));

        let on_premises = Application::parse(&spec("", "postgres").replace("secrets: [R2_KEY, R2_SECRET]", "secrets: [R2_KEY, R2_SECRET, S3_CA]").replace("secretKeySecret: R2_SECRET }", "secretKeySecret: R2_SECRET, caSecret: S3_CA }")).unwrap();
        let job = compile(on_premises.backup_pod("p1", 0, "main", "1").unwrap());
        assert_eq!(job.spec.env["AWS_CA_BUNDLE"], "/etc/fyrtal/buckets/backups-ca.pem");
        assert!(job.spec.files.iter().any(|f| f.path == "/etc/fyrtal/buckets/backups-ca.pem" && f.secret.as_deref() == Some("S3_CA")));
        assert!(job.spec.secrets.contains(&"S3_CA".to_string()), "the supervisor is given the certificate");
        job.spec.validate().unwrap();

        let redis = Application::parse(&spec(", pointInTime: true", "redis")).unwrap_err().0;
        assert!(redis.iter().any(|e| e.contains("pointInTime is for PostgreSQL")), "{redis:?}");
    }

    #[test]
    fn third_party_and_managed_s3_buckets_and_database_backups_compile() {
        let yaml = r#"
apiVersion: fyrtal/v1alpha1
kind: Application
metadata: { name: store }
spec:
  zone: eu-de-1
  secrets: [R2_KEY, R2_SECRET]
  buckets:
    backups:
      endpoint: https://acct.r2.cloudflarestorage.com
      bucket: prod-backups
      region: auto
      prefix: store/
      accessKeySecret: R2_KEY
      secretKeySecret: R2_SECRET
      forcePathStyle: true
    media:
      public: true
      maxSize: 50Gi
      retentionDays: 90
      corsOrigins: [https://store.example.com]
  databases:
    main:
      engine: postgres
      storage: 20Gi
      backup:
        bucket: backups
        schedule: "0 3 * * *"
        retentionDays: 30
  services:
    api:
      image: ghcr.io/acme/api:1
      port: 8080
      uses: [main, backups]
"#;
        let app = Application::parse(yaml).unwrap();
        assert!(app.not_yet_applied().is_empty(), "backed-up database needs no local-only warning");

        // Service using one 3rd-party bucket gets both BACKUPS_* and AWS_* / S3_BUCKET env + SecretAlias derived.
        let api = app.pods("p1", 0, &BTreeMap::new()).into_iter().find(|p| p.service == "api").unwrap();
        let compiled = compile(api);
        compiled.spec.validate().unwrap();
        assert_eq!(compiled.spec.mesh.as_ref().unwrap().uses.len(), 1, "bucket does not open a localhost TCP proxy");
        assert_eq!(compiled.spec.env["BACKUPS_ENDPOINT"], "https://acct.r2.cloudflarestorage.com");
        assert_eq!(compiled.spec.env["BACKUPS_BUCKET"], "prod-backups");
        assert_eq!(compiled.spec.env["AWS_ENDPOINT_URL_S3"], "https://acct.r2.cloudflarestorage.com");
        assert_eq!(compiled.spec.env["S3_BUCKET"], "prod-backups");
        assert_eq!(compiled.spec.env["AWS_S3_FORCE_PATH_STYLE"], "true");
        assert_eq!(compiled.derived["BACKUPS_ACCESS_KEY_ID"], Derived::SecretAlias { secret: "R2_KEY".into() });
        assert_eq!(compiled.derived["AWS_SECRET_ACCESS_KEY"], Derived::SecretAlias { secret: "R2_SECRET".into() });

        // Built-in backup pod dumps Postgres and uploads to the 3rd-party S3 bucket.
        let backup = app.backup_pod("p1", 0, "main", "1").unwrap();
        let bc = compile(backup);
        bc.spec.validate().unwrap();
        assert_eq!(bc.spec.image, "docker.io/library/postgres:17");
        assert_eq!(bc.spec.command, vec![pod::DBTOOL_PATH.to_string(), "backup".to_string()]);
        assert!(bc.spec.tools, "the job gets the database tool");
        assert_eq!(bc.derived["FYRTAL_BACKUP_KEY"], Derived::Kept { name: backup_key_name("main") });
        assert_eq!(bc.spec.env["S3_BUCKET"], "prod-backups");
        assert_eq!(bc.derived["AWS_ACCESS_KEY_ID"], Derived::SecretAlias { secret: "R2_KEY".into() });
        assert!(matches!(bc.derived.get("DATABASE_URL"), Some(Derived::PostgresUrl { database, .. }) if database == "main"));

        // Reject external bucket with public: true or missing secrets.
        let bad_pub = yaml.replace("forcePathStyle: true", "forcePathStyle: true\n      public: true");
        assert!(errors(&bad_pub).iter().any(|e| e.contains("platform-managed")));
        // Reject explicit port mapping on a bucket in `uses`.
        let bad_port = yaml.replace("uses: [main, backups]", "uses:\n        main: 5432\n        backups: 9000");
        assert!(errors(&bad_port).iter().any(|e| e.contains("do not take a local port")));
        // Reject backup referencing unknown bucket.
        let bad_bak = yaml.replace("bucket: backups", "bucket: nonexistent");
        assert!(errors(&bad_bak).iter().any(|e| e.contains("not declared in spec.buckets")));
    }

    #[test]
    fn service_restarts_replace_only_targeted_service_not_databases() {
        let yaml = r#"
apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: shop
spec:
  zone: eu-de-1
  databases:
    main:
      engine: postgres
      storage: 10Gi
  services:
    web:
      image: ghcr.io/acme/web:1
      port: 8080
    api:
      image: ghcr.io/acme/api:1
      port: 9000
      uses: [main]
"#;
        let app = Application::parse(yaml).unwrap();
        let before: BTreeMap<String, String> = app
            .pods("proj", 0, &BTreeMap::new())
            .into_iter()
            .map(|p| (p.service, p.id))
            .collect();
        let after: BTreeMap<String, String> = app
            .pods_with_restarts("proj", 0, &BTreeMap::new(), &BTreeMap::from([("api".to_string(), 1)]))
            .into_iter()
            .map(|p| (p.service, p.id))
            .collect();
        assert_eq!(before["main"], after["main"], "database pod must not be replaced by a service restart");
        assert_eq!(before["web"], after["web"], "other services keep their pod IDs");
        assert_ne!(before["api"], after["api"], "restarted service gets a fresh pod ID");
    }

    #[test]
    fn replicas_zero_preserves_wiring_volumes_and_routes() {
        let yaml = r#"
apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: p
spec:
  zone: z
  routes:
    app.example.com:
      /: web
      /api: api
  services:
    web:
      image: ghcr.io/acme/web:1
      port: 8080
      replicas: 0
      env:
        MODE: prod
      uses: [worker]
    api:
      image: ghcr.io/acme/api:1
      port: 9000
      replicas: 1
      uses: [worker]
    worker:
      image: ghcr.io/acme/worker:1
      port: 7000
      replicas: 0
      volume:
        size: 5Gi
        mount: /data
"#;
        let app = Application::parse(yaml).unwrap();
        let pods = app.service_pods("proj", &none());
        // Only `api` gets a running pod; `web` and `worker` are paused at 0.
        assert_eq!(pods.len(), 1);
        assert_eq!(pods[0].service, "api");

        // `api` still keeps its `worker` port and env wiring even while `worker` has 0 replicas.
        let compiled = pods[0].clone().into_pod_spec(
            "fd00::1".parse().unwrap(),
            "fd00::2".parse().unwrap(),
            |e, s| format!("{s}.{e}.p.fyrtal.internal"),
        );
        assert!(compiled.spec.env.contains_key("WORKER_ADDR"));
        assert!(compiled.spec.env.contains_key("WORKER_URL"));
        assert_eq!(compiled.spec.mesh.as_ref().unwrap().uses.len(), 1);
        assert_eq!(compiled.spec.mesh.as_ref().unwrap().uses[0].name, "worker");

        // Compute reservation only charges running `api`; volume reservation keeps paused `worker`'s 5Gi.
        let res = app.reservation();
        assert!((res.cpu - MIN_CPU).abs() < 1e-6);
        assert_eq!(res.memory_mb, MIN_MEMORY_MB);
        assert_eq!(res.volume_mb, 5 * 1024);
        assert_eq!(app.declared_volume_ids("proj"), vec![Application::volume_id("proj", "worker")]);

        // Stateful service still rejects replicas > 1.
        let bad_vol = yaml.replace("replicas: 0\n      volume:", "replicas: 2\n      volume:");
        assert!(errors(&bad_vol).iter().any(|m| m.contains("replicas: 0 or 1")));

        // Shared path-routed hostname fails over ownership from paused `web` to running `api`.
        assert_eq!(app.route_owners(), vec![("app.example.com".to_string(), "api".to_string())]);
        assert!(pods[0].public);

        // Scaling `web` back to 1 restores the exact pod ID and root route ownership.
        let resumed = Application::parse(&yaml.replace("replicas: 0\n      env:", "replicas: 1\n      env:")).unwrap();
        assert_eq!(resumed.route_owners(), vec![("app.example.com".to_string(), "web".to_string())]);
        assert_eq!(resumed.service_pods("proj", &none()).len(), 2);
    }

    #[test]
    fn database_read_replicas_compile_for_postgres_and_redis_and_inject_read_urls() {
        let yaml = r#"
apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: shop
spec:
  zone: fsn1
  databases:
    main:
      engine: postgres
      version: "17"
      storage: 10Gi
      readReplicas: 2
    cache:
      engine: redis
      storage: 2Gi
      readReplicas: 1
  services:
    api:
      image: ghcr.io/acme/api:1
      port: 8080
      uses: [main, cache]
    analytics:
      image: ghcr.io/acme/analytics:1
      uses: [main-read]
"#;
        let app = Application::parse(yaml).unwrap();
        let db_pods = app.database_pods("s", "v");
        // main (1 primary + 2 replicas) + cache (1 primary + 1 replica) = 5 database pods.
        assert_eq!(db_pods.len(), 5);

        let pg_primary = db_pods.iter().find(|p| p.service == "main").unwrap();
        assert!(pg_primary.command.iter().any(|a| a == "wal_level=replica"));
        assert!(pg_primary.command.iter().any(|a| a == "max_wal_senders=24"));
        assert!(pg_primary.files.iter().any(|f| f.path == PG_HBA_PATH));
        assert_eq!(pg_primary.replicas, 3);
        assert_eq!(pg_primary.spread_group.as_deref(), Some("main"));

        // Scaling readReplicas 1 -> 2 must keep the primary pod ID stable (zero primary restart).
        let one_rep = Application::parse(&yaml.replace("readReplicas: 2", "readReplicas: 1")).unwrap();
        let pg_primary_1 = one_rep.database_pods("s", "v").into_iter().find(|p| p.service == "main").unwrap();
        assert_eq!(pg_primary.id, pg_primary_1.id);

        let pg_replicas: Vec<&PodTemplate> = db_pods.iter().filter(|p| p.service == "main-read").collect();
        assert_eq!(pg_replicas.len(), 2);
        assert_ne!(pg_replicas[0].id, pg_replicas[1].id);
        for (i, r) in pg_replicas.iter().enumerate() {
            assert_eq!(r.index, i as u32);
            assert_eq!(r.spread_group.as_deref(), Some("main"));
            assert_eq!(r.uses, vec![("main".to_string(), Some(Engine::Postgres), pod::LOCAL_PORT_FIRST)]);
            assert_eq!(r.volume.as_ref().unwrap().name, format!("main-read-{i}"));
            assert!(r.command.join(" ").contains("pg_basebackup -R -X stream"));
            assert!(r.health.as_ref().unwrap().command.join(" ").contains("pg_is_in_recovery"));
        }

        let redis_replica = db_pods.iter().find(|p| p.service == "cache-read").unwrap();
        assert!(redis_replica.command.join(" ").contains("--replicaof 127.0.0.1 10000 --replica-read-only yes"));
        assert_eq!(redis_replica.spread_group.as_deref(), Some("cache"));

        // `api` uses `[main, cache]` -> gets BOTH primary URLs and automatic read URLs!
        let svc_pods = app.service_pods("s", &none());
        let api = svc_pods.iter().find(|p| p.service == "api").unwrap().clone().into_pod_spec(
            "fd00::1".parse().unwrap(),
            "fd00::2".parse().unwrap(),
            |e, s| format!("{s}.{e}.p.fyrtal.internal"),
        );
        assert!(matches!(api.derived.get("DATABASE_URL"), Some(Derived::PostgresUrl { database, .. }) if database == "main"));
        assert!(matches!(api.derived.get("DATABASE_READ_URL"), Some(Derived::PostgresUrl { database, .. }) if database == "main"));
        assert!(matches!(api.derived.get("MAIN_READ_URL"), Some(Derived::PostgresUrl { database, .. }) if database == "main"));
        assert!(matches!(api.derived.get("REDIS_URL"), Some(Derived::RedisUrl { database, .. }) if database == "cache"));
        assert!(matches!(api.derived.get("REDIS_READ_URL"), Some(Derived::RedisUrl { database, .. }) if database == "cache"));
        assert!(matches!(api.derived.get("CACHE_READ_URL"), Some(Derived::RedisUrl { database, .. }) if database == "cache"));
        assert_ne!(api.spec.env["MAIN_ADDR"], api.spec.env["MAIN_READ_ADDR"]);

        // `analytics` uses `[main-read]` -> read-only access, NO primary DATABASE_URL!
        let analytics = svc_pods.iter().find(|p| p.service == "analytics").unwrap().clone().into_pod_spec(
            "fd00::3".parse().unwrap(),
            "fd00::4".parse().unwrap(),
            |e, s| format!("{s}.{e}.p.fyrtal.internal"),
        );
        assert!(!analytics.derived.contains_key("DATABASE_URL"));
        assert!(matches!(analytics.derived.get("DATABASE_READ_URL"), Some(Derived::PostgresUrl { database, .. }) if database == "main"));
        assert!(matches!(analytics.derived.get("MAIN_READ_URL"), Some(Derived::PostgresUrl { database, .. }) if database == "main"));
        assert_eq!(analytics.spec.mesh.as_ref().unwrap().uses.len(), 1);
        assert_eq!(analytics.spec.mesh.as_ref().unwrap().uses[0].name, "main-read");

        // Reservation & declared volumes include primary + all read replicas.
        let res = app.reservation();
        // 3x main (10Gi) + 2x cache (2Gi) = 34Gi volume.
        assert_eq!(res.volume_mb, 34 * 1024);
        assert_eq!(app.declared_volume_ids("v").len(), 5);

        // Reject > 10 read replicas and reject a service colliding with `main-read`.
        assert!(errors(&yaml.replace("readReplicas: 2", "readReplicas: 11")).iter().any(|m| m.contains("readReplicas")));
        let clash = yaml.replace("analytics:", "main-read:");
        assert!(errors(&clash).iter().any(|m| m.contains("reserved for read replicas")));
    }

    #[test]
    fn postgres_auto_tunes_from_resources_and_accepts_config_overrides() {
        let yaml = r#"
apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: tuned
spec:
  zone: eu-de-1
  databases:
    main:
      engine: postgres
      storage: 20Gi
      resources:
        cpu: 4
        memory: 4Gi
      config:
        max_connections: "300"
        log_min_duration_statement: "250ms"
"#;
        let app = Application::parse(yaml).unwrap();
        let pod = &app.database_pods("s", "v")[0];
        assert_eq!(pod.command[0], "postgres");
        assert!(pod.command.contains(&"shared_buffers=1024MB".to_string()));
        assert!(pod.command.contains(&"effective_cache_size=2867MB".to_string()));
        assert!(pod.command.contains(&"shared_preload_libraries=pg_stat_statements".to_string()));
        assert!(pod.command.contains(&"max_connections=300".to_string()));
        assert!(pod.command.contains(&"log_min_duration_statement=250ms".to_string()));

        // Reserved internal keys and shell injection attempts are refused.
        assert!(errors(&yaml.replace("max_connections: \"300\"", "data_directory: \"/tmp\"")).iter().any(|e| e.contains("managed by Fyrtal")));
        assert!(errors(&yaml.replace("max_connections: \"300\"", "work_mem: \"16MB; rm -rf /\"")).iter().any(|e| e.contains("invalid value")));
    }

    #[test]
    fn curated_extensions_select_vetted_images_and_mount_init_sql() {
        let vec_yaml = r#"
apiVersion: fyrtal/v1alpha1
kind: Application
metadata: { name: ai }
spec:
  zone: eu-de-1
  databases:
    main:
      engine: postgres
      version: "17"
      storage: 10Gi
      extensions: [pgvector, pg_trgm]
"#;
        let vec_app = Application::parse(vec_yaml).unwrap();
        let pod = &vec_app.database_pods("s", "v")[0];
        assert_eq!(pod.image, "docker.io/pgvector/pgvector:pg17");
        let init = pod.files.iter().find(|f| f.path == "/docker-entrypoint-initdb.d/99-fyrtal-extensions.sql").unwrap();
        let sql = init.content.as_deref().unwrap();
        assert!(sql.contains("CREATE EXTENSION IF NOT EXISTS \"vector\";"), "{sql}");
        assert!(sql.contains("CREATE EXTENSION IF NOT EXISTS \"pg_trgm\";"), "{sql}");

        let gis_app = Application::parse(&vec_yaml.replace("[pgvector, pg_trgm]", "[postgis]")).unwrap();
        assert_eq!(gis_app.database_pods("s", "v")[0].image, "docker.io/postgis/postgis:17-3.5");

        // Combining pgvector + postgis without an explicit image is refused, and accepted with `image:`.
        let both_err = errors(&vec_yaml.replace("[pgvector, pg_trgm]", "[pgvector, postgis]"));
        assert!(both_err.iter().any(|e| e.contains("explicit databases.<name>.image")), "{both_err:?}");
        let custom = Application::parse(
            &vec_yaml
                .replace("[pgvector, pg_trgm]", "[pgvector, postgis]")
                .replace("version: \"17\"", "version: \"17\"\n      image: ghcr.io/acme/pg-gis-vec:17"),
        )
        .unwrap();
        assert_eq!(custom.database_pods("s", "v")[0].image, "ghcr.io/acme/pg-gis-vec:17");

        // Redis rejects extensions.
        assert!(errors(&vec_yaml.replace("engine: postgres", "engine: redis")).iter().any(|e| e.contains("PostgreSQL")));
    }

    #[test]
    fn pgbouncer_pooler_routes_services_through_pooler_and_jobs_direct() {
        let yaml = r#"
apiVersion: fyrtal/v1alpha1
kind: Application
metadata: { name: app }
spec:
  zone: eu-de-1
  services:
    api:
      image: ghcr.io/acme/api:1
      uses: [main]
  jobs:
    migrate:
      image: ghcr.io/acme/api:1
      command: [migrate]
      run: beforeDeploy
      uses: [main]
  databases:
    main:
      engine: postgres
      version: "17"
      storage: 10Gi
      pooler: transaction
"#;
        let app = Application::parse(yaml).unwrap();
        let db_pods = app.database_pods("s", "v");
        assert_eq!(db_pods.len(), 2);
        let pooler = db_pods.iter().find(|p| p.service == "main-pooler").unwrap();
        assert_eq!(pooler.image, POOLER_IMAGE);
        assert_eq!(pooler.port, Some(POOLER_PORT));
        assert!(pooler.volume.is_none());
        assert!(pooler.command[2].contains("pool_mode = transaction"));
        assert!(pooler.command[2].contains("max_client_conn = 500"));

        // Service `api`: DATABASE_URL points to main-pooler (port 10000), DATABASE_DIRECT_URL points to main (port 10001).
        let svc = app.service_pods("s", &none())[0].clone().into_pod_spec(
            "fd00::1".parse().unwrap(),
            "fd00::2".parse().unwrap(),
            |e, s| format!("{s}.{e}.p.fyrtal.internal"),
        );
        let mesh_uses = &svc.spec.mesh.as_ref().unwrap().uses;
        let pool_port = mesh_uses.iter().find(|u| u.name == "main-pooler").unwrap().local_port;
        let direct_port = mesh_uses.iter().find(|u| u.name == "main").unwrap().local_port;
        assert_ne!(pool_port, direct_port);
        assert_eq!(
            svc.derived.get("DATABASE_URL"),
            Some(&Derived::PostgresUrl { database: "main".into(), address: format!("localhost:{pool_port}") })
        );
        assert_eq!(
            svc.derived.get("DATABASE_DIRECT_URL"),
            Some(&Derived::PostgresUrl { database: "main".into(), address: format!("localhost:{direct_port}") })
        );
        assert_eq!(
            svc.derived.get("MAIN_POOLED_URL"),
            Some(&Derived::PostgresUrl { database: "main".into(), address: format!("localhost:{pool_port}") })
        );

        // Migration job `migrate`: DATABASE_URL points DIRECTLY to `main` (bypasses transaction pooling).
        let job = app.job_pod("p", 0, "migrate", "1").unwrap().into_pod_spec(
            "fd00::3".parse().unwrap(),
            "fd00::4".parse().unwrap(),
            |e, s| format!("{s}.{e}.p.fyrtal.internal"),
        );
        let job_uses = &job.spec.mesh.as_ref().unwrap().uses;
        assert!(job_uses.iter().all(|u| u.name != "main-pooler"));
        assert_eq!(
            job.derived.get("DATABASE_URL"),
            Some(&Derived::PostgresUrl { database: "main".into(), address: format!("localhost:{}", job_uses[0].local_port) })
        );

        // Structured pooler form with multiple replicas updates reservation & pod count.
        let ha_pooler = Application::parse(
            &yaml.replace("pooler: transaction", "pooler: { mode: session, maxClientConn: 1000, defaultPoolSize: 30, replicas: 2 }"),
        )
        .unwrap();
        assert_eq!(ha_pooler.database_pods("s", "v").iter().filter(|p| p.service == "main-pooler").count(), 2);
        assert!(ha_pooler.reservation().memory_mb > app.reservation().memory_mb);

        // Rejects pooler on Redis and rejects colliding service name `main-pooler`.
        assert!(errors(&yaml.replace("engine: postgres", "engine: redis")).iter().any(|e| e.contains("pooler is for PostgreSQL")));
        assert!(errors(&yaml.replace("api:", "main-pooler:")).iter().any(|e| e.contains("reserved for the connection pooler")));
    }

    #[test]
    fn functions_parse_validate_and_compile() {
        let yaml = r#"
apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: shop
spec:
  zone: eu-de-1
  secrets: [STRIPE_SECRET, R2_KEY, R2_SECRET]
  routes:
    shop.example.com:
      /: web
      /hooks: webhooks
  buckets:
    uploads:
      endpoint: https://acct.r2.cloudflarestorage.com
      bucket: shop-uploads
      accessKeySecret: R2_KEY
      secretKeySecret: R2_SECRET
  services:
    web:
      image: ghcr.io/acme/web:1.0
      port: 3000
      uses: [webhooks]
    api:
      image: ghcr.io/acme/api:1.0
      port: 8080
  functions:
    webhooks:
      image: ghcr.io/acme/webhooks:1.2
      uses: [api, uploads]
      egress:
        - "https://api.stripe.com"
      env:
        MODE: "live"
      maxMemory: 64Mi
      timeoutMs: 3000
      maxConcurrency: 32
"#;
        let app = Application::parse(yaml).expect("valid function spec");
        assert_eq!(app.spec.functions.len(), 1);
        // Functions reserve 0 vCPU / 0 MiB idle.
        assert_eq!(app.reservation().memory_mb, 256);

        let compiled = app.compile_functions("proj-salt", &BTreeMap::new(), |e, s| {
            format!("{s}.{e}.p.fyrtal.internal")
        });
        assert_eq!(compiled.len(), 1);
        let f = &compiled[0];
        assert!(f.spec.id.starts_with("fn-webhooks-"));
        assert_eq!(f.spec.max_memory_mb, 64);
        assert_eq!(f.spec.timeout_ms, 3000);
        assert_eq!(f.spec.uses.len(), 1);
        assert_eq!(f.spec.uses[0].name, "api");
        assert_eq!(f.spec.env.get("API_URL").map(String::as_str), Some("http://localhost:10000"));
        assert_eq!(
            f.spec.env.get("AWS_ENDPOINT_URL_S3").map(String::as_str),
            Some("https://acct.r2.cloudflarestorage.com")
        );
        assert!(f.derived.contains_key("AWS_ACCESS_KEY_ID"));

        // Function-only spec is valid and reserves zero CPU/RAM.
        let fn_only = r#"
apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: hooks
spec:
  zone: eu-de-1
  functions:
    ping:
      image: ghcr.io/acme/ping:1.0
      public: true
"#;
        let app2 = Application::parse(fn_only).expect("function-only spec valid");
        assert_eq!(app2.reservation().cpu, 0.0);
        assert_eq!(app2.reservation().memory_mb, 0);

        // Direct database bindings + cron schedules validate and compile cleanly.
        let with_db_and_cron = r#"
apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: hooks
spec:
  zone: eu-de-1
  databases:
    main:
      engine: postgres
      storage: 10Gi
    cache:
      engine: redis
      storage: 2Gi
  functions:
    sync:
      image: ghcr.io/acme/sync:1.0
      uses: [main, cache]
      schedule: "*/5 * * * *"
"#;
        let app3 = Application::parse(with_db_and_cron).expect("function with DB uses + schedule valid");
        let compiled3 = app3.compile_functions("salt", &BTreeMap::new(), |e, s| format!("{s}.{e}.p.fyrtal.internal"));
        assert_eq!(compiled3.len(), 1);
        assert_eq!(compiled3[0].spec.databases.len(), 2);
        assert_eq!(compiled3[0].spec.databases[0].engine, "postgres");
        assert_eq!(compiled3[0].spec.databases[1].engine, "redis");
        assert_eq!(compiled3[0].spec.schedule.as_deref(), Some("*/5 * * * *"));
        assert!(compiled3[0].derived.contains_key("FYRTAL_DB_PASSWORD_MAIN"));
        assert!(compiled3[0].derived.contains_key("FYRTAL_DB_PASSWORD_CACHE"));

        // Validation catches bad egress, memory out of range, and invalid cron schedule.
        assert!(errors(&yaml.replace("https://api.stripe.com", "https://127.0.0.1")).iter().any(|e| e.contains("egress")));
        assert!(errors(&yaml.replace("https://api.stripe.com", "https://*.stripe.com")).iter().any(|e| e.contains("egress")));
        assert!(errors(&yaml.replace("ghcr.io/acme/webhooks:1.2", "file:///etc/passwd")).iter().any(|e| e.contains("image")));
        assert!(errors(&yaml.replace("64Mi", "512Mi")).iter().any(|e| e.contains("maxMemory")));
        assert!(errors(&yaml.replace("timeoutMs: 3000", "timeoutMs: 99999")).iter().any(|e| e.contains("timeoutMs")));
        assert!(errors(&with_db_and_cron.replace("*/5 * * * *", "not-a-cron")).iter().any(|e| e.contains("schedule")));
    }
}
