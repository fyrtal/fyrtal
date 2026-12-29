//! fyrtal-control: standalone self-hosted control plane + Console UI.
//!
//! Ships the pure orchestrator, scheduler, rollout engine, mTLS agent API,
//! secrets/volumes/jobs/logs/metrics/terminal, API token management, RBAC,
//! webhooks, and embedded Console UI — without multi-tenant signup, billing,
//! Mollie payments, EU VAT, SMTP mail, or support tickets (see `fyrtal-cloud`
//! for the full commercial hosting edition).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;
use fyrtal_core::hooks::{Capabilities, NoopCloudHooks, NoopMailer};
use fyrtal_core::{acme_dns, agent_api, api, console, cost, db, gitops, leader, notify, outbound, public, requests, rollout, schedule, scheduler, standalone_oidc, tls};
use sqlx::postgres::PgPoolOptions;
use tokio::sync::Notify;

#[derive(Parser)]
#[command(name = "fyrtal-control", version, about)]
struct Cli {
    /// Address of the API for people and tools
    #[arg(long, env = "FYRTAL_LISTEN", default_value = "0.0.0.0:7000")]
    listen: SocketAddr,
    /// Address of the API for agents, always TLS
    #[arg(long, env = "FYRTAL_AGENT_LISTEN", default_value = "0.0.0.0:7001")]
    agent_listen: SocketAddr,
    /// Names and addresses under which agents reach this control plane, comma separated.
    #[arg(long, env = "FYRTAL_AGENT_NAMES", value_delimiter = ',', required = true)]
    agent_names: Vec<String>,
    /// PostgreSQL connection string
    #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
    database_url: String,
    /// Shared secret an agent presents to register its host
    #[arg(long, env = "FYRTAL_ENROLL_TOKEN", hide_env_values = true)]
    enroll_token: String,
    /// Installed as the first owner token when the database has no user tokens
    #[arg(long, env = "FYRTAL_BOOTSTRAP_TOKEN", hide_env_values = true)]
    bootstrap_token: Option<String>,
    /// Seals private keys in the database: 32 bytes as 64 hexadecimal characters.
    #[arg(long, env = "FYRTAL_MASTER_KEY", hide_env_values = true)]
    master_key: String,
    /// vCPU sold per hardware thread
    #[arg(long, env = "FYRTAL_CPU_OVERCOMMIT", default_value_t = 2.0)]
    cpu_overcommit: f64,
    /// Connections to the database kept open at most.
    #[arg(long, env = "FYRTAL_DATABASE_CONNECTIONS", default_value_t = 20)]
    database_connections: u32,
    /// Domain under which public services get default hostnames.
    #[arg(long, env = "FYRTAL_APPS_DOMAIN")]
    apps_domain: Option<String>,
    /// ACME directory URL for public TLS certificates (e.g. Let's Encrypt).
    #[arg(long, env = "FYRTAL_ACME_DIRECTORY")]
    acme_directory: Option<String>,
    /// Optional contact email for ACME registration.
    #[arg(long, env = "FYRTAL_ACME_CONTACT")]
    acme_contact: Option<String>,
    /// Optional PEM root CA trusted when talking to the ACME server (development/staging).
    #[arg(long, env = "FYRTAL_ACME_ROOT")]
    acme_root: Option<PathBuf>,
    /// Delegated DNS zone for ACME DNS-01 challenges.
    #[arg(long, env = "FYRTAL_ACME_DNS_ZONE")]
    acme_dns_zone: Option<String>,
    /// Listen address for the built-in ACME DNS-01 responder (UDP + TCP).
    #[arg(long, env = "FYRTAL_ACME_DNS_LISTEN", default_value = "0.0.0.0:5353")]
    acme_dns_listen: SocketAddr,
    /// Optional DNS resolver override for verifying `_acme-challenge` CNAME delegation.
    #[arg(long, env = "FYRTAL_ACME_DNS_RESOLVER")]
    acme_dns_resolver: Option<SocketAddr>,
    /// Public HTTPS S3 endpoint for platform-managed buckets (e.g. Garage / MinIO).
    #[arg(long, env = "FYRTAL_S3_ENDPOINT")]
    s3_endpoint: Option<String>,
    /// Region name for platform-managed buckets.
    #[arg(long, env = "FYRTAL_S3_REGION", default_value = "fyrtal")]
    s3_region: String,
    /// Public hostname of the edge nodes, shown in custom-domain DNS instructions.
    #[arg(long, env = "FYRTAL_EDGE_HOSTNAME")]
    edge_hostname: Option<String>,
    /// How often to automatically rotate the edge signing key in seconds (0 disables).
    #[arg(long, env = "FYRTAL_EDGE_KEY_ROTATE_SECS", default_value_t = 86_400)]
    edge_key_rotate_secs: u64,
    /// Directory holding pre-built `fyrtal` CLI binaries to serve at `/cli/{file}`.
    #[arg(long, env = "FYRTAL_CLI_DIR")]
    cli_dir: Option<PathBuf>,
    /// Public hostname of the console when served over HTTPS directly.
    #[arg(long, env = "FYRTAL_CONSOLE_HOSTNAME")]
    console_hostname: Option<String>,
    /// Base URL of the console for links in webhook alerts.
    #[arg(long, env = "FYRTAL_CONSOLE_URL")]
    console_url: Option<String>,
    /// Address of the HTTPS console listener (used when `--console-hostname` is set).
    #[arg(long, env = "FYRTAL_CONSOLE_LISTEN", default_value = "0.0.0.0:443")]
    console_listen: SocketAddr,
    /// Address of the HTTP console listener (ACME challenges + HTTPS redirect).
    #[arg(long, env = "FYRTAL_CONSOLE_HTTP_LISTEN", default_value = "0.0.0.0:80")]
    console_http_listen: SocketAddr,
    /// Seconds to wait for a rollout step before failing it.
    #[arg(long, env = "FYRTAL_ROLLOUT_TIMEOUT", default_value_t = 300)]
    rollout_timeout: u64,
    /// Allow alert webhooks, GitOps fetches, and OIDC to hit plain HTTP / private addresses (development only).
    #[arg(long, env = "FYRTAL_OUTBOUND_ALLOW_PRIVATE")]
    outbound_allow_private: bool,
    /// OpenID Connect issuer URL for standalone SSO login (e.g. https://accounts.google.com or Okta/Keycloak issuer).
    #[arg(long, env = "FYRTAL_OIDC_ISSUER")]
    oidc_issuer: Option<String>,
    /// OpenID Connect client ID for standalone SSO login.
    #[arg(long, env = "FYRTAL_OIDC_CLIENT_ID")]
    oidc_client_id: Option<String>,
    /// OpenID Connect client secret for standalone SSO login.
    #[arg(long, env = "FYRTAL_OIDC_CLIENT_SECRET", hide_env_values = true)]
    oidc_client_secret: Option<String>,
    /// Comma-separated email domains allowed to sign in via standalone OIDC (empty = allow any verified user from the IdP).
    #[arg(long, env = "FYRTAL_OIDC_ALLOWED_DOMAINS", value_delimiter = ',')]
    oidc_allowed_domains: Vec<String>,
    /// Default role granted to standalone OIDC users (`owner`, `developer`, or `viewer`).
    #[arg(long, env = "FYRTAL_OIDC_ROLE", default_value = "developer")]
    oidc_role: String,
    /// Comma-separated email addresses automatically granted the `owner` role on standalone OIDC login.
    #[arg(long, env = "FYRTAL_OIDC_ADMIN_EMAILS", value_delimiter = ',')]
    oidc_admin_emails: Vec<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    fyrtal_pki::tls::install_public_default_provider();
    let cli = Cli::parse();
    if cli.enroll_token.len() < 16 {
        anyhow::bail!("the enrollment token must be at least 16 characters");
    }
    if cli.bootstrap_token.as_deref().is_some_and(|t| t.len() < 16) {
        anyhow::bail!("the bootstrap token must be at least 16 characters");
    }

    let master = fyrtal_seal::Key::from_hex(&cli.master_key)?;
    let pool = PgPoolOptions::new()
        .max_connections(cli.database_connections.max(2))
        .connect(&cli.database_url)
        .await
        .context("connecting to the database")?;
    db::migrate(&pool).await.context("creating the schema")?;
    db::bootstrap(&pool, cli.bootstrap_token.as_deref()).await?;
    let platform = Arc::new(db::platform_ca(&pool, &master).await.context("loading the platform CA")?);

    let acme = match &cli.acme_directory {
        Some(directory) => {
            let root = match &cli.acme_root {
                Some(path) => Some(std::fs::read(path).with_context(|| format!("reading {}", path.display()))?),
                None => None,
            };
            Some(Arc::new(public::Acme {
                client: fyrtal_acme::Client::new(directory, root.as_deref()).context("preparing the ACME client")?,
                directory: directory.clone(),
                contact: cli.acme_contact.clone(),
            }))
        }
        None => None,
    };

    let edge_keys = Arc::new(std::sync::RwLock::new(
        db::edge_keys(&pool, &master).await.context("loading the edges' signing key")?,
    ));
    if cli.outbound_allow_private {
        eprintln!("fyrtal-control: hooks may be plain HTTP and in private networks; this is for development only");
        outbound::allow_private_for_development();
    }

    let mail: Arc<dyn fyrtal_core::hooks::MailSender> =
        Arc::new(NoopMailer::new(cli.console_url.as_deref(), cli.console_hostname.as_deref()));

    let oidc_cfg = match (
        cli.oidc_issuer.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        cli.oidc_client_id.as_deref().map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(issuer), Some(client_id)) => {
            outbound::check_url(issuer).map_err(|e| anyhow::anyhow!("FYRTAL_OIDC_ISSUER: {e}"))?;
            let console_url = match (cli.console_url.as_deref(), cli.console_hostname.as_deref()) {
                (Some(u), _) if !u.trim().is_empty() => u.trim().trim_end_matches('/').to_string(),
                (_, Some(h)) if !h.trim().is_empty() => format!("https://{}", h.trim()),
                _ => anyhow::bail!("standalone OIDC login requires --console-url or --console-hostname for the callback redirect URI"),
            };
            let role = cli.oidc_role.trim().to_ascii_lowercase();
            if !matches!(role.as_str(), "owner" | "developer" | "viewer") {
                anyhow::bail!("FYRTAL_OIDC_ROLE must be owner, developer, or viewer");
            }
            Some(Arc::new(standalone_oidc::StandaloneOidc {
                issuer: issuer.trim_end_matches('/').to_string(),
                client_id: client_id.to_string(),
                client_secret: cli.oidc_client_secret.clone().unwrap_or_default(),
                console_url,
                allowed_domains: cli
                    .oidc_allowed_domains
                    .iter()
                    .map(|d| d.trim().to_ascii_lowercase())
                    .filter(|d| !d.is_empty())
                    .collect(),
                default_role: role,
                admin_emails: cli
                    .oidc_admin_emails
                    .iter()
                    .map(|e| e.trim().to_ascii_lowercase())
                    .filter(|e| !e.is_empty())
                    .collect(),
            }))
        }
        (None, None) => None,
        _ => anyhow::bail!("FYRTAL_OIDC_ISSUER and FYRTAL_OIDC_CLIENT_ID must be set together"),
    };
    let has_oidc = oidc_cfg.is_some();

    let state = api::AppState {
        pool,
        policy: schedule::Policy {
            cpu_overcommit: cli.cpu_overcommit,
        },
        enroll_token: Arc::from(cli.enroll_token),
        master: Arc::new(master),
        platform: platform.clone(),
        requests: Arc::new(requests::Requests::default()),
        prices: cost::PROPOSED,
        changed: Arc::new(Notify::new()),
        rollout: Arc::new(Notify::new()),
        rollout_timeout: std::time::Duration::from_secs(cli.rollout_timeout.max(1)),
        certificates: Arc::new(Notify::new()),
        apps_domain: cli.apps_domain.map(Arc::from),
        acme,
        acme_dns_zone: cli.acme_dns_zone.as_deref().map(|z| Arc::from(z.trim().trim_end_matches('.').to_ascii_lowercase())),
        acme_dns_resolver: cli.acme_dns_resolver,
        s3_endpoint: cli.s3_endpoint.map(|s| Arc::from(s.trim_end_matches('/'))),
        s3_region: Arc::from(cli.s3_region),
        edge_hostname: cli.edge_hostname.map(Arc::from),
        cli_dir: cli.cli_dir.map(Arc::from),
        edge_keys,
        console_hostname: cli.console_hostname.map(Arc::from),
        console_tls: Default::default(),
        console_attempt: Default::default(),
        live: Default::default(),
        terminals: Default::default(),
        proxies: Default::default(),
        capabilities: Capabilities::standalone_with_oidc(has_oidc),
        hooks: Arc::new(NoopCloudHooks),
        mail,
        standalone_oidc: oidc_cfg,
    };

    notify::init(state.mail.clone());
    let ha_leader = leader::Leader::start(state.pool.clone());
    {
        let st = state.clone();
        tokio::spawn(leader::run_as_leader(ha_leader.clone(), "rollout", move || rollout::run(st.clone())));
    }
    {
        let st = state.clone();
        tokio::spawn(leader::run_as_leader(ha_leader.clone(), "public-certs", move || public::run(st.clone())));
    }
    {
        let st = state.clone();
        tokio::spawn(leader::run_as_leader(ha_leader.clone(), "scheduler", move || scheduler::run(st.clone())));
    }
    {
        let st = state.clone();
        tokio::spawn(leader::run_as_leader(ha_leader.clone(), "notify", move || notify::run(st.clone())));
    }
    {
        let st = state.clone();
        tokio::spawn(leader::run_as_leader(ha_leader.clone(), "gitops", move || gitops::run(st.clone())));
    }
    {
        let st = state.clone();
        tokio::spawn(leader::run_as_leader(ha_leader.clone(), "watch", move || fyrtal_core::watch::run(st.clone())));
    }
    if cli.edge_key_rotate_secs > 0 {
        let st = state.clone();
        let every = std::time::Duration::from_secs(cli.edge_key_rotate_secs);
        tokio::spawn(leader::run_as_leader(ha_leader.clone(), "edge-key-rotator", move || {
            public::run_edge_key_rotator(st.clone(), every)
        }));
    }

    if let Some(zone) = state.acme_dns_zone.as_deref() {
        let udp = tokio::net::UdpSocket::bind(cli.acme_dns_listen)
            .await
            .with_context(|| format!("listening for ACME DNS-01 (UDP) on {}", cli.acme_dns_listen))?;
        let tcp = tokio::net::TcpListener::bind(cli.acme_dns_listen)
            .await
            .with_context(|| format!("listening for ACME DNS-01 (TCP) on {}", cli.acme_dns_listen))?;
        eprintln!("fyrtal-control: ACME DNS-01 responder for {zone} on {}", cli.acme_dns_listen);
        tokio::spawn(acme_dns::serve(udp, tcp, state.pool.clone(), zone.to_string()));
    }
    if state.console_hostname.is_some() {
        let _ = console::sync_stored(&state, &mut None).await;
        tokio::spawn(console::watch_stored(state.clone()));
        let tls = tokio::net::TcpListener::bind(cli.console_listen)
            .await
            .with_context(|| format!("listening on {}", cli.console_listen))?;
        let http = tokio::net::TcpListener::bind(cli.console_http_listen)
            .await
            .with_context(|| format!("listening on {}", cli.console_http_listen))?;
        eprintln!("fyrtal-control: console over HTTPS on {}", cli.console_listen);
        tokio::spawn(console::serve(tls, api::router(state.clone()), state.console_tls.clone()));
        let router = console::http_router(state.clone());
        tokio::spawn(async move {
            let _ = axum::serve(http, router).await;
        });
    }

    let listener = tokio::net::TcpListener::bind(cli.listen)
        .await
        .with_context(|| format!("listening on {}", cli.listen))?;
    let agent_listener = tokio::net::TcpListener::bind(cli.agent_listen)
        .await
        .with_context(|| format!("listening on {}", cli.agent_listen))?;
    eprintln!("fyrtal-control (standalone): API on {}, agents on {} (TLS)", cli.listen, cli.agent_listen);

    let users = axum::serve(listener, api::router(state.clone())).with_graceful_shutdown(shutdown_signal());
    let agents = tls::serve(agent_listener, agent_api::router(state), platform, cli.agent_names);
    tokio::select! {
        result = users => result?,
        result = agents => result?,
    }
    Ok(())
}

async fn shutdown_signal() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("installing the SIGTERM handler");
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    eprintln!("fyrtal-control: shutting down");
}
