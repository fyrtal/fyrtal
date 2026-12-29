//! fyrtal-cloud: the hosted commercial Fyrtal cloud platform.
//!
//! Embeds [`fyrtal_core`] (the standalone orchestrator + Console UI) and mounts
//! multi-tenant accounts/signup, billing, Mollie payments, EU VAT/VIES,
//! OAuth SSO/OIDC, SMTP transactional mail, and support tickets.

mod accounts;
mod billing;
mod mail;
mod oidc;
mod payments;
mod sso;
mod state;
mod support;
mod tax;
mod totp;

pub use fyrtal_core::{
    acme_dns, agent_api, console, cost, db, db_ha, db_tools, deploy, gitops, hosts, jobs, leader, live, notify, outbound, prom,
    proxy, public, rbac, registries, requests, rollout, schedule, scheduler, secrets_api, terminal, tls, tokens_api, ui,
};

pub mod api {
    pub use crate::state::CloudState as AppState;
    pub use fyrtal_core::api::{
        authenticate, bearer, operator, same, user, within_project, Actor, ApiError, ApiResult, CONSOLE_HEADER, OWNER,
        PROJECT_TOKEN_PREFIX, READ, SESSION_COOKIE, WRITE,
    };
}

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::Router;
use clap::Parser;
use fyrtal_core::hooks::Capabilities;
use sqlx::postgres::PgPoolOptions;
use tokio::sync::Notify;

#[derive(Parser)]
#[command(name = "fyrtal-cloud", version, about)]
struct Cli {
    /// Address of the API for people and tools
    #[arg(long, env = "FYRTAL_LISTEN", default_value = "0.0.0.0:7000")]
    listen: SocketAddr,
    /// Address of the API for agents, always TLS
    #[arg(long, env = "FYRTAL_AGENT_LISTEN", default_value = "0.0.0.0:7001")]
    agent_listen: SocketAddr,
    /// Names and addresses under which agents reach this control plane, comma separated.
    /// They go into the certificate the agent listener presents.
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
    /// Keep it outside the database and its backups.
    #[arg(long, env = "FYRTAL_MASTER_KEY", hide_env_values = true)]
    master_key: String,
    /// vCPU sold per hardware thread
    #[arg(long, env = "FYRTAL_CPU_OVERCOMMIT", default_value_t = 2.0)]
    cpu_overcommit: f64,
    /// Connections to the database kept open at most. Every host's report
    /// uses one for a moment, so this should grow with the number of hosts.
    #[arg(long, env = "FYRTAL_DATABASE_CONNECTIONS", default_value_t = 20)]
    database_connections: u32,

    /// Issue invoices and make deploys depend on billing being in order.
    /// What projects reserve is recorded either way.
    #[arg(long, env = "FYRTAL_BILLING")]
    billing: bool,

    /// Who invoices are from, as printed on them: name, address, tax number
    /// and how to pay. Line breaks are kept.
    #[arg(long, env = "FYRTAL_INVOICE_FROM", default_value = "")]
    invoice_from: String,

    /// The EU member state the seller is registered in, as two letters such as
    /// BG. With it, invoices carry value added tax; without it every amount is net.
    #[arg(long, env = "FYRTAL_SELLER_COUNTRY", requires = "vat_rate")]
    seller_country: Option<String>,

    /// The seller's standard rate of value added tax, in percent.
    #[arg(long, env = "FYRTAL_VAT_RATE")]
    vat_rate: Option<f64>,

    /// Where VAT numbers are checked: the EU's VIES service.
    #[arg(long, env = "FYRTAL_VIES_URL", default_value = "https://ec.europa.eu/taxation_customs/vies/rest-api/check-vat-number")]
    vies_url: String,

    /// The API key of the installation's Mollie account. With it, customers can
    /// add a card, invoices are charged to it, and an open invoice can be paid online.
    #[arg(long, env = "FYRTAL_MOLLIE_KEY", hide_env_values = true)]
    mollie_key: Option<String>,

    /// Where Mollie's API is. Only tests set this.
    #[arg(long, env = "FYRTAL_MOLLIE_URL", hide = true)]
    mollie_url: Option<String>,

    /// Credit a new organization starts with, in the installation's currency.
    #[arg(long, env = "FYRTAL_NEW_ORG_CREDIT", default_value_t = 0.0)]
    new_org_credit: f64,

    /// Who may sign up: "open" lets anyone create an account and an
    /// organization; "invite" takes new people by invitation only.
    #[arg(long, env = "FYRTAL_SIGNUP", default_value = "invite")]
    signup: accounts::Signup,

    /// A directory holding the command line for pipelines to download, as
    /// `fyrtal-<os>-<arch>`. Without it the installation hands none out.
    #[arg(long, env = "FYRTAL_CLI_DIR")]
    cli_dir: Option<std::path::PathBuf>,

    /// How often to automatically rotate the edge signing key in seconds (0 disables).
    #[arg(long, env = "FYRTAL_EDGE_KEY_ROTATE_SECS", default_value_t = 86_400)]
    edge_key_rotate_secs: u64,

    /// The DNS name of the edge. Customers point their own hostnames at it,
    /// and the console tells them so. Without it they have to be told by hand.
    #[arg(long, env = "FYRTAL_EDGE_HOSTNAME")]
    edge_hostname: Option<String>,

    /// What a new organization's projects may reserve together: vCPU, memory
    /// and storage in MB. Operators change it per organization afterwards.
    #[arg(long, env = "FYRTAL_NEW_ORG_CPU", default_value_t = 4.0)]
    new_org_cpu: f64,
    #[arg(long, env = "FYRTAL_NEW_ORG_MEMORY_MB", default_value_t = 8192)]
    new_org_memory_mb: i64,
    #[arg(long, env = "FYRTAL_NEW_ORG_VOLUME_MB", default_value_t = 20480)]
    new_org_volume_mb: i64,
    /// The mail server messages are handed to: smtps://user:password@host for
    /// TLS from the start, smtp+tls://user:password@host for STARTTLS, or
    /// smtp://host for a relay that needs neither. Without it no email is sent:
    /// addresses are not confirmed and links are handed over by people.
    #[arg(long, env = "FYRTAL_SMTP_URL", hide_env_values = true)]
    smtp_url: Option<String>,
    /// Who messages are from: `Name <address>` or an address alone.
    #[arg(long, env = "FYRTAL_MAIL_FROM")]
    mail_from: Option<String>,
    /// Where links in messages lead, when it is not https://<console hostname>.
    #[arg(long, env = "FYRTAL_CONSOLE_URL")]
    console_url: Option<String>,
    /// Where customers' support requests are announced. Without it they go to
    /// the owners of the organization that runs the installation.
    #[arg(long, env = "FYRTAL_SUPPORT_EMAIL")]
    support_email: Option<String>,
    /// Sign-in through Google: the OAuth client's id. Its redirect URI is
    /// <console URL>/v1/auth/sso/google/callback.
    #[arg(long, env = "FYRTAL_SSO_GOOGLE_CLIENT_ID")]
    sso_google_client_id: Option<String>,
    #[arg(long, env = "FYRTAL_SSO_GOOGLE_CLIENT_SECRET", hide_env_values = true)]
    sso_google_client_secret: Option<String>,
    /// Sign-in through Microsoft Entra ID: the app registration's client id.
    /// Its redirect URI is <console URL>/v1/auth/sso/microsoft/callback.
    #[arg(long, env = "FYRTAL_SSO_MICROSOFT_CLIENT_ID")]
    sso_microsoft_client_id: Option<String>,
    #[arg(long, env = "FYRTAL_SSO_MICROSOFT_CLIENT_SECRET", hide_env_values = true)]
    sso_microsoft_client_secret: Option<String>,
    /// The Entra tenant whose accounts may sign in: its id, or `organizations` for
    /// work accounts of any tenant (whose addresses then need the xms_edov claim).
    #[arg(long, env = "FYRTAL_SSO_MICROSOFT_TENANT", default_value = "organizations")]
    sso_microsoft_tenant: String,
    /// Sign-in through GitHub: the OAuth app's client id. Its callback URL is
    /// <console URL>/v1/auth/sso/github/callback.
    #[arg(long, env = "FYRTAL_SSO_GITHUB_CLIENT_ID")]
    sso_github_client_id: Option<String>,
    #[arg(long, env = "FYRTAL_SSO_GITHUB_CLIENT_SECRET", hide_env_values = true)]
    sso_github_client_secret: Option<String>,
    /// For development only: let alert hooks and organizations' sign-in providers
    /// be plain HTTP and in private networks, so stand-ins can run locally.
    #[arg(long, env = "FYRTAL_OUTBOUND_ALLOW_PRIVATE")]
    outbound_allow_private: bool,
    /// Seconds one step of a deploy may wait for new pods to become healthy
    #[arg(long, env = "FYRTAL_ROLLOUT_TIMEOUT", default_value_t = 600)]
    rollout_timeout: u64,
    /// Domain for default public hostnames: a service gets <service>-<project>.<domain>
    #[arg(long, env = "FYRTAL_APPS_DOMAIN")]
    apps_domain: Option<String>,
    /// ACME directory of the public certificate authority, for example
    /// https://acme-v02.api.letsencrypt.org/directory. Without it, public
    /// certificates come from this installation's own authority, which browsers do not trust.
    #[arg(long, env = "FYRTAL_ACME_DIRECTORY")]
    acme_directory: Option<String>,
    /// Contact address given to the certificate authority
    #[arg(long, env = "FYRTAL_ACME_CONTACT")]
    acme_contact: Option<String>,
    /// An additional root to trust when talking to the ACME server itself (test servers)
    #[arg(long, env = "FYRTAL_ACME_ROOT")]
    acme_root: Option<std::path::PathBuf>,
    /// Delegated DNS zone for ACME DNS-01 challenges (e.g. acme.fyrtal.cloud).
    /// When set, customers can CNAME `_acme-challenge.<host>` here to obtain
    /// certificates before moving live traffic, and wildcard domains work.
    #[arg(long, env = "FYRTAL_ACME_DNS_ZONE")]
    acme_dns_zone: Option<String>,
    /// UDP and TCP listen address for the built-in authoritative ACME DNS-01 responder.
    #[arg(long, env = "FYRTAL_ACME_DNS_LISTEN", default_value = "0.0.0.0:5353")]
    acme_dns_listen: SocketAddr,
    /// Optional DNS resolver used to verify `_acme-challenge` CNAME delegation.
    #[arg(long, env = "FYRTAL_ACME_DNS_RESOLVER")]
    acme_dns_resolver: Option<SocketAddr>,
    /// Public HTTPS S3 endpoint for platform-managed `spec.buckets` (e.g. Garage or fyrtal-s3).
    /// Third-party S3 buckets work without this flag.
    #[arg(long, env = "FYRTAL_S3_ENDPOINT")]
    s3_endpoint: Option<String>,
    /// Region name reported for platform-managed buckets (defaults to `auto`).
    #[arg(long, env = "FYRTAL_S3_REGION", default_value = "auto")]
    s3_region: String,
    /// Public hostname of the console. With it, the console and the API for
    /// people are also served over HTTPS on --console-listen.
    #[arg(long, env = "FYRTAL_CONSOLE_HOSTNAME")]
    console_hostname: Option<String>,
    #[arg(long, env = "FYRTAL_CONSOLE_LISTEN", default_value = "0.0.0.0:443")]
    console_listen: SocketAddr,
    /// Answers certificate challenges for the console's hostname and redirects to HTTPS
    #[arg(long, env = "FYRTAL_CONSOLE_HTTP_LISTEN", default_value = "0.0.0.0:80")]
    console_http_listen: SocketAddr,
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
    let support_email = match cli.support_email {
        Some(raw) => {
            let clean = accounts::valid_email(&raw)
                .ok_or_else(|| anyhow::anyhow!("FYRTAL_SUPPORT_EMAIL is not a valid email address"))?;
            Some(Arc::<str>::from(clean))
        }
        None => None,
    };

    let master = fyrtal_seal::Key::from_hex(&cli.master_key)?;

    let pool = PgPoolOptions::new()
        .max_connections(cli.database_connections.max(2))
        .connect(&cli.database_url)
        .await
        .context("connecting to the database")?;
    db::migrate_with_extra(&pool, support::SCHEMA).await.context("creating the schema")?;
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
    let seller = match (&cli.seller_country, cli.vat_rate) {
        (Some(country), Some(rate)) => {
            if !tax::EU.contains(&country.as_str()) || !(0.0..=40.0).contains(&rate) {
                anyhow::bail!("the seller's country must be an EU member state as two capital letters, and the VAT rate a percentage");
            }
            Some((country.clone(), rate))
        }
        _ => None,
    };

    if cli.outbound_allow_private {
        eprintln!("fyrtal-control: hooks and sign-in providers may be plain HTTP and in private networks; this is for development only");
        outbound::allow_private_for_development();
    }
    let sso = {
        use sso::{Kind, Provider};
        let mut providers = Vec::new();
        let pairs = [
            (Kind::Google, &cli.sso_google_client_id, &cli.sso_google_client_secret, "FYRTAL_SSO_GOOGLE"),
            (Kind::Microsoft, &cli.sso_microsoft_client_id, &cli.sso_microsoft_client_secret, "FYRTAL_SSO_MICROSOFT"),
            (Kind::GitHub, &cli.sso_github_client_id, &cli.sso_github_client_secret, "FYRTAL_SSO_GITHUB"),
        ];
        for (kind, id, secret, env) in pairs {
            match (id.as_deref().map(str::trim).filter(|s| !s.is_empty()), secret.as_deref().map(str::trim).filter(|s| !s.is_empty())) {
                (Some(id), Some(secret)) => providers.push(Provider { kind, client_id: id.to_string(), client_secret: secret.to_string(), tenant: cli.sso_microsoft_tenant.trim().to_string() }),
                (None, None) => {}
                _ => anyhow::bail!("{env}_CLIENT_ID and {env}_CLIENT_SECRET go together"),
            }
        }
        let console_url = match (cli.console_url.as_deref(), cli.console_hostname.as_deref()) {
            (Some(url), _) => url.trim_end_matches('/').to_string(),
            (None, Some(host)) => format!("https://{host}"),
            (None, None) => String::new(),
        };
        if !providers.is_empty() && console_url.is_empty() {
            anyhow::bail!("signing in through a provider needs the console's address for the redirect: set the console's hostname or its URL");
        }
        sso::Sso {
            providers,
            console_url,
            http: reqwest::Client::builder().timeout(std::time::Duration::from_secs(15)).build().context("preparing the client for sign-in providers")?,
        }
    };
    let mail = Arc::new(
        mail::Mail::new(cli.smtp_url.as_deref(), cli.mail_from.as_deref(), cli.console_url.as_deref(), cli.console_hostname.as_deref())
            .context("setting up email")?,
    );
    let hook_bridge = Arc::new(state::CloudHookBridge::default());
    let has_sso = !sso.providers.is_empty();

    let core = fyrtal_core::api::AppState {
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
        capabilities: Capabilities::cloud(cli.billing, has_sso),
        hooks: hook_bridge.clone(),
        mail: mail.clone(),
        standalone_oidc: None,
    };
    let state = state::CloudState {
        core: core.clone(),
        mail,
        support_email,
        sso: Arc::new(sso),
        billing: Arc::new(billing::Billing {
            enabled: cli.billing,
            seller_text: cli.invoice_from.clone(),
            starting_credit_cents: (cli.new_org_credit * 100.0).round().max(0.0) as i64,
            seller: seller.clone(),
            vies_url: cli.vies_url.clone(),
            http: reqwest::Client::builder().timeout(std::time::Duration::from_secs(10)).build().context("preparing the client for VAT number checks")?,
            mollie: match cli.mollie_key.as_deref().filter(|key| !key.trim().is_empty()) {
                Some(key) => Some(payments::Mollie::new(key, cli.mollie_url.as_deref()).map_err(|e| anyhow::anyhow!("FYRTAL_MOLLIE_KEY: {e}"))?),
                None => None,
            },
        }),
        accounts: Arc::new(accounts::Accounts::new(
            cli.signup,
            accounts::Quota { cpu: cli.new_org_cpu, memory_mb: cli.new_org_memory_mb, volume_mb: cli.new_org_volume_mb },
        )),
    };
    hook_bridge.bind(state.clone());

    let cloud_router = |st: state::CloudState| -> Router {
        let extra = Router::new()
            .merge(accounts::routes())
            .merge(billing::routes())
            .merge(payments::routes())
            .merge(support::routes())
            .merge(sso::routes())
            .merge(oidc::routes())
            .with_state(st.clone());
        fyrtal_core::api::router_with_extra(st.core, extra)
    };

    notify::init(state.core.mail.clone());
    let ha_leader = leader::Leader::start(state.core.pool.clone());
    {
        let st = state.core.clone();
        tokio::spawn(leader::run_as_leader(ha_leader.clone(), "rollout", move || rollout::run(st.clone())));
    }
    {
        let st = state.core.clone();
        tokio::spawn(leader::run_as_leader(ha_leader.clone(), "public-certs", move || public::run(st.clone())));
    }
    {
        let st = state.core.clone();
        tokio::spawn(leader::run_as_leader(ha_leader.clone(), "scheduler", move || scheduler::run(st.clone())));
    }
    {
        let st = state.clone();
        tokio::spawn(leader::run_as_leader(ha_leader.clone(), "billing", move || billing::run(st.clone())));
    }
    {
        let st = state.clone();
        tokio::spawn(leader::run_as_leader(ha_leader.clone(), "mail", move || mail::run(st.clone())));
    }
    {
        let st = state.core.clone();
        tokio::spawn(leader::run_as_leader(ha_leader.clone(), "notify", move || notify::run(st.clone())));
    }
    if cli.edge_key_rotate_secs > 0 {
        let st = state.core.clone();
        let every = std::time::Duration::from_secs(cli.edge_key_rotate_secs);
        tokio::spawn(leader::run_as_leader(ha_leader.clone(), "edge-key-rotator", move || {
            public::run_edge_key_rotator(st.clone(), every)
        }));
    }
    {
        let st = state.clone();
        tokio::spawn(leader::run_as_leader(ha_leader.clone(), "accounts", move || accounts::run(st.clone())));
    }
    {
        let st = state.core.clone();
        tokio::spawn(leader::run_as_leader(ha_leader.clone(), "gitops", move || gitops::run(st.clone())));
    }
    {
        let st = state.core.clone();
        tokio::spawn(leader::run_as_leader(ha_leader.clone(), "watch", move || fyrtal_core::watch::run(st.clone())));
    }
    if let Some(zone) = state.acme_dns_zone.as_deref() {
        let udp = tokio::net::UdpSocket::bind(cli.acme_dns_listen)
            .await
            .with_context(|| format!("listening for ACME DNS-01 (UDP) on {}", cli.acme_dns_listen))?;
        let tcp = tokio::net::TcpListener::bind(cli.acme_dns_listen)
            .await
            .with_context(|| format!("listening for ACME DNS-01 (TCP) on {}", cli.acme_dns_listen))?;
        eprintln!("fyrtal-cloud: ACME DNS-01 responder for {zone} on {}", cli.acme_dns_listen);
        tokio::spawn(acme_dns::serve(udp, tcp, state.pool.clone(), zone.to_string()));
    }
    if state.console_hostname.is_some() {
        let _ = console::sync_stored(&state.core, &mut None).await;
        tokio::spawn(console::watch_stored(state.core.clone()));
        let tls = tokio::net::TcpListener::bind(cli.console_listen)
            .await
            .with_context(|| format!("listening on {}", cli.console_listen))?;
        let http = tokio::net::TcpListener::bind(cli.console_http_listen)
            .await
            .with_context(|| format!("listening on {}", cli.console_http_listen))?;
        eprintln!("fyrtal-cloud: console over HTTPS on {}", cli.console_listen);
        tokio::spawn(console::serve(tls, cloud_router(state.clone()), state.console_tls.clone()));
        let router = console::http_router(state.core.clone());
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
    eprintln!("fyrtal-cloud: API on {}, agents on {} (TLS)", cli.listen, cli.agent_listen);

    let users = axum::serve(listener, cloud_router(state.clone())).with_graceful_shutdown(shutdown_signal());
    let agents = tls::serve(agent_listener, agent_api::router(state.core), platform, cli.agent_names);
    // The user API ends on a shutdown signal; that ends the process and with it the agent listener.
    tokio::select! {
        result = users => result?,
        result = agents => result?,
    }
    Ok(())
}

/// Resolves on SIGTERM or Ctrl-C.
async fn shutdown_signal() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("installing the SIGTERM handler");
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    eprintln!("fyrtal-control: shutting down");
}
