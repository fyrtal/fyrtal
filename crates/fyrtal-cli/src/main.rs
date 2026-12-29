//! `fyrtal`: the command line.
//!
//! It is a client of the same API as the console, with a token, and is made
//! for two places: a pipeline that deploys after building an image, and a
//! terminal. `fyrtal deploy` applies a spec and stays until the deploy has
//! ended, so a pipeline fails when the deploy does.
//!
//! `fyrtal proxy` makes a service or database that has no public address
//! reachable on the person's own machine, the way `kubectl port-forward` does:
//! `fyrtal proxy shop main` and then `psql -h 127.0.0.1 -p 5432`.
//!
//! The address and the token come from `FYRTAL_URL` and `FYRTAL_TOKEN`.

mod sqlite;

use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use fyrtal_spec::app::Application;
use serde_json::{json, Value};

#[derive(Parser)]
#[command(name = "fyrtal", version, about = "Plan and deploy Fyrtal projects from a terminal or a pipeline")]
struct Cli {
    /// Address of the installation, such as https://console.example.com
    #[arg(long, env = "FYRTAL_URL", global = true)]
    url: Option<String>,
    /// An API token; make one on the console's Team page
    #[arg(long, env = "FYRTAL_TOKEN", hide_env_values = true, global = true)]
    token: Option<String>,
    /// A certificate authority to trust besides the usual ones, for an
    /// installation that issues its own certificates
    #[arg(long, env = "FYRTAL_CA_FILE", global = true)]
    ca_file: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Apply a spec and wait until the deploy has ended
    Deploy {
        #[command(flatten)]
        spec: SpecArgs,
        /// Return as soon as the deploy has started
        #[arg(long)]
        no_wait: bool,
        /// Give up waiting after this many seconds; the deploy itself goes on
        #[arg(long, default_value_t = 1800)]
        timeout: u64,
    },
    /// Show what applying a spec would change, without changing anything
    Plan {
        #[command(flatten)]
        spec: SpecArgs,
    },
    /// Show a project's pods and its latest deploy
    Status { project: String },
    /// Show the last lines of a pod's log, or of every pod of a service
    Logs {
        project: String,
        /// A service, a database, or one pod's id
        of: String,
        #[arg(short = 'n', long, default_value_t = 100)]
        lines: u32,
    },
    /// Reach a service, a database or one pod on a local port, for psql, a database tool or a debugger
    Proxy {
        project: String,
        /// A service, a database, or one pod's id
        target: String,
        /// The port of the pod; the service's own port when not given
        #[arg(short, long)]
        port: Option<u16>,
        /// The local port; the same as the pod's when not given, 0 for any free one
        #[arg(short, long)]
        local: Option<u16>,
        /// The local address to listen on; only this machine can connect by default
        #[arg(long, default_value = "127.0.0.1")]
        address: std::net::IpAddr,
    },
    /// Set many secrets from a .env file or the output of "heroku config"; "-" reads standard input
    Secrets { project: String, file: PathBuf },
    /// Roll a project back to an earlier revision (defaults to the previous successful revision)
    Rollback {
        project: String,
        /// Specific revision number to roll back to
        #[arg(long)]
        revision: Option<i32>,
        /// Return as soon as the rollback deploy has started
        #[arg(long)]
        no_wait: bool,
        /// Give up waiting after this many seconds
        #[arg(long, default_value_t = 1800)]
        timeout: u64,
    },
    /// Scale a service's replica count (use 0 to pause the service while keeping its config)
    Scale {
        project: String,
        service: String,
        replicas: u32,
        /// Return as soon as the scale deploy has started
        #[arg(long)]
        no_wait: bool,
        /// Give up waiting after this many seconds
        #[arg(long, default_value_t = 1800)]
        timeout: u64,
    },
    /// Rolling-restart one service or every service in a project
    Restart {
        project: String,
        /// Optional single service to restart; restarts all services when omitted
        service: Option<String>,
        /// Return as soon as the restart deploy has started
        #[arg(long)]
        no_wait: bool,
        /// Give up waiting after this many seconds
        #[arg(long, default_value_t = 1800)]
        timeout: u64,
    },
    /// Run a one-off command inside a running pod (target may be a service, database, or pod id)
    Exec {
        project: String,
        /// A service name, database name, or exact pod id
        target: String,
        /// Command to run inside the container (pass after `--`)
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Inspect database replication lag or promote a read replica to primary
    Db {
        #[command(subcommand)]
        action: DbCommand,
    },
    /// Inspect or trigger GitOps synchronization for a project
    Gitops {
        #[command(subcommand)]
        action: GitopsCommand,
    },
    /// Manage ephemeral preview environments (PR/branch deploys with optional CoW DB clone)
    Preview {
        #[command(subcommand)]
        action: PreviewCommand,
    },
    /// Run Fyrtal Doctor on a project: health score, reliability checks, security hygiene, and cost right-sizing
    Doctor {
        project: String,
        /// Output raw JSON instead of the formatted scorecard
        #[arg(long)]
        json: bool,
        /// Exit non-zero if any finding meets or exceeds this severity (`warning` or `critical`)
        #[arg(long)]
        fail_on: Option<String>,
    },
    /// Verify registry access and resolve an image tag to its immutable `@sha256:...` digest
    Resolve {
        project: String,
        /// Image reference to verify and resolve (e.g. `ghcr.io/acme/web:1.4.2`)
        image: String,
        /// Print the full JSON response (digest, pinned ref, platforms, auth status)
        #[arg(long)]
        json: bool,
    },
    /// Turn a docker-compose.yml, a Procfile, a fly.toml or Kubernetes manifests into a spec, printed to standard output
    Translate {
        file: PathBuf,
        /// The name the project will have
        #[arg(long)]
        project: String,
        /// For a Procfile: the app.json next to it
        #[arg(long)]
        extra: Option<PathBuf>,
        /// The image to use where the file names none
        #[arg(long)]
        image: Option<String>,
    },
}

#[derive(Subcommand)]
enum DbCommand {
    /// Show primary and read replica replication status and lag
    Status { project: String, database: String },
    /// Show live database health diagnostics, connections, cache hit ratio, and top slow queries
    Health { project: String, database: String },
    /// Promote a read replica to become the new database primary
    Promote {
        project: String,
        database: String,
        /// Zero-based replica index to promote (defaults to the first healthy replica)
        #[arg(long)]
        replica: Option<u32>,
        /// Return as soon as the failover rollout has started
        #[arg(long)]
        no_wait: bool,
        /// Give up waiting after this many seconds
        #[arg(long, default_value_t = 1800)]
        timeout: u64,
    },
    /// Open an authenticated interactive psql or redis-cli shell over an automatic tunnel
    Shell {
        project: String,
        database: String,
        /// Connect to a read replica instead of the primary
        #[arg(long)]
        replica: bool,
    },
    /// Start a local tunnel and print a ready-to-paste connection URL for TablePlus, DBeaver, or psql
    Url {
        project: String,
        database: String,
        /// Connect to a read replica instead of the primary
        #[arg(long)]
        replica: bool,
        /// Local port to bind (defaults to the engine's standard port, or 0 for any free port)
        #[arg(short, long)]
        local: Option<u16>,
        /// Local address to bind
        #[arg(long, default_value = "127.0.0.1")]
        address: std::net::IpAddr,
    },
    /// Stream a logical database dump (pg_dump or redis-cli --rdb) to stdout or a file
    Dump {
        project: String,
        database: String,
        /// Dump from a read replica to avoid load on the primary
        #[arg(long)]
        replica: bool,
        /// PostgreSQL dump format: plain (SQL) or custom (compressed pg_restore archive)
        #[arg(long, default_value = "plain")]
        format: String,
        /// Output file path (defaults to stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Load a SQL dump, pg_dump custom archive, or Redis protocol stream into a database ("-" reads stdin)
    Load {
        project: String,
        database: String,
        /// Input file path, or "-" for standard input
        file: PathBuf,
        /// Treat input as a pg_dump custom archive (uses pg_restore)
        #[arg(long)]
        custom: bool,
    },
    /// Instantly branch/clone a database via btrfs copy-on-write snapshot
    Clone {
        project: String,
        database: String,
        /// Target database name (defaults to `<database>-clone` in the same project, or `<database>` in another project)
        target_database: Option<String>,
        /// Target project name (defaults to the source project; created automatically if new)
        #[arg(long)]
        to_project: Option<String>,
        /// Optional storage size override (must be >= source storage, e.g. 20Gi)
        #[arg(long)]
        storage: Option<String>,
        /// Environment name when creating a new target project (defaults to staging)
        #[arg(long)]
        env: Option<String>,
        /// Return as soon as the clone rollout has started
        #[arg(long)]
        no_wait: bool,
        /// Give up waiting after this many seconds
        #[arg(long, default_value_t = 1800)]
        timeout: u64,
    },
}

#[derive(Subcommand)]
enum PreviewCommand {
    /// Create or update an ephemeral preview environment from a spec
    Up {
        #[command(flatten)]
        spec: SpecArgs,
        /// Short preview identifier (e.g. `pr-42` or branch slug)
        #[arg(long)]
        slug: String,
        /// Optional `<source_project>:<database>` to copy-on-write clone before deploying
        #[arg(long)]
        clone_db: Option<String>,
        /// Return as soon as the preview deploy has started
        #[arg(long)]
        no_wait: bool,
        /// Give up waiting after this many seconds
        #[arg(long, default_value_t = 1800)]
        timeout: u64,
    },
    /// Tear down an ephemeral preview environment and its volumes
    Down {
        /// Spec file (used with `--slug` to derive the preview project name)
        #[arg(short, long, default_value = "fyrtal.yaml")]
        file: PathBuf,
        /// Preview slug used when creating the preview (e.g. `pr-42`)
        #[arg(long)]
        slug: Option<String>,
        /// Explicit preview project name (alternative to `--file` + `--slug`)
        #[arg(long)]
        project: Option<String>,
    },
    /// List active preview environments
    List {
        /// Optional base project name filter (matches `<base>-*`)
        #[arg(long)]
        base: Option<String>,
    },
}

#[derive(Subcommand)]
enum GitopsCommand {
    /// Show the configured GitOps source and sync state for a project
    Status { project: String },
    /// Fetch the latest spec from Git and optionally apply it
    Sync {
        project: String,
        /// Only check for drift and print the diff without deploying
        #[arg(long)]
        dry_run: bool,
        /// Return as soon as the deploy has started
        #[arg(long)]
        no_wait: bool,
        /// Give up waiting after this many seconds
        #[arg(long, default_value_t = 1800)]
        timeout: u64,
    },
}

#[derive(clap::Args)]
struct SpecArgs {
    /// The spec to apply
    #[arg(short, long, default_value = "fyrtal.yaml")]
    file: PathBuf,
    /// Give `${NAME}` in the spec a value; otherwise it is taken from the environment
    #[arg(long = "set", value_name = "NAME=VALUE")]
    set: Vec<String>,
}

/// Percent-encodes a single URL path segment.
fn encode_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for b in segment.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// POSIX single-quote escaping for multi-argument `fyrtal exec`.
fn shell_quote(arg: &str) -> String {
    if !arg.is_empty() && arg.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b':' | b'=' | b'@')) {
        return arg.to_string();
    }
    format!("'{}'", arg.replace('\'', "'\\''"))
}

/// Replaces `${NAME}` in a spec by values, so a pipeline can name the image it
/// just built: `image: ghcr.io/acme/web:${GITHUB_SHA}`.
///
/// A name with no value is an error naming the line, never an empty string: a
/// spec deployed with a hole in it would fail later and less clearly. `$$`
/// stands for one dollar sign, for the rare spec that needs a literal `${`.
fn substitute(text: &str, value_of: &dyn Fn(&str) -> Option<String>) -> Result<String> {
    let mut out = String::with_capacity(text.len());
    let mut missing: Vec<String> = Vec::new();
    for (number, line) in text.split_inclusive('\n').enumerate() {
        if line.trim_start().starts_with('#') {
            out.push_str(line);
            continue;
        }
        let mut rest = line;
        while let Some(at) = rest.find('$') {
            out.push_str(&rest[..at]);
            let after = &rest[at + 1..];
            if let Some(tail) = after.strip_prefix('$') {
                out.push('$');
                rest = tail;
            } else if let Some((name, tail)) = after.strip_prefix('{').and_then(|inner| inner.split_once('}')) {
                let valid = !name.is_empty()
                    && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    && !name.as_bytes()[0].is_ascii_digit();
                if !valid {
                    bail!("line {}: ${{{name}}} is not a name; write $${{ for a literal ${{", number + 1);
                }
                match value_of(name) {
                    Some(value) => out.push_str(&value),
                    None => missing.push(format!("${{{name}}} on line {}", number + 1)),
                }
                rest = tail;
            } else {
                out.push('$');
                rest = after;
            }
        }
        out.push_str(rest);
    }
    if !missing.is_empty() {
        bail!("no value for {}; give one with --set NAME=VALUE or in the environment", missing.join(", "));
    }
    Ok(out)
}

fn parse_sets(sets: &[String]) -> Result<BTreeMap<String, String>> {
    sets.iter()
        .map(|pair| {
            let (name, value) = pair.split_once('=').ok_or_else(|| anyhow!("--set {pair:?} is not NAME=VALUE"))?;
            Ok((name.to_string(), value.to_string()))
        })
        .collect()
}

/// Reads a spec, fills in its placeholders and checks it here, before anything is sent.
fn load_spec(args: &SpecArgs) -> Result<(String, String)> {
    let raw = std::fs::read_to_string(&args.file).with_context(|| format!("reading {}", args.file.display()))?;
    let sets = parse_sets(&args.set)?;
    let text = substitute(&raw, &|name| sets.get(name).cloned().or_else(|| std::env::var(name).ok()))?;
    let app = Application::parse(&text).map_err(|e| anyhow!("{} is not a valid spec:\n  {}", args.file.display(), e.0.join("\n  ")))?;
    Ok((app.name().to_string(), text))
}

struct Api {
    client: reqwest::Client,
    /// For connections that switch to carrying raw bytes and may stay open for hours:
    /// no limit on the whole request, only on connecting.
    tunnels: reqwest::Client,
    url: String,
    token: String,
}

impl Api {
    fn new(cli: &Cli) -> Result<Self> {
        let url = cli.url.clone().ok_or_else(|| anyhow!("no installation given: set FYRTAL_URL or pass --url"))?;
        let token = cli.token.clone().ok_or_else(|| anyhow!("no token given: set FYRTAL_TOKEN or pass --token"))?;
        let mut certs = Vec::new();
        if let Some(path) = &cli.ca_file {
            let pem = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
            certs = reqwest::Certificate::from_pem_bundle(&pem).context("the CA file contains no valid certificates")?;
        }
        let builder = |certs: &[reqwest::Certificate]| {
            let mut builder = reqwest::Client::builder().user_agent(concat!("fyrtal/", env!("CARGO_PKG_VERSION"))).connect_timeout(Duration::from_secs(15));
            for cert in certs {
                builder = builder.add_root_certificate(cert.clone());
            }
            builder
        };
        Ok(Api {
            client: builder(&certs).timeout(Duration::from_secs(90)).build()?,
            tunnels: builder(&certs).build()?,
            url: url.trim_end_matches('/').to_string(),
            token,
        })
    }

    /// Sends a request and returns the answer's JSON; an answer that is an
    /// error becomes one here, in the server's own words.
    async fn call(&self, method: reqwest::Method, path: &str, body: Option<(&str, String)>) -> Result<Value> {
        let mut request = self.client.request(method, format!("{}{path}", self.url)).bearer_auth(&self.token);
        if let Some((content_type, body)) = body {
            request = request.header(reqwest::header::CONTENT_TYPE, content_type).body(body);
        }
        let response = request.send().await.with_context(|| format!("reaching {}", self.url))?;
        let status = response.status();
        let text = response.text().await?;
        let value: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        if status.is_success() {
            return Ok(value);
        }
        let mut message = value["error"].as_str().map(str::to_string).unwrap_or_else(|| format!("the installation answered {status}"));
        for problem in value["problems"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            message.push_str(&format!("\n  {problem}"));
        }
        if status == reqwest::StatusCode::UNAUTHORIZED {
            message = "the token was not accepted".to_string();
        }
        bail!(message)
    }

    async fn get(&self, path: &str) -> Result<Value> {
        self.call(reqwest::Method::GET, path, None).await
    }
}

fn strings(value: &Value) -> Vec<&str> {
    value.as_array().into_iter().flatten().filter_map(Value::as_str).collect()
}

fn print_plan(answer: &Value) {
    let plan = &answer["plan"];
    if answer["changed"] == json!(false) {
        println!("Nothing to do: this is the spec that is already running (revision {}).", answer["revision"]);
        return;
    }
    println!("Revision {} on host {} in {}", answer["revision"], answer["host"].as_str().unwrap_or("?"), answer["zone"].as_str().unwrap_or("?"));
    for note in strings(&plan["notes"]) {
        println!("  {note}");
    }
    let cost = &answer["cost"];
    if let (Some(now), Some(before)) = (cost["monthly"].as_f64(), cost["previous_monthly"].as_f64()) {
        let currency = cost["currency"].as_str().unwrap_or("");
        println!("  cost per month: {now:.2} {currency} (was {before:.2})");
    }
}

fn pods_table(project: &Value) {
    let pods = project["pods"].as_array().cloned().unwrap_or_default();
    if pods.is_empty() {
        println!("No pods.");
        return;
    }
    let width = pods.iter().filter_map(|p| p["id"].as_str()).map(str::len).max().unwrap_or(3).max(3);
    println!("{:<width$}  {:<10} {:<10} {:>8}  HOST", "POD", "PHASE", "HEALTH", "RESTARTS");
    for p in &pods {
        println!(
            "{:<width$}  {:<10} {:<10} {:>8}  {}",
            p["id"].as_str().unwrap_or("?"),
            p["phase"].as_str().unwrap_or("?"),
            p["health"].as_str().unwrap_or("-"),
            p["restarts"].as_u64().unwrap_or(0),
            p["host"].as_str().unwrap_or("-"),
        );
    }
}

async fn print_logs(api: &Api, project: &str, pod: &str, lines: u32, to_stderr: bool) -> Result<()> {
    let log = api
        .get(&format!("/v1/projects/{}/pods/{}/logs?lines={lines}", encode_segment(project), encode_segment(pod)))
        .await?;
    for line in log["lines"].as_array().into_iter().flatten() {
        if to_stderr {
            eprintln!("{pod} | {}", line["line"].as_str().unwrap_or_default());
        } else {
            println!("{pod} | {}", line["line"].as_str().unwrap_or_default());
        }
    }
    Ok(())
}

/// Stays with a deploy until it has ended, saying each step once. Returns
/// whether it ended well.
async fn follow(api: &Api, project: &str, expected_revision: Option<i64>, timeout: Duration) -> Result<bool> {
    let started = Instant::now();
    let mut said = String::new();
    let mut consecutive_errors = 0u32;
    let project_path = format!("/v1/projects/{}", encode_segment(project));
    loop {
        let state = match api.get(&project_path).await {
            Ok(state) => {
                consecutive_errors = 0;
                state
            }
            Err(e) => {
                consecutive_errors += 1;
                if consecutive_errors >= 5 || started.elapsed() > timeout {
                    return Err(e);
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        let deploy = &state["deploy"];
        let matches_revision = expected_revision.is_none_or(|rev| deploy["revision"].as_i64() == Some(rev));
        let now = format!("{} {}", deploy["phase"].as_str().unwrap_or(""), deploy["step"].as_str().unwrap_or(""));
        if matches_revision && now != said && deploy["state"] == json!("running") {
            println!("  {}", now.trim());
            said = now;
        }
        if matches_revision {
            match deploy["state"].as_str() {
                Some("done") => {
                    println!("Deployed.");
                    pods_table(&state);
                    for hostname in state["hostnames"].as_array().into_iter().flatten().filter_map(|h| h["hostname"].as_str()) {
                        println!("https://{hostname}");
                    }
                    return Ok(true);
                }
                Some(ended @ ("failed" | "cancelled")) => {
                    eprintln!("The deploy {ended}: {}", deploy["message"].as_str().unwrap_or("no reason was recorded"));
                    // What the pods that did not come up printed is usually the answer.
                    for pod in state["pods"].as_array().into_iter().flatten() {
                        let troubled = pod["phase"] != json!("running") || pod["health"] == json!("unhealthy") || pod["restarts"].as_u64().unwrap_or(0) > 0;
                        if let (true, Some(id)) = (troubled, pod["id"].as_str()) {
                            if let Some(reason) = pod["last_exit_reason"].as_str().or(pod["error"].as_str()) {
                                eprintln!("{id}: {reason}");
                            }
                            let _ = print_logs(api, project, id, 30, true).await;
                        }
                    }
                    return Ok(false);
                }
                _ => {}
            }
        }
        if started.elapsed() > timeout {
            bail!("still deploying after {} seconds; the deploy goes on, see `fyrtal status {project}`", timeout.as_secs());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// One local connection carried to the pod: the installation is asked to switch a
/// connection to raw bytes, and bytes are copied until both sides are done.
async fn carry(api: &Api, path: &str, local: tokio::net::TcpStream) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let response = api
        .tunnels
        .get(format!("{}{path}", api.url))
        .bearer_auth(&api.token)
        .header(reqwest::header::CONNECTION, "upgrade")
        .header(reqwest::header::UPGRADE, "fyrtal-proxy")
        .send()
        .await
        .with_context(|| format!("reaching {}", api.url))?;
    if response.status() != reqwest::StatusCode::SWITCHING_PROTOCOLS {
        let status = response.status();
        let value: Value = response.json().await.unwrap_or(Value::Null);
        bail!(value["error"].as_str().map(str::to_string).unwrap_or_else(|| format!("the installation answered {status}")));
    }
    let remote = response.upgrade().await.context("switching the connection")?;
    let _ = local.set_nodelay(true);
    let (mut remote_read, mut remote_write) = tokio::io::split(remote);
    let (mut local_read, mut local_write) = local.into_split();
    // Each direction ends on its own, so a client that half-closes still gets its answer.
    let up = async move {
        let mut buffer = vec![0u8; 32 * 1024];
        while let Ok(n) = local_read.read(&mut buffer).await {
            if n == 0 || remote_write.write_all(&buffer[..n]).await.is_err() {
                break;
            }
        }
        let _ = remote_write.shutdown().await;
    };
    let down = async move {
        let _ = tokio::io::copy(&mut remote_read, &mut local_write).await;
        let _ = local_write.shutdown().await;
    };
    tokio::join!(up, down);
    Ok(())
}

async fn proxy(api: Api, project: &str, target: &str, port: Option<u16>, local: Option<u16>, address: std::net::IpAddr) -> Result<bool> {
    let mut path = format!("/v1/projects/{}/proxy/{}", encode_segment(project), encode_segment(target));
    if let Some(port) = port {
        path.push_str(&format!("?port={port}"));
    }
    // Asked once without switching: where connections will go, and whether this token may.
    let found = api.get(&path).await?;
    let remote_port = found["port"].as_u64().and_then(|p| u16::try_from(p).ok()).ok_or_else(|| anyhow!("the installation named no port"))?;
    let path = if port.is_none() { format!("{path}?port={remote_port}") } else { path };
    let local_port = local.unwrap_or(remote_port);
    let listener = tokio::net::TcpListener::bind((address, local_port)).await.with_context(|| {
        format!("listening on {address}:{local_port}; something else may be using it, choose another with --local")
    })?;
    let bound = listener.local_addr()?;
    eprintln!(
        "Forwarding {bound} to {target} ({}) port {remote_port} of project {project}. Ctrl-C ends it.",
        found["pod"].as_str().unwrap_or("?")
    );
    let api = std::sync::Arc::new(api);
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            _ = tokio::signal::ctrl_c() => return Ok(true),
        };
        let (stream, from) = match accepted {
            Ok(accepted) => accepted,
            Err(e) => {
                eprintln!("fyrtal: cannot accept a connection: {e}");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let (api, path, target) = (api.clone(), path.clone(), target.to_string());
        tokio::spawn(async move {
            eprintln!("Connection from {from}");
            if let Err(e) = carry(&api, &path, stream).await {
                eprintln!("fyrtal: cannot reach {target}: {e:#}");
            }
        });
    }
}

/// Starts a background local TCP tunnel to a database (or its read replica)
/// and returns the bound local address and background accept-loop task handle.
async fn start_db_tunnel(
    api: std::sync::Arc<Api>,
    project: &str,
    target: &str,
    address: std::net::IpAddr,
    local_port: u16,
) -> Result<(std::net::SocketAddr, tokio::task::JoinHandle<()>)> {
    let base_path = format!("/v1/projects/{}/proxy/{}", encode_segment(project), encode_segment(target));
    let found = api.get(&base_path).await?;
    let remote_port = found["port"]
        .as_u64()
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(|| anyhow!("the installation named no port for {target}"))?;
    let path = format!("{base_path}?port={remote_port}");
    let listener = tokio::net::TcpListener::bind((address, local_port)).await.with_context(|| {
        format!("listening on {address}:{local_port}; choose another port with --local")
    })?;
    let bound = listener.local_addr()?;
    let target_owned = target.to_string();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let (api, path, target) = (api.clone(), path.clone(), target_owned.clone());
            tokio::spawn(async move {
                if let Err(e) = carry(&api, &path, stream).await {
                    eprintln!("fyrtal: tunnel to {target} ended: {e:#}");
                }
            });
        }
    });
    Ok((bound, handle))
}

fn db_target_service(database: &str, replica: bool) -> String {
    if replica {
        fyrtal_spec::app::read_replica_service_name(database)
    } else {
        database.to_string()
    }
}

fn format_db_url(creds: &Value, addr: std::net::SocketAddr) -> Result<String> {
    let engine = creds["engine"].as_str().unwrap_or_default();
    let password = creds["password"].as_str().ok_or_else(|| anyhow!("server did not return database password"))?;
    let host = if addr.ip().is_ipv6() { format!("[{}]", addr.ip()) } else { addr.ip().to_string() };
    let port = addr.port();
    match engine {
        "postgres" => {
            let user = creds["user"].as_str().unwrap_or("app");
            let db = creds["db_name"].as_str().unwrap_or("app");
            Ok(format!("postgres://{user}:{password}@{host}:{port}/{db}"))
        }
        "redis" => Ok(format!("redis://:{password}@{host}:{port}")),
        // What the server calls a password is a token, which libSQL's clients take from the address.
        "sqlite" => Ok(format!("http://{host}:{port}?authToken={password}")),
        other => bail!("unsupported database engine {other:?}"),
    }
}

async fn run(cli: Cli) -> Result<bool> {
    match &cli.command {
        Command::Plan { spec } => {
            let (project, text) = load_spec(spec)?;
            let api = Api::new(&cli)?;
            let answer = api.call(reqwest::Method::PUT, &format!("/v1/projects/{}/spec?dry_run=true", encode_segment(&project)), Some(("text/plain", text))).await?;
            print_plan(&answer);
            Ok(true)
        }
        Command::Deploy { spec, no_wait, timeout } => {
            let (project, text) = load_spec(spec)?;
            let api = Api::new(&cli)?;
            let answer = api.call(reqwest::Method::PUT, &format!("/v1/projects/{}/spec", encode_segment(&project)), Some(("text/plain", text))).await?;
            print_plan(&answer);
            if answer["changed"] == json!(false) || *no_wait {
                return Ok(true);
            }
            follow(&api, &project, answer["revision"].as_i64(), Duration::from_secs(*timeout)).await
        }
        Command::Status { project } => {
            let api = Api::new(&cli)?;
            let state = api.get(&format!("/v1/projects/{}", encode_segment(project))).await?;
            let deploy = &state["deploy"];
            println!(
                "{project}: revision {}, last deploy {}{}",
                state["revision"],
                deploy["state"].as_str().unwrap_or("none"),
                deploy["message"].as_str().map(|m| format!(" ({m})")).unwrap_or_default()
            );
            pods_table(&state);
            Ok(deploy["state"] != json!("failed"))
        }
        Command::Logs { project, of, lines } => {
            let api = Api::new(&cli)?;
            let state = api.get(&format!("/v1/projects/{}", encode_segment(project))).await?;
            let pods: Vec<&str> = state["pods"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|p| p["id"] == json!(of) || p["service"] == json!(of))
                .filter_map(|p| p["id"].as_str())
                .collect();
            // A finished job's pod is gone from the list, but its log is kept for a while under its id.
            let pods = if pods.is_empty() { vec![of.as_str()] } else { pods };
            for pod in pods {
                print_logs(&api, project, pod, *lines, false).await?;
            }
            Ok(true)
        }
        Command::Proxy { project, target, port, local, address } => proxy(Api::new(&cli)?, project, target, *port, *local, *address).await,
        Command::Secrets { project, file } => {
            let text = if file.as_os_str() == "-" {
                let mut text = String::new();
                std::io::stdin().read_to_string(&mut text)?;
                text
            } else {
                std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?
            };
            let api = Api::new(&cli)?;
            let stored = api.call(reqwest::Method::POST, &format!("/v1/projects/{}/secrets", encode_segment(project)), Some(("text/plain", text))).await?;
            // Names only: a value is never printed.
            let names: Vec<&str> = stored["secrets"].as_array().into_iter().flatten().filter_map(|s| s["name"].as_str()).collect();
            println!("Stored {}: {}", names.len(), names.join(", "));
            if stored["pods_replaced"].as_u64().unwrap_or(0) > 0 {
                println!("{} pods are being replaced to receive them.", stored["pods_replaced"]);
            }
            Ok(true)
        }
        Command::Rollback { project, revision, no_wait, timeout } => {
            let api = Api::new(&cli)?;
            let body = match revision {
                Some(rev) => json!({ "revision": rev }),
                None => json!({}),
            };
            let answer = api
                .call(
                    reqwest::Method::POST,
                    &format!("/v1/projects/{}/rollback", encode_segment(project)),
                    Some(("application/json", body.to_string())),
                )
                .await?;
            println!(
                "Rolling back {project} from revision {} to revision {} (new revision {}).",
                answer["from_revision"], answer["target_revision"], answer["revision"]
            );
            if *no_wait {
                return Ok(true);
            }
            follow(&api, project, answer["revision"].as_i64(), Duration::from_secs(*timeout)).await
        }
        Command::Scale { project, service, replicas, no_wait, timeout } => {
            let api = Api::new(&cli)?;
            let body = json!({ "service": service, "replicas": replicas });
            let answer = api
                .call(
                    reqwest::Method::POST,
                    &format!("/v1/projects/{}/scale", encode_segment(project)),
                    Some(("application/json", body.to_string())),
                )
                .await?;
            if answer["changed"] == json!(false) {
                println!("Nothing to do: {project}/{service} already has {replicas} replicas.");
                return Ok(true);
            }
            println!(
                "Scaling {project}/{service}: {} -> {} replicas (revision {}).",
                answer["previous_replicas"], answer["replicas"], answer["revision"]
            );
            if *no_wait {
                return Ok(true);
            }
            follow(&api, project, answer["revision"].as_i64(), Duration::from_secs(*timeout)).await
        }
        Command::Restart { project, service, no_wait, timeout } => {
            let api = Api::new(&cli)?;
            let body = match service {
                Some(s) => json!({ "service": s }),
                None => json!({}),
            };
            let answer = api
                .call(
                    reqwest::Method::POST,
                    &format!("/v1/projects/{}/restart", encode_segment(project)),
                    Some(("application/json", body.to_string())),
                )
                .await?;
            let svcs = strings(&answer["services"]).join(", ");
            println!("Restarting {project} ({svcs})...");
            if *no_wait {
                return Ok(true);
            }
            follow(&api, project, answer["revision"].as_i64(), Duration::from_secs(*timeout)).await
        }
        Command::Exec { project, target, command } => {
            let api = Api::new(&cli)?;
            let state = api.get(&format!("/v1/projects/{}", encode_segment(project))).await?;
            let pods = state["pods"].as_array().cloned().unwrap_or_default();
            // Match exact pod id first, otherwise the first running/active pod of the named service/database.
            let pod = pods
                .iter()
                .find(|p| p["id"].as_str() == Some(target.as_str()))
                .or_else(|| {
                    pods.iter().find(|p| {
                        p["service"].as_str() == Some(target.as_str())
                            && p["phase"].as_str() == Some("running")
                            && p["state"].as_str() == Some("active")
                    })
                })
                .or_else(|| pods.iter().find(|p| p["service"].as_str() == Some(target.as_str())))
                .and_then(|p| p["id"].as_str())
                .ok_or_else(|| anyhow!("project {project:?} has no pod or service matching {target:?}"))?;

            let cmd = if command.len() == 1 {
                command[0].clone()
            } else {
                command.iter().map(|arg| shell_quote(arg)).collect::<Vec<_>>().join(" ")
            };
            let answer = api
                .call(
                    reqwest::Method::POST,
                    &format!("/v1/projects/{}/pods/{}/exec", encode_segment(project), encode_segment(pod)),
                    Some(("text/plain", cmd)),
                )
                .await?;
            if let Some(err) = answer["error"].as_str() {
                bail!(err.to_string());
            }
            if let Some(out) = answer["stdout"].as_str() {
                print!("{out}");
            }
            if let Some(err) = answer["stderr"].as_str() {
                eprint!("{err}");
            }
            if answer["timed_out"] == json!(true) {
                bail!("command timed out inside pod {pod}");
            }
            let code = answer["exit_code"].as_i64().unwrap_or(1);
            Ok(code == 0)
        }
        Command::Db { action } => match action {
            DbCommand::Status { project, database } => {
                let api = Api::new(&cli)?;
                let answer = api
                    .get(&format!(
                        "/v1/projects/{}/databases/{}/replication",
                        encode_segment(project),
                        encode_segment(database)
                    ))
                    .await?;
                println!(
                    "{project}/{database} ({}) — read replicas: {}",
                    answer["engine"].as_str().unwrap_or("?"),
                    answer["read_replicas"]
                );
                if let Some(p) = answer["primary"].as_object() {
                    println!(
                        "  primary  pod={}  host={}  phase={}  health={}  role={}",
                        p.get("pod_id").and_then(Value::as_str).unwrap_or("-"),
                        p.get("host").and_then(Value::as_str).unwrap_or("-"),
                        p.get("phase").and_then(Value::as_str).unwrap_or("-"),
                        p.get("health").and_then(Value::as_str).unwrap_or("-"),
                        p.get("role").and_then(Value::as_str).unwrap_or("-"),
                    );
                }
                let replicas = answer["replicas"].as_array().cloned().unwrap_or_default();
                if replicas.is_empty() {
                    println!("  no read replicas running");
                } else {
                    for r in &replicas {
                        let lag_bytes = r["lag_bytes"].as_i64().map(|b| format!("{b} B")).unwrap_or_else(|| "-".into());
                        let lag_secs = r["lag_secs"].as_f64().map(|s| format!("{s:.2} s")).unwrap_or_else(|| "-".into());
                        println!(
                            "  replica#{}  pod={}  host={}  state={}  lag={} ({})",
                            r["index"],
                            r["pod_id"].as_str().unwrap_or("-"),
                            r["host"].as_str().unwrap_or("-"),
                            r["state"].as_str().unwrap_or("-"),
                            lag_bytes,
                            lag_secs,
                        );
                    }
                }
                Ok(true)
            }
            DbCommand::Health { project, database } => {
                let api = Api::new(&cli)?;
                let answer = api
                    .get(&format!(
                        "/v1/projects/{}/databases/{}/health",
                        encode_segment(project),
                        encode_segment(database)
                    ))
                    .await?;
                let engine = answer["engine"].as_str().unwrap_or("?");
                let hd = &answer["health"];
                println!("{project}/{database} ({engine}) on host {}", answer["host"].as_str().unwrap_or("?"));
                for w in strings(&hd["warnings"]) {
                    println!("  WARNING: {w}");
                }
                if engine == "postgres" {
                    let c = &hd["connections"];
                    println!(
                        "  connections: {}/{} ({}%)  active={}  idle={}  idle_in_tx={}",
                        c["total"], c["max_connections"], c["pct"], c["active"], c["idle"], c["idle_in_transaction"]
                    );
                    if let Some(hit) = hd["cache_hit_ratio_pct"].as_f64() {
                        println!("  cache hit:   {hit:.1}%  deadlocks={}", hd["deadlocks"]);
                    }
                    if let Some(slow) = hd["slow_queries"].as_array().filter(|s| !s.is_empty()) {
                        println!("  top slow queries:");
                        for q in slow.iter().take(10) {
                            println!(
                                "    calls={:<6} mean={:<8} total={:<8} {}",
                                q["calls"],
                                format!("{}ms", q["mean_ms"]),
                                format!("{}ms", q["total_ms"]),
                                q["query"].as_str().unwrap_or_default(),
                            );
                        }
                    }
                } else {
                    let m = &hd["memory"];
                    let st = &hd["stats"];
                    println!(
                        "  memory: {} ({}%)  clients={}  ops/s={}  evicted={}",
                        m["used_human"].as_str().unwrap_or("-"),
                        m["pct"],
                        st["connected_clients"],
                        st["ops_per_sec"],
                        m["evicted_keys"]
                    );
                    if let Some(slow) = hd["slowlog"].as_array().filter(|s| !s.is_empty()) {
                        println!("  slowlog:");
                        for s in slow.iter().take(10) {
                            println!("    #{:<4} {:>7}ms  {}", s["id"], s["duration_ms"], s["command"].as_str().unwrap_or_default());
                        }
                    }
                }
                Ok(true)
            }
            DbCommand::Promote { project, database, replica, no_wait, timeout } => {
                let api = Api::new(&cli)?;
                let body = match replica {
                    Some(idx) => json!({ "replica_index": idx }),
                    None => json!({}),
                };
                let answer = api
                    .call(
                        reqwest::Method::POST,
                        &format!(
                            "/v1/projects/{}/databases/{}/promote",
                            encode_segment(project),
                            encode_segment(database)
                        ),
                        Some(("application/json", body.to_string())),
                    )
                    .await?;
                println!(
                    "Promoted replica #{} (pod {} on host {}) to primary for {project}/{database}.",
                    answer["promoted_replica_index"],
                    answer["promoted_pod"].as_str().unwrap_or("?"),
                    answer["promoted_host"].as_str().unwrap_or("?"),
                );
                if *no_wait {
                    return Ok(true);
                }
                follow(&api, project, answer["revision"].as_i64(), Duration::from_secs(*timeout)).await
            }
            DbCommand::Url { project, database, replica, local, address } => {
                let api = std::sync::Arc::new(Api::new(&cli)?);
                let creds = api
                    .get(&format!(
                        "/v1/projects/{}/databases/{}/credentials",
                        encode_segment(project),
                        encode_segment(database)
                    ))
                    .await?;
                let default_port = creds["port"].as_u64().and_then(|p| u16::try_from(p).ok()).unwrap_or(0);
                let target = db_target_service(database, *replica);
                let (bound, handle) = start_db_tunnel(api, project, &target, *address, local.unwrap_or(default_port)).await?;
                let uri = format_db_url(&creds, bound)?;
                println!("{uri}");
                eprintln!("Forwarding {bound} to {project}/{target}. Ctrl-C ends the tunnel.");
                let _ = tokio::signal::ctrl_c().await;
                handle.abort();
                Ok(true)
            }
            DbCommand::Shell { project, database, replica } => {
                let api = std::sync::Arc::new(Api::new(&cli)?);
                let creds = api
                    .get(&format!(
                        "/v1/projects/{}/databases/{}/credentials",
                        encode_segment(project),
                        encode_segment(database)
                    ))
                    .await?;
                let engine = creds["engine"].as_str().unwrap_or_default();
                if !matches!(engine, "postgres" | "redis" | "sqlite") {
                    bail!("unsupported database engine {engine:?}");
                }
                let password = creds["password"].as_str().ok_or_else(|| anyhow!("missing database password"))?;
                let target = db_target_service(database, *replica);
                let (bound, handle) = start_db_tunnel(api, project, &target, std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0).await?;

                if engine == "sqlite" {
                    let url = format!("http://{bound}");
                    let ok = sqlite::shell(&url, password).await;
                    handle.abort();
                    return ok;
                }

                let mut cmd = match engine {
                    "postgres" => {
                        let mut c = tokio::process::Command::new("psql");
                        c.env("PGPASSWORD", password)
                            .args(["-h", "127.0.0.1", "-p", &bound.port().to_string(), "-U", creds["user"].as_str().unwrap_or("app"), "-d", creds["db_name"].as_str().unwrap_or("app")]);
                        c
                    }
                    "redis" => {
                        let mut c = tokio::process::Command::new("redis-cli");
                        c.args(["-h", "127.0.0.1", "-p", &bound.port().to_string(), "--no-auth-warning", "-a", password]);
                        c
                    }
                    other => bail!("unsupported database engine {other:?}"),
                };
                let status = cmd
                    .stdin(std::process::Stdio::inherit())
                    .stdout(std::process::Stdio::inherit())
                    .stderr(std::process::Stdio::inherit())
                    .status()
                    .await
                    .with_context(|| {
                        let tool = if engine == "postgres" { "psql" } else { "redis-cli" };
                        format!("launching `{tool}`; install it locally or use `fyrtal db url {project} {database}` with a GUI client")
                    })?;
                handle.abort();
                Ok(status.success())
            }
            DbCommand::Dump { project, database, replica, format, output } => {
                let api = std::sync::Arc::new(Api::new(&cli)?);
                let creds = api
                    .get(&format!(
                        "/v1/projects/{}/databases/{}/credentials",
                        encode_segment(project),
                        encode_segment(database)
                    ))
                    .await?;
                let engine = creds["engine"].as_str().unwrap_or_default();
                if !matches!(engine, "postgres" | "redis" | "sqlite") {
                    bail!("unsupported database engine {engine:?}");
                }
                let password = creds["password"].as_str().ok_or_else(|| anyhow!("missing database password"))?;
                let target = db_target_service(database, *replica);
                let (bound, handle) = start_db_tunnel(api, project, &target, std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0).await?;

                if engine == "sqlite" {
                    let url = format!("http://{bound}");
                    let res = sqlite::dump(&url, password, output.as_deref()).await;
                    handle.abort();
                    res?;
                    return Ok(true);
                }

                let mut cmd = match engine {
                    "postgres" => {
                        let fmt_flag = match format.as_str() {
                            "plain" | "p" => "-Fp",
                            "custom" | "c" => "-Fc",
                            other => bail!("--format must be `plain` or `custom`, got {other:?}"),
                        };
                        let mut c = tokio::process::Command::new("pg_dump");
                        c.env("PGPASSWORD", password).args([
                            "-h",
                            "127.0.0.1",
                            "-p",
                            &bound.port().to_string(),
                            "-U",
                            creds["user"].as_str().unwrap_or("app"),
                            "-d",
                            creds["db_name"].as_str().unwrap_or("app"),
                            "--no-owner",
                            "--no-acl",
                            fmt_flag,
                        ]);
                        if let Some(out) = output {
                            c.arg("-f").arg(out);
                        }
                        c
                    }
                    "redis" => {
                        let mut c = tokio::process::Command::new("redis-cli");
                        c.args(["-h", "127.0.0.1", "-p", &bound.port().to_string(), "--no-auth-warning", "-a", password, "--rdb"]);
                        match output {
                            Some(out) => {
                                c.arg(out);
                            }
                            None => {
                                c.arg("-");
                            }
                        }
                        c
                    }
                    other => bail!("unsupported database engine {other:?}"),
                };
                let status = cmd
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::inherit())
                    .stderr(std::process::Stdio::inherit())
                    .status()
                    .await
                    .with_context(|| {
                        let tool = if engine == "postgres" { "pg_dump" } else { "redis-cli" };
                        format!("launching `{tool}`; install PostgreSQL/Redis client tools locally to stream dumps")
                    })?;
                handle.abort();
                Ok(status.success())
            }
            DbCommand::Load { project, database, file, custom } => {
                let api = std::sync::Arc::new(Api::new(&cli)?);
                let creds = api
                    .get(&format!(
                        "/v1/projects/{}/databases/{}/credentials",
                        encode_segment(project),
                        encode_segment(database)
                    ))
                    .await?;
                let engine = creds["engine"].as_str().unwrap_or_default();
                if !matches!(engine, "postgres" | "redis" | "sqlite") {
                    bail!("unsupported database engine {engine:?}");
                }
                let password = creds["password"].as_str().ok_or_else(|| anyhow!("missing database password"))?;
                let (bound, handle) = start_db_tunnel(api, project, database, std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0).await?;

                if engine == "sqlite" {
                    let url = format!("http://{bound}");
                    let res = sqlite::load(&url, password, file).await;
                    handle.abort();
                    let n = res?;
                    eprintln!("Loaded {n} statement{}.", if n == 1 { "" } else { "s" });
                    return Ok(true);
                }

                let from_stdin = file.as_os_str() == "-";
                let is_custom = *custom
                    || file
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|ext| matches!(ext.to_ascii_lowercase().as_str(), "dump" | "custom" | "pgdump"));

                let mut cmd = match engine {
                    "postgres" if is_custom => {
                        let mut c = tokio::process::Command::new("pg_restore");
                        c.env("PGPASSWORD", password).args([
                            "-h",
                            "127.0.0.1",
                            "-p",
                            &bound.port().to_string(),
                            "-U",
                            creds["user"].as_str().unwrap_or("app"),
                            "-d",
                            creds["db_name"].as_str().unwrap_or("app"),
                            "--no-owner",
                            "--no-acl",
                        ]);
                        if !from_stdin {
                            c.arg(file);
                        }
                        c
                    }
                    "postgres" => {
                        let mut c = tokio::process::Command::new("psql");
                        c.env("PGPASSWORD", password).args([
                            "-h",
                            "127.0.0.1",
                            "-p",
                            &bound.port().to_string(),
                            "-U",
                            creds["user"].as_str().unwrap_or("app"),
                            "-d",
                            creds["db_name"].as_str().unwrap_or("app"),
                            "-v",
                            "ON_ERROR_STOP=1",
                        ]);
                        if !from_stdin {
                            c.arg("-f").arg(file);
                        }
                        c
                    }
                    "redis" => {
                        let mut c = tokio::process::Command::new("redis-cli");
                        c.args(["-h", "127.0.0.1", "-p", &bound.port().to_string(), "--no-auth-warning", "-a", password, "--pipe"]);
                        if !from_stdin {
                            let f = std::fs::File::open(file).with_context(|| format!("opening {}", file.display()))?;
                            c.stdin(std::process::Stdio::from(f));
                        }
                        c
                    }
                    other => bail!("unsupported database engine {other:?}"),
                };
                if from_stdin {
                    cmd.stdin(std::process::Stdio::inherit());
                }
                let status = cmd
                    .stdout(std::process::Stdio::inherit())
                    .stderr(std::process::Stdio::inherit())
                    .status()
                    .await
                    .context("launching local database client for `fyrtal db load`")?;
                handle.abort();
                Ok(status.success())
            }
            DbCommand::Clone { project, database, target_database, to_project, storage, env, no_wait, timeout } => {
                let api = Api::new(&cli)?;
                let mut body = json!({});
                if let Some(db) = target_database {
                    body["target_database"] = json!(db);
                }
                if let Some(proj) = to_project {
                    body["target_project"] = json!(proj);
                }
                if let Some(st) = storage {
                    body["storage"] = json!(st);
                }
                if let Some(e) = env {
                    body["environment"] = json!(e);
                }
                let answer = api
                    .call(
                        reqwest::Method::POST,
                        &format!(
                            "/v1/projects/{}/databases/{}/clone",
                            encode_segment(project),
                            encode_segment(database)
                        ),
                        Some(("application/json", body.to_string())),
                    )
                    .await?;
                let target_proj = answer["target_project"].as_str().unwrap_or(project);
                let target_db = answer["target_database"].as_str().unwrap_or("?");
                println!(
                    "Cloned {project}/{database} -> {target_proj}/{target_db} via btrfs CoW on host {} (volume {}, revision {}).",
                    answer["host"].as_str().unwrap_or("?"),
                    answer["cloned_volume"].as_str().unwrap_or("?"),
                    answer["revision"],
                );
                if *no_wait {
                    return Ok(true);
                }
                follow(&api, target_proj, answer["revision"].as_i64(), Duration::from_secs(*timeout)).await
            }
        },
        Command::Gitops { action } => match action {
            GitopsCommand::Status { project } => {
                let api = Api::new(&cli)?;
                let answer = api.get(&format!("/v1/projects/{}/gitops", encode_segment(project))).await?;
                if answer["configured"] == json!(false) {
                    println!("{project}: GitOps is not configured.");
                    return Ok(true);
                }
                println!("{project}: {}", answer["sync_status"].as_str().unwrap_or("unknown"));
                println!("  repo:      {} ({} @ {})", answer["repo_url"].as_str().unwrap_or("?"), answer["branch"].as_str().unwrap_or("?"), answer["path"].as_str().unwrap_or("?"));
                println!("  auto_sync: {} (poll every {}s)", answer["auto_sync"], answer["poll_interval_secs"]);
                if let Some(c) = answer["last_commit"].as_str() {
                    println!("  commit:    {c}");
                }
                if let Some(e) = answer["last_error"].as_str() {
                    println!("  error:     {e}");
                }
                Ok(answer["sync_status"] != json!("error"))
            }
            GitopsCommand::Sync { project, dry_run, no_wait, timeout } => {
                let api = Api::new(&cli)?;
                let body = json!({ "apply": !dry_run });
                let answer = api
                    .call(
                        reqwest::Method::POST,
                        &format!("/v1/projects/{}/gitops/sync", encode_segment(project)),
                        Some(("application/json", body.to_string())),
                    )
                    .await?;
                println!(
                    "{project}: {} (commit {})",
                    answer["sync_status"].as_str().unwrap_or("?"),
                    answer["commit"].as_str().unwrap_or("-")
                );
                if answer["deployed"] == json!(true) {
                    println!("  started deploy for revision {}", answer["revision"]);
                    if !*no_wait {
                        return follow(&api, project, answer["revision"].as_i64(), Duration::from_secs(*timeout)).await;
                    }
                } else if *dry_run && answer["in_sync"] == json!(false) {
                    println!("  drift detected (re-run without --dry-run to apply)");
                }
                Ok(true)
            }
        },
        Command::Preview { action } => match action {
            PreviewCommand::Up { spec, slug, clone_db, no_wait, timeout } => {
                let api = Api::new(&cli)?;
                let (_, raw_yaml) = load_spec(spec)?;
                let base_app = Application::parse(&raw_yaml)
                    .map_err(|e| anyhow!("invalid spec:\n  {}", e.0.join("\n  ")))?;
                let preview_app = base_app
                    .for_preview(slug)
                    .map_err(|e| anyhow!("cannot build preview spec: {e}"))?;
                let preview_name = preview_app.name().to_string();
                let preview_env = preview_app.spec.environment.clone();
                let preview_yaml = preview_app
                    .to_yaml()
                    .map_err(|e| anyhow!("{e}"))?;

                if let Some(src) = clone_db {
                    let (src_project, src_db) = src
                        .split_once(':')
                        .ok_or_else(|| anyhow!("--clone-db must be <source_project>:<database>"))?;
                    println!("Cloning database {src_project}/{src_db} into preview {preview_name} ({preview_env})...");
                    let clone_body = json!({
                        "target_project": preview_name,
                        "target_database": src_db,
                        "environment": preview_env,
                    });
                    let _ = api
                        .call(
                            reqwest::Method::POST,
                            &format!(
                                "/v1/projects/{}/databases/{}/clone",
                                encode_segment(src_project),
                                encode_segment(src_db)
                            ),
                            Some(("application/json", clone_body.to_string())),
                        )
                        .await?;
                }

                println!("Deploying preview {preview_name} ({preview_env})...");
                let answer = api
                    .call(
                        reqwest::Method::PUT,
                        &format!("/v1/projects/{}/spec", encode_segment(&preview_name)),
                        Some(("text/plain", preview_yaml)),
                    )
                    .await?;
                if answer["changed"] == json!(false) {
                    println!("Preview {preview_name} is already up to date.");
                    let state = api.get(&format!("/v1/projects/{}", encode_segment(&preview_name))).await?;
                    for h in state["hostnames"].as_array().into_iter().flatten().filter_map(|h| h["hostname"].as_str()) {
                        println!("https://{h}");
                    }
                    return Ok(true);
                }
                if *no_wait {
                    println!("Preview deploy started (revision {}).", answer["revision"]);
                    return Ok(true);
                }
                follow(&api, &preview_name, answer["revision"].as_i64(), Duration::from_secs(*timeout)).await
            }
            PreviewCommand::Down { file, slug, project } => {
                let api = Api::new(&cli)?;
                let target = match (project, slug) {
                    (Some(p), _) => p.clone(),
                    (None, Some(s)) => {
                        let raw = std::fs::read_to_string(file)
                            .with_context(|| format!("reading {}", file.display()))?;
                        let base = Application::parse(&raw)
                            .map_err(|e| anyhow!("invalid spec:\n  {}", e.0.join("\n  ")))?;
                        base.for_preview(s)
                            .map_err(|e| anyhow!("{e}"))?
                            .name()
                            .to_string()
                    }
                    (None, None) => bail!("give either --project <name> or --slug <slug>"),
                };
                let _ = api
                    .call(
                        reqwest::Method::DELETE,
                        &format!("/v1/projects/{}", encode_segment(&target)),
                        None,
                    )
                    .await?;
                println!("Deleted preview environment {target}.");
                Ok(true)
            }
            PreviewCommand::List { base } => {
                let api = Api::new(&cli)?;
                let list = api.get("/v1/projects").await?;
                let prefix = base.as_deref().map(|b| format!("{b}-"));
                let mut found = 0usize;
                for p in list["projects"].as_array().into_iter().flatten() {
                    let name = p["name"].as_str().unwrap_or_default();
                    let env = p["environment"].as_str().unwrap_or_default();
                    if !env.starts_with("preview-") {
                        continue;
                    }
                    if let Some(ref pfx) = prefix {
                        if !name.starts_with(pfx) {
                            continue;
                        }
                    }
                    println!("{name}\t{env}\trev {}", p["revision"]);
                    found += 1;
                }
                if found == 0 {
                    println!("No active preview environments.");
                }
                Ok(true)
            }
        },
        Command::Doctor { project, json: as_json, fail_on } => {
            let api = Api::new(&cli)?;
            let report = api.get(&format!("/v1/projects/{}/doctor", encode_segment(project))).await?;
            if *as_json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let score = report["score"].as_u64().unwrap_or(0);
                let grade = report["grade"].as_str().unwrap_or("?");
                let rev = report["revision"].as_i64().unwrap_or(0);
                let sum = &report["summary"];
                println!("Fyrtal Doctor — {project} (rev {rev})");
                println!(
                    "  Health score: {score}/100 (Grade {grade})  |  {} critical, {} warning, {} info",
                    sum["critical"].as_u64().unwrap_or(0),
                    sum["warning"].as_u64().unwrap_or(0),
                    sum["info"].as_u64().unwrap_or(0),
                );
                let savings = sum["total_monthly_savings"].as_f64().unwrap_or(0.0);
                if savings > 0.0 {
                    println!(
                        "  Potential savings: {:.2} {}/month",
                        savings,
                        sum["currency"].as_str().unwrap_or("EUR")
                    );
                }
                let findings = report["findings"].as_array().cloned().unwrap_or_default();
                if findings.is_empty() {
                    println!("\n  All checks passed.");
                } else {
                    println!();
                    for f in &findings {
                        let sev = f["severity"].as_str().unwrap_or("info").to_uppercase();
                        let cat = f["category"].as_str().unwrap_or("");
                        let title = f["title"].as_str().unwrap_or("");
                        let rem = f["remediation"].as_str().unwrap_or("");
                        println!("  [{sev:<8}] ({cat}) {title}");
                        println!("             -> {rem}");
                    }
                }
            }
            let critical = report["summary"]["critical"].as_u64().unwrap_or(0);
            let warning = report["summary"]["warning"].as_u64().unwrap_or(0);
            let failed = match fail_on.as_deref() {
                Some("critical") => critical > 0,
                Some("warning") => critical > 0 || warning > 0,
                Some(other) => bail!("--fail-on must be `warning` or `critical`, got {other:?}"),
                None => false,
            };
            Ok(!failed)
        }
        Command::Resolve { project, image, json: as_json } => {
            let api = Api::new(&cli)?;
            let path = format!("/v1/projects/{}/images/resolve", encode_segment(project));
            let answer = api
                .call(
                    reqwest::Method::POST,
                    &path,
                    Some(("application/json", json!({ "image": image }).to_string())),
                )
                .await?;
            if *as_json {
                println!("{}", serde_json::to_string_pretty(&answer)?);
            } else {
                println!("{}", answer["pinned"].as_str().unwrap_or_default());
                if let Some(platforms) = answer["platforms"].as_array() {
                    let list: Vec<&str> = platforms.iter().filter_map(Value::as_str).collect();
                    if !list.is_empty() {
                        eprintln!("platforms: {}", list.join(", "));
                    }
                }
            }
            Ok(true)
        }
        Command::Translate { file, project, extra, image } => {
            let read = |path: &PathBuf| std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()));
            let mut body = json!({ "project": project, "main": read(file)? });
            if let Some(extra) = extra {
                body["extra"] = json!(read(extra)?);
            }
            if let Some(image) = image {
                body["image"] = json!(image);
            }
            let api = Api::new(&cli)?;
            let answer = api.call(reqwest::Method::POST, "/v1/import", Some(("application/json", body.to_string()))).await?;
            // The spec alone goes to standard output, so it can be redirected into a file.
            print!("{}", answer["spec"].as_str().unwrap_or_default());
            for note in answer["notes"].as_array().into_iter().flatten() {
                let about = note["about"].as_str().map(|a| format!("{a}: ")).unwrap_or_default();
                eprintln!("{}: {about}{}", note["level"].as_str().unwrap_or("note"), note["text"].as_str().unwrap_or_default());
            }
            let secrets: Vec<&str> = answer["secrets"].as_array().into_iter().flatten().filter_map(|s| s["name"].as_str()).collect();
            if !secrets.is_empty() {
                eprintln!("secrets to set before the first deploy: {}", secrets.join(", "));
            }
            Ok(true)
        }
    }
}

/// Installs the Post-Quantum-first `aws-lc-rs` TLS provider matching `fyrtal_pki::tls::pqc_public_provider`.
fn install_pq_public_provider() {
    use rustls::crypto::aws_lc_rs::{self, cipher_suite, kx_group};
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::SECP256R1MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
    ];
    provider.cipher_suites = vec![
        cipher_suite::TLS13_AES_256_GCM_SHA384,
        cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        cipher_suite::TLS13_AES_128_GCM_SHA256,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    ];
    let _ = provider.install_default();
}

fn main() {
    install_pq_public_provider();
    let cli = Cli::parse();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("starting the runtime");
    match runtime.block_on(run(cli)) {
        Ok(true) => {}
        Ok(false) => std::process::exit(1),
        Err(e) => {
            eprintln!("fyrtal: {e:#}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: BTreeMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        move |name: &str| map.get(name).cloned()
    }

    #[test]
    fn placeholders_take_their_values() {
        let values = with(&[("GITHUB_SHA", "abc123"), ("REGISTRY", "ghcr.io/acme")]);
        assert_eq!(substitute("image: ${REGISTRY}/web:${GITHUB_SHA}\n", &values).unwrap(), "image: ghcr.io/acme/web:abc123\n");
        assert_eq!(substitute("no placeholders, a $ sign and $HOME stay", &values).unwrap(), "no placeholders, a $ sign and $HOME stay");
        assert_eq!(substitute("price: $${GITHUB_SHA} and $$", &values).unwrap(), "price: ${GITHUB_SHA} and $");
        assert_eq!(substitute("", &values).unwrap(), "");
    }

    #[test]
    fn a_placeholder_without_a_value_is_an_error_that_names_its_line() {
        let error = substitute("a: 1\nimage: web:${TAG}\nb: ${OTHER}\n", &with(&[])).unwrap_err().to_string();
        assert!(error.contains("${TAG} on line 2") && error.contains("${OTHER} on line 3"), "{error}");
        // An empty value was given on purpose; it is a value.
        assert_eq!(substitute("x: \"${EMPTY}\"", &with(&[("EMPTY", "")])).unwrap(), "x: \"\"");
    }

    #[test]
    fn what_is_not_a_name_is_refused() {
        for bad in ["${}", "${1ST}", "${a b}", "${a-b}"] {
            assert!(substitute(bad, &with(&[])).is_err(), "{bad}");
        }
        // An opening that never closes on its line is left as it is.
        assert_eq!(substitute("echo ${unclosed\n", &with(&[])).unwrap(), "echo ${unclosed\n");
    }

    #[test]
    fn values_are_given_as_name_and_value() {
        let sets = parse_sets(&["TAG=1.2".to_string(), "URL=a=b".to_string()]).unwrap();
        assert_eq!((sets["TAG"].as_str(), sets["URL"].as_str()), ("1.2", "a=b"));
        assert!(parse_sets(&["TAG".to_string()]).is_err());
    }

    #[test]
    fn the_command_line_is_well_formed() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn shell_quoting_escapes_spaces_and_single_quotes() {
        assert_eq!(shell_quote("ls"), "ls");
        assert_eq!(shell_quote("-la"), "-la");
        assert_eq!(shell_quote("hello world"), "'hello world'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
    }

    #[test]
    fn parses_plan_deploy_and_preview_commands() {
        assert!(Cli::try_parse_from(["fyrtal", "plan", "--file", "fyrtal.yaml"]).is_ok());
        assert!(Cli::try_parse_from(["fyrtal", "deploy", "--file", "fyrtal.yaml"]).is_ok());
        assert!(Cli::try_parse_from(["fyrtal", "preview", "up", "--file", "fyrtal.yaml", "--slug", "pr-42"]).is_ok());
    }
}
