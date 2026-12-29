//! GitOps reconciliation engine: polls Git repositories over HTTPS and accepts
//! push webhooks from GitHub, GitLab, Gitea/Forgejo, or raw HTTPS spec URLs.
//!
//! No `git` binary is required, so standalone `fyrtal-control` stays a single
//! static musl executable. Every outbound fetch goes through [`crate::outbound`]
//! for SSRF protection.

use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use fyrtal_spec::app::Application;
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::api::{user, Actor, ApiError, ApiResult, AppState, READ, WRITE};
use crate::{db, deploy};

const FETCH_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_SPEC_BYTES: usize = 512 * 1024;
const POLL_TICK: Duration = Duration::from_secs(10);

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/projects/{name}/gitops", get(get_source).put(put_source).delete(delete_source))
        .route("/v1/projects/{name}/gitops/sync", post(sync_source))
        .route("/v1/gitops/webhook/{project_id}", post(webhook))
}

fn token_context(project: Uuid) -> String {
    format!("gitops-token:{project}")
}

fn webhook_secret_context(project: Uuid) -> String {
    format!("gitops-webhook-secret:{project}")
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    SystemRandom::new().fill(&mut buf).expect("system random");
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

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

fn encode_path(path: &str) -> String {
    path.trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .map(encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn sha256_short(bytes: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    digest.as_ref().iter().take(6).map(|b| format!("{b:02x}")).collect()
}

/// How a configured repository URL maps to HTTPS fetch endpoints.
#[derive(Debug, PartialEq, Eq)]
enum Provider {
    GitHub { owner: String, repo: String },
    GitLab { origin: String, project_path: String },
    Gitea { origin: String, owner: String, repo: String },
    RawUrl { url: String },
}

fn classify_repo(repo_url: &str) -> Result<Provider, String> {
    let parsed = reqwest::Url::parse(repo_url).map_err(|_| format!("{repo_url:?} is not a URL"))?;
    let host = parsed.host_str().ok_or("repository URL has no host")?.to_ascii_lowercase();
    let origin = match parsed.port() {
        Some(port) => format!("{}://{host}:{port}", parsed.scheme()),
        None => format!("{}://{host}", parsed.scheme()),
    };
    let raw_path = parsed.path().trim_matches('/');
    if raw_path.ends_with(".yaml") || raw_path.ends_with(".yml") || raw_path.contains("/raw/") || raw_path.contains("/-/raw/") {
        return Ok(Provider::RawUrl { url: repo_url.to_string() });
    }
    let clean_path = raw_path.strip_suffix(".git").unwrap_or(raw_path).trim_matches('/');
    let parts: Vec<&str> = clean_path.split('/').filter(|s| !s.is_empty()).collect();
    if host == "github.com" {
        if parts.len() < 2 {
            return Err("GitHub repository URL must look like https://github.com/owner/repo".into());
        }
        return Ok(Provider::GitHub {
            owner: parts[0].to_string(),
            repo: parts[1].to_string(),
        });
    }
    if host == "gitlab.com" || host.contains("gitlab") {
        if parts.len() < 2 {
            return Err("GitLab repository URL must look like https://gitlab.com/group/project".into());
        }
        return Ok(Provider::GitLab {
            origin,
            project_path: parts.join("/"),
        });
    }
    if parts.len() == 2 {
        return Ok(Provider::Gitea {
            origin,
            owner: parts[0].to_string(),
            repo: parts[1].to_string(),
        });
    }
    Ok(Provider::RawUrl { url: repo_url.to_string() })
}

struct FetchedSpec {
    commit: String,
    spec: String,
}

async fn read_capped_text(response: reqwest::Response, label: &str) -> Result<String, String> {
    if !response.status().is_success() {
        return Err(format!("{label} answered HTTP {}", response.status()));
    }
    let bytes = response.bytes().await.map_err(|e| format!("reading {label}: {e}"))?;
    if bytes.len() > MAX_SPEC_BYTES {
        return Err(format!("spec exceeds maximum size of {} KiB", MAX_SPEC_BYTES / 1024));
    }
    String::from_utf8(bytes.to_vec()).map_err(|_| format!("{label} did not return valid UTF-8"))
}

async fn fetch_spec(repo_url: &str, branch: &str, path: &str, token: Option<&str>) -> Result<FetchedSpec, String> {
    let provider = classify_repo(repo_url)?;
    let enc_path = encode_path(path);
    let enc_branch = encode_segment(branch);

    match provider {
        Provider::GitHub { owner, repo } => {
            let commit_url = format!("https://api.github.com/repos/{owner}/{repo}/commits/{enc_branch}");
            let client = crate::outbound::client_for(&commit_url, FETCH_TIMEOUT).await?;
            let mut commit_req = client
                .get(&commit_url)
                .header("Accept", "application/vnd.github.sha")
                .header("X-GitHub-Api-Version", "2022-11-28");
            if let Some(tok) = token {
                commit_req = commit_req.bearer_auth(tok);
            }
            let commit_resp = commit_req.send().await.map_err(|e| format!("reaching GitHub API: {e}"))?;
            if commit_resp.status().is_success() {
                let commit = commit_resp.text().await.unwrap_or_default().trim().to_string();
                let ref_arg = if commit.is_empty() { enc_branch.clone() } else { encode_segment(&commit) };
                let content_url = format!("https://api.github.com/repos/{owner}/{repo}/contents/{enc_path}?ref={ref_arg}");
                let mut content_req = client
                    .get(&content_url)
                    .header("Accept", "application/vnd.github.raw+json")
                    .header("X-GitHub-Api-Version", "2022-11-28");
                if let Some(tok) = token {
                    content_req = content_req.bearer_auth(tok);
                }
                let content_resp = content_req.send().await.map_err(|e| format!("fetching spec from GitHub: {e}"))?;
                let spec = read_capped_text(content_resp, "GitHub contents API").await?;
                let sha = if commit.is_empty() { sha256_short(spec.as_bytes()) } else { commit };
                return Ok(FetchedSpec { commit: sha, spec });
            }
            // Fallback for unauthenticated rate-limited public repos: raw.githubusercontent.com
            if token.is_none() {
                let raw_url = format!("https://raw.githubusercontent.com/{owner}/{repo}/{enc_branch}/{enc_path}");
                let raw_client = crate::outbound::client_for(&raw_url, FETCH_TIMEOUT).await?;
                let resp = raw_client.get(&raw_url).send().await.map_err(|e| format!("fetching raw GitHub spec: {e}"))?;
                let spec = read_capped_text(resp, "raw.githubusercontent.com").await?;
                let commit = sha256_short(spec.as_bytes());
                return Ok(FetchedSpec { commit, spec });
            }
            Err(format!("GitHub API answered HTTP {}", commit_resp.status()))
        }
        Provider::GitLab { origin, project_path } => {
            let enc_proj = encode_segment(&project_path);
            let enc_file = encode_segment(path.trim_start_matches('/'));
            let url = format!("{origin}/api/v4/projects/{enc_proj}/repository/files/{enc_file}/raw?ref={enc_branch}");
            let client = crate::outbound::client_for(&url, FETCH_TIMEOUT).await?;
            let mut req = client.get(&url);
            if let Some(tok) = token {
                req = req.header("PRIVATE-TOKEN", tok);
            }
            let resp = req.send().await.map_err(|e| format!("fetching spec from GitLab: {e}"))?;
            let commit_hdr = resp
                .headers()
                .get("x-gitlab-last-commit-id")
                .or_else(|| resp.headers().get("x-gitlab-commit-id"))
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let spec = read_capped_text(resp, "GitLab API").await?;
            let commit = commit_hdr.filter(|s| !s.is_empty()).unwrap_or_else(|| sha256_short(spec.as_bytes()));
            Ok(FetchedSpec { commit, spec })
        }
        Provider::Gitea { origin, owner, repo } => {
            let url = format!("{origin}/api/v1/repos/{owner}/{repo}/raw/{enc_path}?ref={enc_branch}");
            let client = crate::outbound::client_for(&url, FETCH_TIMEOUT).await?;
            let mut req = client.get(&url);
            if let Some(tok) = token {
                req = req.header("Authorization", format!("token {tok}"));
            }
            let resp = req.send().await.map_err(|e| format!("fetching spec from {origin}: {e}"))?;
            let spec = read_capped_text(resp, &origin).await?;
            let commit = sha256_short(spec.as_bytes());
            Ok(FetchedSpec { commit, spec })
        }
        Provider::RawUrl { url } => {
            let client = crate::outbound::client_for(&url, FETCH_TIMEOUT).await?;
            let mut req = client.get(&url);
            if let Some(tok) = token {
                req = req.bearer_auth(tok);
            }
            let resp = req.send().await.map_err(|e| format!("fetching {url}: {e}"))?;
            let etag = resp
                .headers()
                .get(reqwest::header::ETAG)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim_matches('"').to_string());
            let spec = read_capped_text(resp, &url).await?;
            let commit = etag.filter(|s| !s.is_empty()).unwrap_or_else(|| sha256_short(spec.as_bytes()));
            Ok(FetchedSpec { commit, spec })
        }
    }
}

/// Verifies a GitHub/Gitea `X-Hub-Signature-256: sha256=<hex>` header or a
/// GitLab `X-Gitlab-Token: <secret>` header in constant time.
pub fn verify_webhook_headers(headers: &HeaderMap, secret: &str, body: &[u8]) -> bool {
    if let Some(sig) = headers.get("x-hub-signature-256").and_then(|v| v.to_str().ok()) {
        if let Some(hex_sig) = sig.strip_prefix("sha256=") {
            if let Some(sig_bytes) = decode_hex(hex_sig.trim()) {
                let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
                return ring::hmac::verify(&key, body, &sig_bytes).is_ok();
            }
        }
        return false;
    }
    if let Some(tok) = headers.get("x-gitlab-token").and_then(|v| v.to_str().ok()) {
        return crate::api::same(tok.trim(), secret);
    }
    false
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    let (chunks, rem) = hex.as_bytes().as_chunks::<2>();
    if !rem.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(chunks.len());
    for pair in chunks {
        let s = std::str::from_utf8(pair).ok()?;
        out.push(u8::from_str_radix(s, 16).ok()?);
    }
    Some(out)
}

/// Returns `false` if the webhook payload explicitly names a push to a different branch.
fn webhook_matches_branch(payload: &Value, expected_branch: &str) -> bool {
    let Some(ref_str) = payload.get("ref").and_then(Value::as_str) else {
        return true;
    };
    match ref_str.strip_prefix("refs/heads/") {
        Some(branch) => branch == expected_branch,
        None => true,
    }
}

fn webhook_url_for(state: &AppState, project_id: Uuid) -> String {
    match state.console_hostname.as_deref() {
        Some(host) => format!("https://{host}/v1/gitops/webhook/{project_id}"),
        None => format!("/v1/gitops/webhook/{project_id}"),
    }
}

struct SyncResult {
    sync_status: String,
    commit: Option<String>,
    in_sync: bool,
    deployed: bool,
    revision: Option<i32>,
    deploy: Option<i64>,
    error: Option<String>,
    last_spec: Option<String>,
    live_spec: Option<String>,
}

/// Prevents AI agent tokens (`fya_...`) from configuring, removing, or applying
/// GitOps sources, which would otherwise bypass the human approval gate on
/// destructive changes in `PUT /v1/projects/{name}/spec`.
fn reject_agent(actor: &Actor, action: &str) -> ApiResult<()> {
    if actor.agent {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            format!("AI agent tokens cannot {action}; submit spec changes through PUT /v1/projects/{{name}}/spec so destructive changes go through human approval"),
        ));
    }
    Ok(())
}

/// Fetches the Git spec for `project_id`, updates `gitops_sources`, and if
/// `apply` is true and drift exists (or the last deploy failed), applies it.
async fn sync_project(
    state: &AppState,
    project_id: Uuid,
    apply: bool,
    actor_name: &str,
    actor_token: Option<Uuid>,
    actor: Option<&Actor>,
) -> Result<SyncResult, ApiError> {
    let row = sqlx::query(
        "SELECT g.repo_url, g.branch, g.path, g.token_sealed, g.auto_sync,
                p.org_id, p.name AS project_name, p.revision,
                (SELECT r.spec FROM revisions r WHERE r.project_id = p.id AND r.number = p.revision) AS live_spec
         FROM gitops_sources g
         JOIN projects p ON p.id = g.project_id
         WHERE g.project_id = $1",
    )
    .bind(project_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "GitOps is not configured for this project"))?;

    let repo_url: String = row.get("repo_url");
    let branch: String = row.get("branch");
    let path: String = row.get("path");
    let token_sealed: Option<String> = row.get("token_sealed");
    let org_id: Uuid = row.get("org_id");
    let project_name: String = row.get("project_name");
    let live_spec: Option<String> = row.get("live_spec");

    let token = match token_sealed {
        Some(sealed) => state
            .master
            .open(&sealed, &token_context(project_id))
            .ok()
            .and_then(|b| String::from_utf8(b).ok()),
        None => None,
    };

    let fetched = match fetch_spec(&repo_url, &branch, &path, token.as_deref()).await {
        Ok(f) => f,
        Err(err) => {
            let _ = sqlx::query(
                "UPDATE gitops_sources
                 SET sync_status = 'error', last_error = $2, last_checked_at = now()
                 WHERE project_id = $1",
            )
            .bind(project_id)
            .bind(&err)
            .execute(&state.pool)
            .await;
            return Ok(SyncResult {
                sync_status: "error".into(),
                commit: None,
                in_sync: false,
                deployed: false,
                revision: None,
                deploy: None,
                error: Some(err),
                last_spec: None,
                live_spec,
            });
        }
    };

    let app = match Application::parse(&fetched.spec) {
        Ok(app) => {
            if app.name() != project_name {
                let msg = format!("spec metadata.name is {:?} but project is {project_name:?}", app.name());
                let _ = sqlx::query(
                    "UPDATE gitops_sources
                     SET sync_status = 'error', last_commit = $2, last_spec = $3, last_error = $4, last_checked_at = now()
                     WHERE project_id = $1",
                )
                .bind(project_id)
                .bind(&fetched.commit)
                .bind(&fetched.spec)
                .bind(&msg)
                .execute(&state.pool)
                .await;
                return Ok(SyncResult {
                    sync_status: "error".into(),
                    commit: Some(fetched.commit),
                    in_sync: false,
                    deployed: false,
                    revision: None,
                    deploy: None,
                    error: Some(msg),
                    last_spec: Some(fetched.spec),
                    live_spec,
                });
            }
            app
        }
        Err(e) => {
            let msg = format!("invalid spec in Git: {}", e.0.join("; "));
            let _ = sqlx::query(
                "UPDATE gitops_sources
                 SET sync_status = 'error', last_commit = $2, last_spec = $3, last_error = $4, last_checked_at = now()
                 WHERE project_id = $1",
            )
            .bind(project_id)
            .bind(&fetched.commit)
            .bind(&fetched.spec)
            .bind(&msg)
            .execute(&state.pool)
            .await;
            return Ok(SyncResult {
                sync_status: "error".into(),
                commit: Some(fetched.commit),
                in_sync: false,
                deployed: false,
                revision: None,
                deploy: None,
                error: Some(msg),
                last_spec: Some(fetched.spec),
                live_spec,
            });
        }
    };

    let in_sync = live_spec.as_deref().is_some_and(|s| s.trim() == fetched.spec.trim());
    if in_sync || !apply {
        let status = if in_sync { "synced" } else { "out_of_sync" };
        sqlx::query(
            "UPDATE gitops_sources
             SET sync_status = $2, last_commit = $3, last_spec = $4, last_error = NULL, last_checked_at = now()
             WHERE project_id = $1",
        )
        .bind(project_id)
        .bind(status)
        .bind(&fetched.commit)
        .bind(&fetched.spec)
        .execute(&state.pool)
        .await?;
        return Ok(SyncResult {
            sync_status: status.into(),
            commit: Some(fetched.commit),
            in_sync,
            deployed: false,
            revision: None,
            deploy: None,
            error: None,
            last_spec: Some(fetched.spec),
            live_spec,
        });
    }

    if let Some(actor) = actor {
        let caps = crate::rbac::caps(state, actor).await?;
        crate::rbac::allow(actor, &caps, &app.spec.environment, "developer")?;
    }

    // Apply the new spec inside a project-locked transaction.
    let mut tx = state.pool.begin().await?;
    deploy::lock_project(&mut tx, org_id, &project_name).await?;
    let project_row = sqlx::query("SELECT id, host_id, revision, placement FROM projects WHERE id = $1")
        .bind(project_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("project {project_name:?} was deleted")))?;
    let project = deploy::Project::from_row(&project_row);

    if deploy::running_deploy(&mut tx, project.id).await?.is_some() {
        tx.rollback().await?;
        let msg = "a deploy is already running; skipping GitOps apply until it finishes".to_string();
        sqlx::query(
            "UPDATE gitops_sources
             SET sync_status = 'out_of_sync', last_commit = $2, last_spec = $3, last_error = $4, last_checked_at = now()
             WHERE project_id = $1",
        )
        .bind(project_id)
        .bind(&fetched.commit)
        .bind(&fetched.spec)
        .bind(&msg)
        .execute(&state.pool)
        .await?;
        return Ok(SyncResult {
            sync_status: "out_of_sync".into(),
            commit: Some(fetched.commit),
            in_sync: false,
            deployed: false,
            revision: None,
            deploy: None,
            error: Some(msg),
            last_spec: Some(fetched.spec),
            live_spec,
        });
    }

    // Check database safety & missing secrets before deploying.
    if let Some(running) = deploy::current_spec(&mut tx, &project).await?.and_then(|t| Application::parse(&t).ok()) {
        let problems = app.unsafe_database_changes(&running);
        if !problems.is_empty() {
            tx.rollback().await?;
            let msg = format!("unsafe database change: {}", problems.join("; "));
            sqlx::query(
                "UPDATE gitops_sources
                 SET sync_status = 'error', last_commit = $2, last_spec = $3, last_error = $4, last_checked_at = now()
                 WHERE project_id = $1",
            )
            .bind(project_id)
            .bind(&fetched.commit)
            .bind(&fetched.spec)
            .bind(&msg)
            .execute(&state.pool)
            .await?;
            return Ok(SyncResult {
                sync_status: "error".into(),
                commit: Some(fetched.commit),
                in_sync: false,
                deployed: false,
                revision: None,
                deploy: None,
                error: Some(msg),
                last_spec: Some(fetched.spec),
                live_spec,
            });
        }
    }

    let known = deploy::secret_versions(&mut tx, project.id).await?;
    let missing: Vec<String> = app
        .spec
        .secrets
        .iter()
        .filter(|s| !known.contains_key(*s))
        .cloned()
        .collect();
    if !missing.is_empty() {
        tx.rollback().await?;
        let msg = format!("missing secrets: {}", missing.join(", "));
        sqlx::query(
            "UPDATE gitops_sources
             SET sync_status = 'error', last_commit = $2, last_spec = $3, last_error = $4, last_checked_at = now()
             WHERE project_id = $1",
        )
        .bind(project_id)
        .bind(&fetched.commit)
        .bind(&fetched.spec)
        .bind(&msg)
        .execute(&state.pool)
        .await?;
        return Ok(SyncResult {
            sync_status: "error".into(),
            commit: Some(fetched.commit),
            in_sync: false,
            deployed: false,
            revision: None,
            deploy: None,
            error: Some(msg),
            last_spec: Some(fetched.spec),
            live_spec,
        });
    }

    if let Err(err) = state.hooks.may_deploy(&mut tx, org_id).await {
        tx.rollback().await?;
        let msg = err.message().to_string();
        sqlx::query(
            "UPDATE gitops_sources
             SET sync_status = 'error', last_commit = $2, last_spec = $3, last_error = $4, last_checked_at = now()
             WHERE project_id = $1",
        )
        .bind(project_id)
        .bind(&fetched.commit)
        .bind(&fetched.spec)
        .bind(&msg)
        .execute(&state.pool)
        .await?;
        return Ok(SyncResult {
            sync_status: "error".into(),
            commit: Some(fetched.commit),
            in_sync: false,
            deployed: false,
            revision: None,
            deploy: None,
            error: Some(msg),
            last_spec: Some(fetched.spec),
            live_spec,
        });
    }

    let new_revision: i32 = sqlx::query("SELECT COALESCE(max(number), 0) + 1 FROM revisions WHERE project_id = $1")
        .bind(project.id)
        .fetch_one(&mut *tx)
        .await?
        .get(0);
    sqlx::query("INSERT INTO revisions (project_id, number, spec, created_by) VALUES ($1, $2, $3, $4)")
        .bind(project.id)
        .bind(new_revision)
        .bind(&fetched.spec)
        .bind(actor_token)
        .execute(&mut *tx)
        .await?;

    let request = deploy::Request {
        reason: "gitops",
        run_jobs: true,
        move_to: None,
        actor: actor_name,
    };
    let placed = match deploy::start_deploy(&mut tx, state, &project, &project_name, &app, new_revision, request).await {
        Ok(placed) => placed,
        Err(err) => {
            tx.rollback().await?;
            let msg = err.message().to_string();
            sqlx::query(
                "UPDATE gitops_sources
                 SET sync_status = 'error', last_commit = $2, last_spec = $3, last_error = $4, last_checked_at = now()
                 WHERE project_id = $1",
            )
            .bind(project_id)
            .bind(&fetched.commit)
            .bind(&fetched.spec)
            .bind(&msg)
            .execute(&state.pool)
            .await?;
            return Ok(SyncResult {
                sync_status: "error".into(),
                commit: Some(fetched.commit),
                in_sync: false,
                deployed: false,
                revision: None,
                deploy: None,
                error: Some(msg),
                last_spec: Some(fetched.spec),
                live_spec,
            });
        }
    };

    crate::scheduler::sync(&mut tx, project.id, &app).await?;
    sqlx::query(
        "UPDATE pending_approvals
         SET state = 'superseded', decided_by = $2, decided_at = now()
         WHERE project_id = $1 AND state = 'pending'",
    )
    .bind(project.id)
    .bind(actor_name)
    .execute(&mut *tx)
    .await?;
    db::bump_for_project(&mut tx, project.id).await?;
    sqlx::query(
        "UPDATE gitops_sources
         SET sync_status = 'synced', last_commit = $2, last_spec = $3, last_error = NULL,
             last_checked_at = now(), last_synced_at = now()
         WHERE project_id = $1",
    )
    .bind(project_id)
    .bind(&fetched.commit)
    .bind(&fetched.spec)
    .execute(&mut *tx)
    .await?;
    db::audit(
        &mut tx,
        actor_token,
        actor_name,
        "gitops.sync",
        &project_name,
        json!({ "commit": fetched.commit, "revision": new_revision, "deploy": placed.deploy }),
    )
    .await?;
    tx.commit().await?;
    state.changed.notify_waiters();
    state.rollout.notify_one();
    state.certificates.notify_one();

    Ok(SyncResult {
        sync_status: "synced".into(),
        commit: Some(fetched.commit),
        in_sync: true,
        deployed: true,
        revision: Some(new_revision),
        deploy: Some(placed.deploy),
        error: None,
        last_spec: Some(fetched.spec),
        live_spec,
    })
}

async fn get_source(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult<Json<Value>> {
    let (_, org) = user(&state, &headers, READ).await?;
    let project = sqlx::query(
        "SELECT p.id, (SELECT r.spec FROM revisions r WHERE r.project_id = p.id AND r.number = p.revision) AS live_spec
         FROM projects p WHERE p.org_id = $1 AND p.name = $2",
    )
    .bind(org)
    .bind(&name)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no project named {name:?}")))?;
    let project_id: Uuid = project.get("id");
    let live_spec: Option<String> = project.get("live_spec");

    let row = sqlx::query(
        "SELECT repo_url, branch, path, token_sealed IS NOT NULL AS has_token, auto_sync, poll_interval_secs,
                last_commit, last_spec, sync_status, last_error,
                extract(epoch FROM last_checked_at)::double precision AS last_checked_at,
                extract(epoch FROM last_synced_at)::double precision AS last_synced_at,
                updated_by
         FROM gitops_sources WHERE project_id = $1",
    )
    .bind(project_id)
    .fetch_optional(&state.pool)
    .await?;

    let Some(r) = row else {
        return Ok(Json(json!({ "configured": false, "project": name, "project_id": project_id })));
    };
    let last_spec: Option<String> = r.get("last_spec");
    let in_sync = match (&last_spec, &live_spec) {
        (Some(git), Some(live)) => git.trim() == live.trim(),
        _ => false,
    };
    Ok(Json(json!({
        "configured": true,
        "project": name,
        "project_id": project_id,
        "repo_url": r.get::<String, _>("repo_url"),
        "branch": r.get::<String, _>("branch"),
        "path": r.get::<String, _>("path"),
        "has_token": r.get::<bool, _>("has_token"),
        "auto_sync": r.get::<bool, _>("auto_sync"),
        "poll_interval_secs": r.get::<i32, _>("poll_interval_secs"),
        "sync_status": r.get::<String, _>("sync_status"),
        "in_sync": in_sync,
        "last_commit": r.get::<Option<String>, _>("last_commit"),
        "last_spec": last_spec,
        "live_spec": live_spec,
        "last_error": r.get::<Option<String>, _>("last_error"),
        "last_checked_at": r.get::<Option<f64>, _>("last_checked_at"),
        "last_synced_at": r.get::<Option<f64>, _>("last_synced_at"),
        "updated_by": r.get::<String, _>("updated_by"),
        "webhook_url": webhook_url_for(&state, project_id),
    })))
}

#[derive(Deserialize)]
struct PutSourceBody {
    repo_url: String,
    #[serde(default = "default_branch")]
    branch: String,
    #[serde(default = "default_path")]
    path: String,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    clear_token: bool,
    #[serde(default)]
    auto_sync: bool,
    #[serde(default = "default_poll_interval")]
    poll_interval_secs: i32,
    #[serde(default)]
    rotate_webhook_secret: bool,
}

fn default_branch() -> String {
    "main".to_string()
}

fn default_path() -> String {
    "fyrtal.yaml".to_string()
}

fn default_poll_interval() -> i32 {
    60
}

async fn put_source(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<PutSourceBody>,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, WRITE).await?;
    reject_agent(&actor, "configure GitOps sources")?;
    let repo_url = body.repo_url.trim().to_string();
    crate::outbound::check_url(&repo_url).map_err(|e| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, e))?;
    classify_repo(&repo_url).map_err(|e| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, e))?;

    let branch = body.branch.trim().to_string();
    if branch.is_empty() || branch.len() > 200 || branch.contains("..") {
        return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "branch must be a non-empty Git branch or tag name"));
    }
    let path = body.path.trim().trim_start_matches('/').to_string();
    if path.is_empty() || path.len() > 300 || path.split('/').any(|s| s == ".." || s == ".") {
        return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "path must be a relative file path inside the repository"));
    }
    let poll_interval = body.poll_interval_secs.clamp(15, 86_400);

    let mut tx = state.pool.begin().await?;
    deploy::lock_project(&mut tx, org, &name).await?;
    let project_id: Uuid = sqlx::query("SELECT id FROM projects WHERE org_id = $1 AND name = $2")
        .bind(org)
        .bind(&name)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no project named {name:?}")))?
        .get(0);

    let existing = sqlx::query("SELECT token_sealed, webhook_secret_sealed FROM gitops_sources WHERE project_id = $1")
        .bind(project_id)
        .fetch_optional(&mut *tx)
        .await?;

    let token_sealed: Option<String> = if body.clear_token {
        None
    } else if let Some(tok) = body.token.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(
            state
                .master
                .seal(tok.as_bytes(), &token_context(project_id))
                .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, format!("sealing token: {e}")))?,
        )
    } else {
        existing.as_ref().and_then(|r| r.get("token_sealed"))
    };

    let (webhook_secret_sealed, revealed_secret) = match (&existing, body.rotate_webhook_secret) {
        (Some(row), false) => (row.get::<String, _>("webhook_secret_sealed"), None),
        _ => {
            let secret = random_hex(24);
            let sealed = state
                .master
                .seal(secret.as_bytes(), &webhook_secret_context(project_id))
                .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, format!("sealing webhook secret: {e}")))?;
            (sealed, Some(secret))
        }
    };

    sqlx::query(
        "INSERT INTO gitops_sources
            (project_id, repo_url, branch, path, token_sealed, webhook_secret_sealed, auto_sync, poll_interval_secs, updated_by, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now())
         ON CONFLICT (project_id) DO UPDATE SET
            repo_url = EXCLUDED.repo_url,
            branch = EXCLUDED.branch,
            path = EXCLUDED.path,
            token_sealed = EXCLUDED.token_sealed,
            webhook_secret_sealed = EXCLUDED.webhook_secret_sealed,
            auto_sync = EXCLUDED.auto_sync,
            poll_interval_secs = EXCLUDED.poll_interval_secs,
            updated_by = EXCLUDED.updated_by,
            updated_at = now()",
    )
    .bind(project_id)
    .bind(&repo_url)
    .bind(&branch)
    .bind(&path)
    .bind(&token_sealed)
    .bind(&webhook_secret_sealed)
    .bind(body.auto_sync)
    .bind(poll_interval)
    .bind(&actor.name)
    .execute(&mut *tx)
    .await?;

    db::audit(
        &mut tx,
        Some(actor.token_id),
        &actor.name,
        "gitops.configure",
        &name,
        json!({ "repo_url": repo_url, "branch": branch, "path": path, "auto_sync": body.auto_sync, "poll_interval_secs": poll_interval }),
    )
    .await?;
    tx.commit().await?;

    Ok(Json(json!({
        "configured": true,
        "project": name,
        "project_id": project_id,
        "repo_url": repo_url,
        "branch": branch,
        "path": path,
        "has_token": token_sealed.is_some(),
        "auto_sync": body.auto_sync,
        "poll_interval_secs": poll_interval,
        "webhook_url": webhook_url_for(&state, project_id),
        "webhook_secret": revealed_secret,
    })))
}

async fn delete_source(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, WRITE).await?;
    reject_agent(&actor, "remove GitOps sources")?;
    let mut tx = state.pool.begin().await?;
    deploy::lock_project(&mut tx, org, &name).await?;
    let project_id: Uuid = sqlx::query("SELECT id FROM projects WHERE org_id = $1 AND name = $2")
        .bind(org)
        .bind(&name)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no project named {name:?}")))?
        .get(0);

    sqlx::query("DELETE FROM gitops_sources WHERE project_id = $1")
        .bind(project_id)
        .execute(&mut *tx)
        .await?;
    db::audit(&mut tx, Some(actor.token_id), &actor.name, "gitops.delete", &name, json!({})).await?;
    tx.commit().await?;
    Ok(Json(json!({ "project": name, "deleted": true })))
}

#[derive(Deserialize, Default)]
struct SyncBody {
    #[serde(default = "default_true")]
    apply: bool,
}

fn default_true() -> bool {
    true
}

async fn sync_source(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    body: Option<Json<SyncBody>>,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, WRITE).await?;
    let apply = body.map(|Json(b)| b.apply).unwrap_or(true);
    if apply {
        reject_agent(&actor, "apply GitOps syncs")?;
    }
    let project_id: Uuid = sqlx::query("SELECT id FROM projects WHERE org_id = $1 AND name = $2")
        .bind(org)
        .bind(&name)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no project named {name:?}")))?
        .get(0);

    let res = sync_project(&state, project_id, apply, &actor.name, Some(actor.token_id), Some(&actor)).await?;
    Ok(Json(json!({
        "project": name,
        "sync_status": res.sync_status,
        "commit": res.commit,
        "in_sync": res.in_sync,
        "deployed": res.deployed,
        "revision": res.revision,
        "deploy": res.deploy,
        "error": res.error,
        "last_spec": res.last_spec,
        "live_spec": res.live_spec,
    })))
}

async fn webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(project_id): Path<Uuid>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let row = sqlx::query("SELECT branch, webhook_secret_sealed, auto_sync FROM gitops_sources WHERE project_id = $1")
        .bind(project_id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "unknown GitOps webhook"))?;

    let branch: String = row.get("branch");
    let secret_sealed: String = row.get("webhook_secret_sealed");
    let auto_sync: bool = row.get("auto_sync");
    let secret = state
        .master
        .open(&secret_sealed, &webhook_secret_context(project_id))
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or_else(|| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "cannot verify webhook secret"))?;

    if !verify_webhook_headers(&headers, &secret, &body) {
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "invalid webhook signature"));
    }

    let payload: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    if headers.get("x-github-event").and_then(|v| v.to_str().ok()) == Some("ping") {
        return Ok(Json(json!({ "ok": true, "event": "ping" })));
    }
    if !webhook_matches_branch(&payload, &branch) {
        return Ok(Json(json!({ "ok": true, "ignored": true, "reason": "different branch" })));
    }

    let res = sync_project(&state, project_id, auto_sync, "gitops-webhook", None, None).await?;
    Ok(Json(json!({
        "ok": true,
        "sync_status": res.sync_status,
        "commit": res.commit,
        "in_sync": res.in_sync,
        "deployed": res.deployed,
        "revision": res.revision,
        "error": res.error,
    })))
}

/// Background polling loop; wrap in [`crate::leader::run_as_leader`] so only
/// the active HA leader polls Git repositories.
pub async fn run(state: AppState) {
    loop {
        tokio::time::sleep(POLL_TICK).await;
        let rows = match sqlx::query(
            "SELECT project_id, auto_sync
             FROM gitops_sources
             WHERE last_checked_at IS NULL
                OR last_checked_at + make_interval(secs => poll_interval_secs) <= now()
             ORDER BY last_checked_at NULLS FIRST
             LIMIT 10",
        )
        .fetch_all(&state.pool)
        .await
        {
            Ok(rows) => rows,
            Err(e) => {
                eprintln!("fyrtal-control: gitops poll query failed: {e}");
                continue;
            }
        };
        for row in rows {
            let project_id: Uuid = row.get("project_id");
            let auto_sync: bool = row.get("auto_sync");
            if let Err(e) = sync_project(&state, project_id, auto_sync, "gitops-poll", None, None).await {
                eprintln!("fyrtal-control: gitops poll for {project_id} failed: {}", e.message());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn classifies_github_gitlab_gitea_and_raw_urls() {
        assert_eq!(
            classify_repo("https://github.com/acme/shop.git").unwrap(),
            Provider::GitHub {
                owner: "acme".into(),
                repo: "shop".into(),
            }
        );
        assert_eq!(
            classify_repo("https://gitlab.com/acme/platform/shop").unwrap(),
            Provider::GitLab {
                origin: "https://gitlab.com".into(),
                project_path: "acme/platform/shop".into(),
            }
        );
        assert_eq!(
            classify_repo("https://git.company.example/team/app").unwrap(),
            Provider::Gitea {
                origin: "https://git.company.example".into(),
                owner: "team".into(),
                repo: "app".into(),
            }
        );
        assert_eq!(
            classify_repo("https://cdn.example.com/specs/shop.yaml").unwrap(),
            Provider::RawUrl {
                url: "https://cdn.example.com/specs/shop.yaml".into(),
            }
        );
    }

    #[test]
    fn verifies_github_hmac_and_gitlab_token_headers() {
        let secret = "super-secret-key";
        let body = br#"{"ref":"refs/heads/main"}"#;
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
        let tag = ring::hmac::sign(&key, body);
        let sig = format!("sha256={}", tag.as_ref().iter().map(|b| format!("{b:02x}")).collect::<String>());

        let mut gh = HeaderMap::new();
        gh.insert("x-hub-signature-256", HeaderValue::from_str(&sig).unwrap());
        assert!(verify_webhook_headers(&gh, secret, body));
        assert!(!verify_webhook_headers(&gh, "wrong", body));

        let mut gl = HeaderMap::new();
        gl.insert("x-gitlab-token", HeaderValue::from_static(secret));
        assert!(verify_webhook_headers(&gl, secret, body));
        assert!(!verify_webhook_headers(&gl, "wrong", body));

        assert!(!verify_webhook_headers(&HeaderMap::new(), secret, body));
    }

    #[test]
    fn matches_webhook_branch_refs() {
        assert!(webhook_matches_branch(&json!({ "ref": "refs/heads/main" }), "main"));
        assert!(!webhook_matches_branch(&json!({ "ref": "refs/heads/staging" }), "main"));
        assert!(webhook_matches_branch(&json!({}), "main"));
    }

    #[test]
    fn rejects_agent_gitops_mutations_and_blocks_target_environment_escalation() {
        let agent = Actor::for_test("developer", true);
        let human = Actor::for_test("developer", false);
        assert_eq!(reject_agent(&agent, "apply GitOps syncs").unwrap_err().status(), StatusCode::FORBIDDEN);
        assert!(reject_agent(&human, "apply GitOps syncs").is_ok());

        let caps = std::collections::BTreeMap::from([("production".to_string(), "viewer".to_string())]);
        let prod_spec = Application::parse(
            "apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: shop
spec:
  zone: fsn1
  environment: production
  services:
    web: { image: ghcr.io/acme/web:1, port: 8080 }
",
        )
        .unwrap();
        let staging_spec = Application::parse(
            "apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: shop
spec:
  zone: fsn1
  environment: staging
  services:
    web: { image: ghcr.io/acme/web:1, port: 8080 }
",
        )
        .unwrap();
        assert_eq!(
            crate::rbac::allow(&human, &caps, &prod_spec.spec.environment, "developer").unwrap_err().status(),
            StatusCode::FORBIDDEN
        );
        assert!(crate::rbac::allow(&human, &caps, &staging_spec.spec.environment, "developer").is_ok());
    }
}
