//! Day-to-day database developer ergonomics:
//! - Authenticated credentials retrieval for `fyrtal db url` / `shell` / `dump` / `load`
//! - Schema & stats overview (`GET /v1/projects/{name}/databases/{database}/overview`)
//! - Safe SQL & Redis query explorer (`POST /v1/projects/{name}/databases/{database}/query`)
//! - Instant copy-on-write btrfs database cloning / branching
//!   (`POST /v1/projects/{name}/databases/{database}/clone`)

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use fyrtal_spec::app::{read_replica_service_name, AppSpec, Application, Database, Engine, Metadata, API_VERSION, KIND};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::api::{user, ApiError, ApiResult, AppState, OWNER, READ};
use crate::{db, deploy};

const MAX_QUERY_BYTES: usize = 32 * 1024;
const MAX_RETURNED_ROWS: usize = 500;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/projects/{name}/databases/{database}/credentials", get(credentials))
        .route("/v1/projects/{name}/databases/{database}/overview", get(overview))
        .route("/v1/projects/{name}/databases/{database}/health", get(health_diagnostics))
        .route("/v1/projects/{name}/databases/{database}/cancel-query", post(cancel_query))
        .route("/v1/projects/{name}/databases/{database}/query", post(run_query))
        .route("/v1/projects/{name}/databases/{database}/clone", post(clone_database))
}

fn shell_quote(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', "'\\''"))
}

/// Loads project id, running spec, and the requested `Database` definition.
async fn load_project_db(
    state: &AppState,
    org: Uuid,
    name: &str,
    database: &str,
) -> ApiResult<(Uuid, i32, Application, Database)> {
    let row = sqlx::query(
        "SELECT p.id, p.revision,
                (SELECT r.spec FROM revisions r WHERE r.project_id = p.id AND r.number = p.revision) AS spec
         FROM projects p WHERE p.org_id = $1 AND p.name = $2",
    )
    .bind(org)
    .bind(name)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no project named {name:?}")))?;
    let project_id: Uuid = row.get("id");
    let revision: i32 = row.get("revision");
    let spec_text: String = row
        .get::<Option<String>, _>("spec")
        .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "this project has no running spec"))?;
    let app = Application::parse(&spec_text)
        .map_err(|e| ApiError::with_problems(StatusCode::UNPROCESSABLE_ENTITY, "running spec cannot be parsed", e.0))?;
    let db_spec = app
        .spec
        .databases
        .get(database)
        .cloned()
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("project {name:?} has no database {database:?}")))?;
    Ok((project_id, revision, app, db_spec))
}

/// Finds an active pod for `database` (or its read replica when `prefer_replica` is true).
async fn find_db_pod(state: &AppState, project_id: Uuid, database: &str, prefer_replica: bool) -> ApiResult<(String, Uuid, String)> {
    let service = if prefer_replica {
        read_replica_service_name(database)
    } else {
        database.to_string()
    };
    let row = sqlx::query(
        "SELECT p.id, p.host_id, h.name AS host
         FROM pods p JOIN hosts h ON h.id = p.host_id
         WHERE p.project_id = $1 AND p.service = $2 AND p.state = 'active'
         ORDER BY p.idx LIMIT 1",
    )
    .bind(project_id)
    .bind(&service)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            if prefer_replica {
                format!("no active read replica pod is running for database {database:?}")
            } else {
                format!("no active pod is running for database {database:?}")
            },
        )
    })?;
    Ok((row.get("id"), row.get("host_id"), row.get("host")))
}

/// Decrypts the generated password of `database` in `project_id`.
async fn read_database_password(state: &AppState, project_id: Uuid, database: &str) -> ApiResult<String> {
    let sealed_key: Option<String> = sqlx::query("SELECT secret_key FROM projects WHERE id = $1")
        .bind(project_id)
        .fetch_optional(&state.pool)
        .await?
        .and_then(|r| r.get(0));
    let sealed_key = sealed_key.ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "this project has no secret key"))?;
    let key = deploy::open_project_key(state, project_id, &sealed_key)?;
    let secret_name = deploy::database_password_name(database);
    let sealed_pw: Option<String> = sqlx::query("SELECT value FROM internal_secrets WHERE project_id = $1 AND name = $2")
        .bind(project_id)
        .bind(&secret_name)
        .fetch_optional(&state.pool)
        .await?
        .map(|r| r.get(0));
    let sealed_pw = sealed_pw.ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no credentials stored for database {database:?}")))?;
    let bytes = key
        .open(&sealed_pw, &deploy::internal_context(project_id, &secret_name))
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "cannot decrypt database credentials"))?;
    String::from_utf8(bytes).map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "corrupted database credentials"))
}

// ---------- 1. Credentials (for `fyrtal db url`, `shell`, `dump`, `load`) ----------

async fn credentials(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, database)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, OWNER).await?;
    let (project_id, _, app, db_spec) = load_project_db(&state, org, &name, &database).await?;
    crate::rbac::allow(&actor, &crate::rbac::caps(&state, &actor).await?, &app.spec.environment, "owner")?;

    let password = read_database_password(&state, project_id, &database).await?;
    let mut tx = state.pool.begin().await?;
    db::audit(
        &mut tx,
        Some(actor.token_id),
        &actor.name,
        "database.credentials",
        &format!("{name}/{database}"),
        json!({ "engine": db_spec.engine.as_str() }),
    )
    .await?;
    tx.commit().await?;

    let (port, user_name, db_name) = match db_spec.engine {
        Engine::Postgres => (5432u16, Some("app"), Some("app")),
        Engine::Redis => (6379u16, None, None),
        Engine::Sqlite => (fyrtal_spec::app::SQLITE_PORT, None, None),
    };
    // A SQLite database is entered with a token, not the password the token is made from.
    let password = match db_spec.engine {
        Engine::Sqlite => crate::sqlite::token(&password, false),
        Engine::Postgres | Engine::Redis => password,
    };
    Ok(Json(json!({
        "project": name,
        "database": database,
        "engine": db_spec.engine.as_str(),
        "version": db_spec.version(),
        "port": port,
        "user": user_name,
        "db_name": db_name,
        "password": password,
        "read_replicas": db_spec.read_replicas,
    })))
}

// ---------- 2. Schema & Stats Overview ----------

fn parse_redis_overview(stdout: &str) -> Value {
    let mut version = String::new();
    let mut used_memory: Option<u64> = None;
    let mut used_memory_human = String::new();
    let mut maxmemory: Option<u64> = None;
    let mut connected_clients: Option<u64> = None;
    let mut hits: u64 = 0;
    let mut misses: u64 = 0;
    let mut evicted_keys: u64 = 0;
    let mut keyspace: Vec<Value> = Vec::new();

    for line in stdout.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else { continue };
        match k {
            "redis_version" => version = v.to_string(),
            "used_memory" => used_memory = v.parse().ok(),
            "used_memory_human" => used_memory_human = v.to_string(),
            "maxmemory" => maxmemory = v.parse().ok(),
            "connected_clients" => connected_clients = v.parse().ok(),
            "keyspace_hits" => hits = v.parse().unwrap_or(0),
            "keyspace_misses" => misses = v.parse().unwrap_or(0),
            "evicted_keys" => evicted_keys = v.parse().unwrap_or(0),
            db if db.starts_with("db") && db[2..].bytes().all(|b| b.is_ascii_digit()) => {
                let mut keys: u64 = 0;
                let mut expires: u64 = 0;
                for part in v.split(',') {
                    if let Some((pk, pv)) = part.split_once('=') {
                        match pk {
                            "keys" => keys = pv.parse().unwrap_or(0),
                            "expires" => expires = pv.parse().unwrap_or(0),
                            _ => {}
                        }
                    }
                }
                keyspace.push(json!({ "db": db, "keys": keys, "expires": expires }));
            }
            _ => {}
        }
    }
    let total_lookups = hits.saturating_add(misses);
    let hit_ratio = (total_lookups > 0).then(|| ((hits as f64 / total_lookups as f64) * 1000.0).round() / 10.0);
    let total_keys: u64 = keyspace.iter().filter_map(|k| k["keys"].as_u64()).sum();
    json!({
        "version": version,
        "used_memory_bytes": used_memory,
        "used_memory_human": used_memory_human,
        "maxmemory_bytes": maxmemory,
        "connected_clients": connected_clients,
        "hit_ratio_pct": hit_ratio,
        "evicted_keys": evicted_keys,
        "total_keys": total_keys,
        "keyspace": keyspace,
    })
}

async fn overview(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, database)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let (_, org) = user(&state, &headers, READ).await?;
    let (project_id, _, _, db_spec) = load_project_db(&state, org, &name, &database).await?;
    let (pod_id, host_id, host_name) = find_db_pod(&state, project_id, &database, false).await?;

    match db_spec.engine {
        Engine::Sqlite => {
            let failed = |why: String| ApiError::new(StatusCode::BAD_GATEWAY, format!("database overview failed: {why}"));
            let asked = vec![
                crate::sqlite::execute("SELECT sqlite_version()"),
                crate::sqlite::execute("SELECT page_count * page_size FROM pragma_page_count(), pragma_page_size()"),
                crate::sqlite::execute(
                    "SELECT name, type FROM sqlite_schema WHERE type IN ('table', 'view') \
                     AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' AND name NOT LIKE 'libsql\\_%' ESCAPE '\\' ORDER BY name LIMIT 100",
                ),
            ];
            let results = crate::sqlite::ask(&state.requests, host_id, &pod_id, true, asked, 15).await.map_err(failed)?;
            let first = |i: usize| -> ApiResult<String> {
                let (_, rows, _) = results.get(i).map(crate::sqlite::rows_of).unwrap_or_else(|| Err("no answer".to_string())).map_err(failed)?;
                Ok(rows.first().and_then(|r| r.first()).cloned().unwrap_or_default())
            };
            let version = first(0)?;
            let size_bytes: u64 = first(1)?.parse().unwrap_or(0);
            let (_, listed, _) = results.get(2).map(crate::sqlite::rows_of).unwrap_or_else(|| Err("no answer".to_string())).map_err(failed)?;
            // Counting rows reads every table: done only while the whole database is small,
            // and only for real tables (views can be expensive or recursive).
            let table_indices: Vec<usize> = listed
                .iter()
                .enumerate()
                .filter(|(_, row)| row.get(1).map(String::as_str) == Some("table") && !row.is_empty())
                .map(|(i, _)| i)
                .collect();
            let mut counts: Vec<Option<u64>> = vec![None; listed.len()];
            if size_bytes <= 256 * 1024 * 1024 && !table_indices.is_empty() {
                let asked = table_indices
                    .iter()
                    .map(|&i| crate::sqlite::execute(&format!("SELECT count(*) FROM {}", crate::sqlite::quoted(&listed[i][0]))))
                    .collect();
                if let Ok(counted) = crate::sqlite::ask(&state.requests, host_id, &pod_id, true, asked, 15).await {
                    for (&i, r) in table_indices.iter().zip(counted.iter()) {
                        counts[i] = crate::sqlite::rows_of(r)
                            .ok()
                            .and_then(|(_, rows, _)| rows.first().and_then(|r| r.first()).and_then(|n| n.parse().ok()));
                    }
                }
            }
            let tables: Vec<Value> = listed
                .iter()
                .enumerate()
                .filter_map(|(i, row)| {
                    let name = row.first()?;
                    Some(json!({ "schema": "main", "name": name, "kind": row.get(1), "rows_est": counts[i] }))
                })
                .collect();
            Ok(Json(json!({
                "project": name,
                "database": database,
                "engine": "sqlite",
                "pod_id": pod_id,
                "host": host_name,
                "stats": { "version": version, "size_bytes": size_bytes, "tables": tables },
            })))
        }
        Engine::Postgres => {
            let sql = r#"SELECT json_build_object(
                'version', current_setting('server_version'),
                'size_bytes', pg_database_size(current_database()),
                'max_connections', current_setting('max_connections')::int,
                'connections_total', (SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()),
                'connections_active', (SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND state = 'active'),
                'connections_idle', (SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND state = 'idle'),
                'cache_hit_ratio_pct', (
                    SELECT CASE WHEN (blks_hit + blks_read) > 0
                           THEN round((blks_hit::numeric * 100.0) / (blks_hit + blks_read), 1)
                           ELSE NULL END
                    FROM pg_stat_database WHERE datname = current_database()
                ),
                'extensions', COALESCE((
                    SELECT json_agg(e) FROM (
                        SELECT extname AS name, extversion AS version
                        FROM pg_extension
                        WHERE extname <> 'plpgsql'
                        ORDER BY extname
                    ) e
                ), '[]'::json),
                'tables', COALESCE((
                    SELECT json_agg(t) FROM (
                        SELECT schemaname AS schema,
                               relname AS name,
                               n_live_tup AS rows_est,
                               pg_total_relation_size(relid) AS total_bytes,
                               pg_indexes_size(relid) AS index_bytes
                        FROM pg_stat_user_tables
                        ORDER BY pg_total_relation_size(relid) DESC, schemaname, relname
                        LIMIT 100
                    ) t
                ), '[]'::json)
            )::text;"#;
            let b64 = base64::engine::general_purpose::STANDARD.encode(sql.as_bytes());
            let cmd = format!("printf '%s' {b64} | base64 -d | psql -U app -d app -At");
            let ans = state
                .requests
                .exec_on_pod(host_id, &pod_id, &cmd, 15)
                .await
                .ok_or_else(|| ApiError::new(StatusCode::GATEWAY_TIMEOUT, "database host did not respond in time"))?;
            if ans["exit_code"].as_i64() != Some(0) {
                let err = ans["stderr"].as_str().or(ans["error"].as_str()).unwrap_or("query failed").trim();
                return Err(ApiError::new(StatusCode::BAD_GATEWAY, format!("database overview failed: {err}")));
            }
            let parsed: Value = serde_json::from_str(ans["stdout"].as_str().unwrap_or("{}").trim()).unwrap_or_else(|_| json!({}));
            Ok(Json(json!({
                "project": name,
                "database": database,
                "engine": "postgres",
                "pod_id": pod_id,
                "host": host_name,
                "stats": parsed,
            })))
        }
        Engine::Redis => {
            let cmd = "redis-cli --no-auth-warning -a \"$REDIS_PASSWORD\" INFO";
            let ans = state
                .requests
                .exec_on_pod(host_id, &pod_id, cmd, 10)
                .await
                .ok_or_else(|| ApiError::new(StatusCode::GATEWAY_TIMEOUT, "database host did not respond in time"))?;
            if ans["exit_code"].as_i64() != Some(0) {
                let err = ans["stderr"].as_str().or(ans["error"].as_str()).unwrap_or("INFO failed").trim();
                return Err(ApiError::new(StatusCode::BAD_GATEWAY, format!("redis overview failed: {err}")));
            }
            let stats = parse_redis_overview(ans["stdout"].as_str().unwrap_or_default());
            Ok(Json(json!({
                "project": name,
                "database": database,
                "engine": "redis",
                "pod_id": pod_id,
                "host": host_name,
                "stats": stats,
            })))
        }
    }
}

// ---------- 3. SQL & Redis Query Explorer ----------

#[derive(Deserialize)]
struct QueryBody {
    query: String,
    #[serde(default = "default_true")]
    read_only: bool,
    #[serde(default)]
    replica: bool,
}

fn default_true() -> bool {
    true
}

/// Minimal RFC-4180 CSV parser for `psql --csv` output. Handles quoted values,
/// doubled quotes (`""`), commas, and embedded newlines cleanly.
pub fn parse_csv_rows(input: &str) -> Vec<Vec<String>> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
        } else {
            match c {
                '"' if field.is_empty() => in_quotes = true,
                ',' => {
                    row.push(std::mem::take(&mut field));
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut row));
                }
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut row));
                }
                other => field.push(other),
            }
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

/// Splits a Redis CLI command line into tokens, supporting single and double quotes.
pub fn parse_redis_tokens(input: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();
    let mut has_token = false;

    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else if c == '\\' && q == '"' {
                    if let Some(escaped) = chars.next() {
                        cur.push(escaped);
                    }
                } else {
                    cur.push(c);
                }
            }
            None => match c {
                '\'' | '"' => {
                    quote = Some(c);
                    has_token = true;
                }
                c if c.is_whitespace() => {
                    if has_token {
                        tokens.push(std::mem::take(&mut cur));
                        has_token = false;
                    }
                }
                other => {
                    cur.push(other);
                    has_token = true;
                }
            },
        }
    }
    if quote.is_some() {
        return Err("unclosed quote in Redis command".into());
    }
    if has_token {
        tokens.push(cur);
    }
    Ok(tokens)
}

/// Checks whether a parsed Redis command is strictly read-only.
pub fn is_redis_read_only(tokens: &[String]) -> bool {
    let Some(cmd) = tokens.first().map(|s| s.to_ascii_uppercase()) else {
        return false;
    };
    let sub = tokens.get(1).map(|s| s.to_ascii_uppercase());
    match cmd.as_str() {
        "PING" | "ECHO" | "INFO" | "DBSIZE" | "SCAN" | "HSCAN" | "SSCAN" | "ZSCAN" | "TYPE" | "TTL" | "PTTL"
        | "EXISTS" | "GET" | "MGET" | "STRLEN" | "GETRANGE" | "HGET" | "HGETALL" | "HKEYS" | "HVALS" | "HLEN"
        | "HMGET" | "HEXISTS" | "LRANGE" | "LLEN" | "LINDEX" | "SMEMBERS" | "SCARD" | "SISMEMBER" | "ZRANGE"
        | "ZREVRANGE" | "ZCARD" | "ZSCORE" | "ZCOUNT" | "ZLEXCOUNT" | "ZRANGEBYSCORE" | "TIME" | "LASTSAVE"
        | "OBJECT" | "XLEN" | "XRANGE" | "XREVRANGE" | "XINFO" | "KEYS" | "RANDOMKEY" => true,
        "CONFIG" => matches!(sub.as_deref(), Some("GET")),
        "MEMORY" => matches!(sub.as_deref(), Some("USAGE" | "STATS" | "DOCTOR" | "MALLOC-STATS")),
        "SLOWLOG" => matches!(sub.as_deref(), Some("GET" | "LEN")),
        "CLIENT" => matches!(sub.as_deref(), Some("LIST" | "INFO" | "ID" | "GETNAME")),
        _ => false,
    }
}

async fn run_query(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, database)): Path<(String, String)>,
    Json(body): Json<QueryBody>,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, OWNER).await?;
    let (project_id, _, app, db_spec) = load_project_db(&state, org, &name, &database).await?;
    crate::rbac::allow(&actor, &crate::rbac::caps(&state, &actor).await?, &app.spec.environment, "owner")?;

    let query = body.query.trim();
    if query.is_empty() || query.len() > MAX_QUERY_BYTES || query.contains('\0') {
        return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "query must be between 1 byte and 32 KiB"));
    }
    if body.replica && !body.read_only {
        return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "queries routed to a read replica must be read-only"));
    }
    let use_replica = body.replica && db_spec.read_replicas > 0;
    let (pod_id, host_id, _) = find_db_pod(&state, project_id, &database, use_replica).await?;

    // Audit before executing so every interactive query is on record.
    let mut tx = state.pool.begin().await?;
    let preview: String = query.chars().take(240).collect();
    db::audit(
        &mut tx,
        Some(actor.token_id),
        &actor.name,
        "database.query",
        &format!("{name}/{database}"),
        json!({ "engine": db_spec.engine.as_str(), "read_only": body.read_only, "replica": use_replica, "preview": preview }),
    )
    .await?;
    tx.commit().await?;

    let started = Instant::now();
    match db_spec.engine {
        Engine::Sqlite => {
            // A read-only query is asked with a token the server lets only read.
            let answer = crate::sqlite::ask(&state.requests, host_id, &pod_id, body.read_only, vec![crate::sqlite::execute(query)], 20)
                .await
                .and_then(|results| results.first().map(crate::sqlite::rows_of).unwrap_or_else(|| Err("the database's server gave no answer".to_string())));
            let duration_ms = started.elapsed().as_millis() as u64;
            let (columns, rows, affected) = match answer {
                Ok(answer) => answer,
                Err(error) => {
                    return Ok(Json(json!({
                        "ok": false, "engine": "sqlite", "read_only": body.read_only, "pod_id": pod_id, "duration_ms": duration_ms, "error": error,
                    })))
                }
            };
            let total_rows = rows.len();
            let rows: Vec<Vec<String>> = rows.into_iter().take(MAX_RETURNED_ROWS).collect();
            let mut answer = json!({
                "ok": true, "engine": "sqlite", "read_only": body.read_only, "pod_id": pod_id, "duration_ms": duration_ms,
                "columns": columns, "rows": rows, "row_count": total_rows, "truncated": total_rows > MAX_RETURNED_ROWS,
            });
            if columns.is_empty() {
                answer["message"] = json!(format!("Done. {affected} row{} changed.", if affected == 1 { "" } else { "s" }));
            }
            Ok(Json(answer))
        }
        Engine::Postgres => {
            let mut wrapped = String::from("SET statement_timeout = '15s';\n");
            if body.read_only {
                wrapped.push_str("SET default_transaction_read_only = on;\n");
            }
            wrapped.push_str(query);
            wrapped.push('\n');
            let b64 = base64::engine::general_purpose::STANDARD.encode(wrapped.as_bytes());
            // `-q` suppresses the `SET` command tags so stdout contains only the user's result.
            let cmd = format!("printf '%s' {b64} | base64 -d | psql -U app -d app -q -v ON_ERROR_STOP=1 --csv");
            let ans = state
                .requests
                .exec_on_pod(host_id, &pod_id, &cmd, 20)
                .await
                .ok_or_else(|| ApiError::new(StatusCode::GATEWAY_TIMEOUT, "database host did not respond in time"))?;
            let duration_ms = started.elapsed().as_millis() as u64;
            let exit_code = ans["exit_code"].as_i64();
            let stdout = ans["stdout"].as_str().unwrap_or_default();
            let stderr = ans["stderr"].as_str().unwrap_or_default();
            let exec_truncated = ans["truncated"].as_bool().unwrap_or(false);
            if exit_code != Some(0) {
                let err_msg = ans["error"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| stderr.trim());
                return Ok(Json(json!({
                    "ok": false,
                    "engine": "postgres",
                    "read_only": body.read_only,
                    "pod_id": pod_id,
                    "duration_ms": duration_ms,
                    "error": if err_msg.is_empty() { "query failed" } else { err_msg },
                })));
            }
            let parsed = parse_csv_rows(stdout);
            if parsed.is_empty() {
                return Ok(Json(json!({
                    "ok": true,
                    "engine": "postgres",
                    "read_only": body.read_only,
                    "pod_id": pod_id,
                    "duration_ms": duration_ms,
                    "columns": [],
                    "rows": [],
                    "row_count": 0,
                    "truncated": false,
                    "message": "Query completed with no rows returned.",
                })));
            }
            let columns = parsed[0].clone();
            let total_rows = parsed.len().saturating_sub(1);
            let rows: Vec<Vec<String>> = parsed.into_iter().skip(1).take(MAX_RETURNED_ROWS).collect();
            let truncated = exec_truncated || total_rows > MAX_RETURNED_ROWS;
            Ok(Json(json!({
                "ok": true,
                "engine": "postgres",
                "read_only": body.read_only,
                "pod_id": pod_id,
                "duration_ms": duration_ms,
                "columns": columns,
                "rows": rows,
                "row_count": total_rows,
                "truncated": truncated,
            })))
        }
        Engine::Redis => {
            let tokens = parse_redis_tokens(query).map_err(|e| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, e))?;
            if tokens.is_empty() {
                return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "empty Redis command"));
            }
            if body.read_only && !is_redis_read_only(&tokens) {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    format!("Redis command {:?} is blocked in read-only mode; unlock read-write mode to execute it", tokens[0]),
                ));
            }
            let args = tokens.iter().map(|t| shell_quote(t)).collect::<Vec<_>>().join(" ");
            let cmd = format!("redis-cli --no-auth-warning -a \"$REDIS_PASSWORD\" {args}");
            let ans = state
                .requests
                .exec_on_pod(host_id, &pod_id, &cmd, 15)
                .await
                .ok_or_else(|| ApiError::new(StatusCode::GATEWAY_TIMEOUT, "database host did not respond in time"))?;
            let duration_ms = started.elapsed().as_millis() as u64;
            let exit_code = ans["exit_code"].as_i64();
            let stdout = ans["stdout"].as_str().unwrap_or_default();
            let stderr = ans["stderr"].as_str().unwrap_or_default();
            if exit_code != Some(0) {
                let err_msg = ans["error"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| stderr.trim());
                return Ok(Json(json!({
                    "ok": false,
                    "engine": "redis",
                    "read_only": body.read_only,
                    "pod_id": pod_id,
                    "duration_ms": duration_ms,
                    "error": if err_msg.is_empty() { "Redis command failed" } else { err_msg },
                })));
            }
            Ok(Json(json!({
                "ok": true,
                "engine": "redis",
                "read_only": body.read_only,
                "pod_id": pod_id,
                "duration_ms": duration_ms,
                "output": stdout,
                "truncated": ans["truncated"].as_bool().unwrap_or(false),
            })))
        }
    }
}

// ---------- 4. Instant Copy-on-Write Btrfs Database Cloning / Branching ----------

#[derive(Deserialize)]
struct CloneBody {
    /// Name of the cloned database inside the target project.
    #[serde(default)]
    target_database: Option<String>,
    /// Target project name (defaults to the source project; created automatically if new).
    #[serde(default)]
    target_project: Option<String>,
    /// Optional storage size override (must be >= source storage).
    #[serde(default)]
    storage: Option<String>,
    /// Optional environment when creating a brand-new target project (defaults to `staging`).
    #[serde(default)]
    environment: Option<String>,
}

/// Produces the updated `Application` spec for the target project of a database clone.
/// Cloned databases start with `read_replicas: 0` and `backup: None` so branches/staging
/// clones never overwrite production S3 backups or WAL archives.
pub fn build_cloned_app(
    source_app: &Application,
    source_db: &Database,
    existing_target: Option<&Application>,
    target_project_name: &str,
    target_database: &str,
    storage_override: Option<&str>,
    new_project_env: &str,
) -> Result<Application, String> {
    let mut cloned_db = source_db.clone();
    cloned_db.read_replicas = 0;
    cloned_db.backup = None;
    cloned_db.pooler = None;
    if let Some(st) = storage_override {
        let src_mb = fyrtal_spec::app::parse_size_mb(&source_db.storage)?;
        let dst_mb = fyrtal_spec::app::parse_size_mb(st)?;
        if dst_mb < src_mb {
            return Err(format!("clone storage ({st}) cannot be smaller than source database storage ({})", source_db.storage));
        }
        cloned_db.storage = st.to_string();
    }

    let mut target_app = match existing_target {
        Some(existing) => existing.clone(),
        None => Application {
            api_version: API_VERSION.to_string(),
            kind: KIND.to_string(),
            metadata: Metadata {
                name: target_project_name.to_string(),
            },
            spec: AppSpec {
                environment: new_project_env.to_string(),
                zone: source_app.spec.zone.clone(),
                arch: source_app.spec.arch,
                services: BTreeMap::new(),
                functions: BTreeMap::new(),
                jobs: BTreeMap::new(),
                databases: BTreeMap::new(),
                buckets: BTreeMap::new(),
                secrets: Vec::new(),
                logs: None,
                routes: BTreeMap::new(),
            },
        },
    };
    if target_app.spec.services.contains_key(target_database)
        || target_app.spec.functions.contains_key(target_database)
        || target_app.spec.jobs.contains_key(target_database)
        || target_app.spec.buckets.contains_key(target_database)
    {
        return Err(format!("target project {target_project_name:?} already has a non-database resource named {target_database:?}"));
    }
    target_app.spec.databases.insert(target_database.to_string(), cloned_db);
    let yaml = target_app.to_yaml()?;
    Application::parse(&yaml).map_err(|e| e.0.join("; "))
}

async fn clone_database(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, database)): Path<(String, String)>,
    Json(body): Json<CloneBody>,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, OWNER).await?;
    let (source_project_id, _, source_app, source_db) = load_project_db(&state, org, &name, &database).await?;
    let caps = crate::rbac::caps(&state, &actor).await?;
    crate::rbac::allow(&actor, &caps, &source_app.spec.environment, "owner")?;

    let target_project_name = body
        .target_project
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&name)
        .to_string();
    let target_database = body
        .target_database
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            if target_project_name == name {
                format!("{database}-clone")
            } else {
                database.clone()
            }
        });

    if target_project_name == name && target_database == database {
        return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "cannot clone a database onto itself; choose a different target database or project"));
    }
    let new_env = body
        .environment
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("staging");

    // Step 1: find the source database's primary volume and password.
    let vol_row = sqlx::query(
        "SELECT v.id, v.host_id, v.size_mb, v.uid, v.gid, h.name AS host
         FROM volumes v JOIN hosts h ON h.id = v.host_id
         WHERE v.project_id = $1 AND v.name = $2 AND v.state = 'attached'
         LIMIT 1",
    )
    .bind(source_project_id)
    .bind(&database)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, format!("database {database:?} has no attached volume to clone")))?;

    let source_vol_id: String = vol_row.get("id");
    let source_host_id: Uuid = vol_row.get("host_id");
    let source_host_name: String = vol_row.get("host");
    let source_size_mb: i64 = vol_row.get("size_mb");
    let vol_uid: Option<i32> = vol_row.get("uid");
    let vol_gid: Option<i32> = vol_row.get("gid");
    let source_password = read_database_password(&state, source_project_id, &database).await?;

    let target_size_mb = match body.storage.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => fyrtal_spec::app::parse_size_mb(s).map_err(|e| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, e))? as i64,
        None => source_size_mb,
    };
    if target_size_mb < source_size_mb {
        return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "target storage cannot be smaller than source volume size"));
    }

    // Validate the resulting spec BEFORE creating the btrfs snapshot on disk.
    let existing_target_app: Option<Application> = sqlx::query(
        "SELECT (SELECT r.spec FROM revisions r WHERE r.project_id = p.id AND r.number = p.revision) AS spec
         FROM projects p WHERE p.org_id = $1 AND p.name = $2",
    )
    .bind(org)
    .bind(&target_project_name)
    .fetch_optional(&state.pool)
    .await?
    .and_then(|r| r.get::<Option<String>, _>("spec"))
    .and_then(|s| Application::parse(&s).ok());

    let preview_app = build_cloned_app(
        &source_app,
        &source_db,
        existing_target_app.as_ref(),
        &target_project_name,
        &target_database,
        body.storage.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        new_env,
    )
    .map_err(|e| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, e))?;
    crate::rbac::allow(&actor, &caps, &preview_app.spec.environment, "developer")?;

    // Step 2: ask the host agent to take an instant copy-on-write btrfs subvolume snapshot.
    let cloned_vol_id = Application::volume_id(
        &format!("{}:clone-{}", target_project_name, Uuid::new_v4().simple()),
        &target_database,
    );
    let req = json!({
        "kind": "clone_volume",
        "source": source_vol_id,
        "target": cloned_vol_id,
        "size_mb": target_size_mb,
        "uid": vol_uid,
        "gid": vol_gid,
    });
    let agent_res = state
        .requests
        .ask_within(source_host_id, req, Duration::from_secs(30))
        .await
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::GATEWAY_TIMEOUT,
                format!("host {source_host_name:?} did not respond in time while cloning volume {source_vol_id}"),
            )
        })?;
    if agent_res["ok"] != json!(true) {
        let detail = agent_res["error"].as_str().unwrap_or("volume clone failed on host");
        return Err(ApiError::new(StatusCode::BAD_GATEWAY, format!("btrfs clone failed: {detail}")));
    }

    // Step 3: atomically create/update the target project, copy credentials, register the
    // cloned volume pinned to `source_host_id`, update `volume_overrides`, and trigger deploy.
    let mut tx = state.pool.begin().await?;
    deploy::lock_project(&mut tx, org, &target_project_name).await?;
    let target_project = deploy::ensure_project(&mut tx, &state, org, &target_project_name).await?;
    if deploy::running_deploy(&mut tx, target_project.id).await?.is_some() {
        return Err(ApiError::new(StatusCode::CONFLICT, format!("target project {target_project_name:?} has a deploy already running")));
    }
    state.hooks.may_deploy(&mut tx, org).await?;

    let live_target_app = deploy::current_spec(&mut tx, &target_project)
        .await?
        .and_then(|s| Application::parse(&s).ok());
    let target_app = build_cloned_app(
        &source_app,
        &source_db,
        live_target_app.as_ref(),
        &target_project_name,
        &target_database,
        body.storage.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        new_env,
    )
    .map_err(|e| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, e))?;
    let target_yaml = target_app
        .to_yaml()
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, format!("serializing cloned spec: {e}")))?;

    // Copy the source database's password into the target project so Postgres/Redis
    // credentials immediately match the cloned data directory.
    let target_key = deploy::project_key(&mut tx, &state, target_project.id).await?;
    let pw_name = deploy::database_password_name(&target_database);
    let sealed_pw = target_key
        .seal(source_password.as_bytes(), &deploy::internal_context(target_project.id, &pw_name))
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "cannot seal cloned database credentials"))?;
    sqlx::query(
        "INSERT INTO internal_secrets (project_id, name, value) VALUES ($1, $2, $3)
         ON CONFLICT (project_id, name) DO UPDATE SET value = EXCLUDED.value",
    )
    .bind(target_project.id)
    .bind(&pw_name)
    .bind(sealed_pw)
    .execute(&mut *tx)
    .await?;

    // Pre-register the cloned volume on `source_host_id` so `start_deploy` schedules
    // the cloned database pod onto the exact host holding the btrfs CoW subvolume.
    sqlx::query(
        "INSERT INTO volumes (id, project_id, org_id, name, host_id, size_mb, uid, gid, state)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'attached')",
    )
    .bind(&cloned_vol_id)
    .bind(target_project.id)
    .bind(org)
    .bind(&target_database)
    .bind(source_host_id)
    .bind(target_size_mb)
    .bind(vol_uid)
    .bind(vol_gid)
    .execute(&mut *tx)
    .await?;

    let mut overrides: BTreeMap<String, String> = sqlx::query("SELECT volume_overrides FROM projects WHERE id = $1")
        .bind(target_project.id)
        .fetch_one(&mut *tx)
        .await
        .map(|r| serde_json::from_value(r.get::<Value, _>(0)).unwrap_or_default())?;
    let prev_overrides = overrides.clone();
    overrides.insert(target_database.clone(), cloned_vol_id.clone());
    sqlx::query("UPDATE projects SET volume_overrides = $2 WHERE id = $1")
        .bind(target_project.id)
        .bind(serde_json::to_value(&overrides).unwrap_or_else(|_| json!({})))
        .execute(&mut *tx)
        .await?;

    let new_revision: i32 = sqlx::query("SELECT COALESCE(max(number), 0) + 1 FROM revisions WHERE project_id = $1")
        .bind(target_project.id)
        .fetch_one(&mut *tx)
        .await?
        .get(0);
    sqlx::query("INSERT INTO revisions (project_id, number, spec, created_by) VALUES ($1, $2, $3, $4)")
        .bind(target_project.id)
        .bind(new_revision)
        .bind(&target_yaml)
        .bind(actor.token_id)
        .execute(&mut *tx)
        .await?;

    let request = deploy::Request {
        reason: "clone",
        run_jobs: false,
        move_to: None,
        actor: &actor.name,
    };
    let placed = deploy::start_deploy(&mut tx, &state, &target_project, &target_project_name, &target_app, new_revision, request).await?;
    sqlx::query("UPDATE deploys SET prev_volume_overrides = $2 WHERE id = $1")
        .bind(placed.deploy)
        .bind(serde_json::to_value(&prev_overrides).unwrap_or_else(|_| json!({})))
        .execute(&mut *tx)
        .await?;
    db::bump_for_project(&mut tx, target_project.id).await?;
    db::audit(
        &mut tx,
        Some(actor.token_id),
        &actor.name,
        "database.clone",
        &format!("{name}/{database} -> {target_project_name}/{target_database}"),
        json!({
            "source_project": name,
            "source_database": database,
            "source_volume": source_vol_id,
            "target_project": target_project_name,
            "target_database": target_database,
            "cloned_volume": cloned_vol_id,
            "host": source_host_name,
            "revision": new_revision,
            "deploy": placed.deploy,
        }),
    )
    .await?;
    tx.commit().await?;

    state.changed.notify_waiters();
    state.rollout.notify_one();

    Ok(Json(json!({
        "source_project": name,
        "source_database": database,
        "target_project": target_project_name,
        "target_database": target_database,
        "cloned_volume": cloned_vol_id,
        "host": source_host_name,
        "revision": new_revision,
        "deploy": placed.deploy,
    })))
}

// ---------- 5. DB Health, Slow Queries & Cancel Query ----------

fn pg_health_warnings(stats: &Value) -> Vec<String> {
    let mut warnings = Vec::new();
    let conn_pct = stats.pointer("/connections/pct").and_then(Value::as_f64).unwrap_or(0.0);
    if conn_pct >= 80.0 {
        let total = stats.pointer("/connections/total").and_then(Value::as_i64).unwrap_or(0);
        let max = stats.pointer("/connections/max_connections").and_then(Value::as_i64).unwrap_or(0);
        warnings.push(format!("Connection usage is high: {total}/{max} ({conn_pct:.0}%). Consider raising max_connections or adding a connection pooler."));
    }
    if let Some(hit) = stats.get("cache_hit_ratio_pct").and_then(Value::as_f64) {
        if hit < 95.0 {
            warnings.push(format!("Buffer cache hit ratio is {hit:.1}% (healthy is >95%). Consider allocating more memory to this database."));
        }
    }
    if let Some(idle_tx) = stats.pointer("/connections/idle_in_transaction").and_then(Value::as_i64) {
        if idle_tx > 0 {
            warnings.push(format!("{idle_tx} session(s) are currently idle in transaction, which can hold locks and block autovacuum."));
        }
    }
    if let Some(deadlocks) = stats.get("deadlocks").and_then(Value::as_i64) {
        if deadlocks > 0 {
            warnings.push(format!("{deadlocks} deadlock(s) recorded since statistics reset."));
        }
    }
    if let Some(bloat) = stats.get("bloat").and_then(Value::as_array) {
        for b in bloat.iter().take(3) {
            if b["dead_pct"].as_f64().unwrap_or(0.0) >= 20.0 && b["n_dead_tup"].as_i64().unwrap_or(0) >= 5_000 {
                warnings.push(format!(
                    "Table {}.{} has {:.0}% dead tuples ({} dead rows).",
                    b["schema"].as_str().unwrap_or("public"),
                    b["name"].as_str().unwrap_or("?"),
                    b["dead_pct"].as_f64().unwrap_or(0.0),
                    b["n_dead_tup"].as_i64().unwrap_or(0),
                ));
            }
        }
    }
    warnings
}

/// Parses `redis-cli --raw SLOWLOG GET N` or standard `SLOWLOG GET N` text into structured entries.
pub fn parse_redis_slowlog(stdout: &str) -> Vec<Value> {
    // We format each slowlog entry cleanly via Lua (`redis.call('SLOWLOG', 'GET', 15)`) as `id|ts|duration_us|cmd` lines.
    stdout
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() {
                return None;
            }
            let mut parts = line.splitn(4, '|');
            let id = parts.next()?.parse::<i64>().ok()?;
            let timestamp = parts.next()?.parse::<i64>().ok()?;
            let duration_us = parts.next()?.parse::<i64>().ok()?;
            let command = parts.next()?.to_string();
            Some(json!({
                "id": id,
                "timestamp": timestamp,
                "duration_us": duration_us,
                "duration_ms": (duration_us as f64 / 1000.0 * 100.0).round() / 100.0,
                "command": command,
            }))
        })
        .collect()
}

fn parse_redis_health(info_out: &str, slowlog_out: &str) -> Value {
    let mut version = String::new();
    let mut used_memory: u64 = 0;
    let mut used_memory_human = String::new();
    let mut maxmemory: u64 = 0;
    let mut frag_ratio: Option<f64> = None;
    let mut connected_clients: u64 = 0;
    let mut blocked_clients: u64 = 0;
    let mut hits: u64 = 0;
    let mut misses: u64 = 0;
    let mut evicted_keys: u64 = 0;
    let mut ops_per_sec: u64 = 0;

    for line in info_out.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else { continue };
        match k {
            "redis_version" => version = v.to_string(),
            "used_memory" => used_memory = v.parse().unwrap_or(0),
            "used_memory_human" => used_memory_human = v.to_string(),
            "maxmemory" => maxmemory = v.parse().unwrap_or(0),
            "mem_fragmentation_ratio" => frag_ratio = v.parse().ok(),
            "connected_clients" => connected_clients = v.parse().unwrap_or(0),
            "blocked_clients" => blocked_clients = v.parse().unwrap_or(0),
            "keyspace_hits" => hits = v.parse().unwrap_or(0),
            "keyspace_misses" => misses = v.parse().unwrap_or(0),
            "evicted_keys" => evicted_keys = v.parse().unwrap_or(0),
            "instantaneous_ops_per_sec" => ops_per_sec = v.parse().unwrap_or(0),
            _ => {}
        }
    }
    let mem_pct = (maxmemory > 0).then(|| ((used_memory as f64 / maxmemory as f64) * 1000.0).round() / 10.0);
    let total_lookups = hits.saturating_add(misses);
    let hit_ratio = (total_lookups > 0).then(|| ((hits as f64 / total_lookups as f64) * 1000.0).round() / 10.0);
    let slowlog = parse_redis_slowlog(slowlog_out);

    let mut warnings = Vec::new();
    if let Some(pct) = mem_pct {
        if pct >= 80.0 {
            warnings.push(format!("Redis memory usage is {pct:.0}% of maxmemory ({used_memory_human})."));
        }
    }
    if evicted_keys > 0 {
        warnings.push(format!("{evicted_keys} key(s) have been evicted due to memory pressure."));
    }
    if let Some(f) = frag_ratio {
        if f > 1.8 && used_memory > 64 * 1024 * 1024 {
            warnings.push(format!("Memory fragmentation ratio is elevated ({f:.2})."));
        }
    }

    json!({
        "version": version,
        "memory": {
            "used_bytes": used_memory,
            "used_human": used_memory_human,
            "maxmemory_bytes": maxmemory,
            "pct": mem_pct,
            "fragmentation_ratio": frag_ratio,
            "evicted_keys": evicted_keys,
        },
        "stats": {
            "connected_clients": connected_clients,
            "blocked_clients": blocked_clients,
            "hit_ratio_pct": hit_ratio,
            "ops_per_sec": ops_per_sec,
        },
        "slowlog": slowlog,
        "warnings": warnings,
    })
}

async fn health_diagnostics(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, database)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let (_, org) = user(&state, &headers, READ).await?;
    let (project_id, _, _, db_spec) = load_project_db(&state, org, &name, &database).await?;
    if db_spec.engine == Engine::Sqlite {
        return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "health diagnostics are for PostgreSQL and Redis databases"));
    }
    let (pod_id, host_id, host_name) = find_db_pod(&state, project_id, &database, false).await?;

    match db_spec.engine {
        Engine::Sqlite => unreachable!("answered above"),
        Engine::Postgres => {
            // Try enabling pg_stat_statements (succeeds immediately when shared_preload_libraries includes it).
            let sql_main = r#"SELECT json_build_object(
                'connections', json_build_object(
                    'active', (SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND state = 'active'),
                    'idle', (SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND state = 'idle'),
                    'idle_in_transaction', (SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND state LIKE 'idle in transaction%'),
                    'waiting', (SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'),
                    'total', (SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()),
                    'max_connections', current_setting('max_connections')::int,
                    'pct', round(((SELECT count(*) FROM pg_stat_activity)::numeric * 100.0) / GREATEST(current_setting('max_connections')::int, 1), 1)
                ),
                'cache_hit_ratio_pct', (
                    SELECT CASE WHEN (blks_hit + blks_read) > 0
                           THEN round((blks_hit::numeric * 100.0) / (blks_hit + blks_read), 1)
                           ELSE NULL END
                    FROM pg_stat_database WHERE datname = current_database()
                ),
                'deadlocks', (SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()),
                'temp_bytes', (SELECT temp_bytes FROM pg_stat_database WHERE datname = current_database()),
                'active_queries', COALESCE((
                    SELECT json_agg(q) FROM (
                        SELECT pid,
                               COALESCE(state, '') AS state,
                               COALESCE(wait_event_type || ':' || wait_event, '') AS wait_event,
                               round(EXTRACT(EPOCH FROM (now() - query_start))::numeric, 2) AS duration_secs,
                               left(regexp_replace(COALESCE(query, ''), '\s+', ' ', 'g'), 240) AS query
                        FROM pg_stat_activity
                        WHERE datname = current_database()
                          AND pid <> pg_backend_pid()
                          AND state IS NOT NULL
                          AND state <> 'idle'
                        ORDER BY query_start ASC NULLS LAST
                        LIMIT 25
                    ) q
                ), '[]'::json),
                'bloat', COALESCE((
                    SELECT json_agg(b) FROM (
                        SELECT schemaname AS schema,
                               relname AS name,
                               n_live_tup,
                               n_dead_tup,
                               round((n_dead_tup::numeric * 100.0) / GREATEST(n_live_tup + n_dead_tup, 1), 1) AS dead_pct,
                               EXTRACT(EPOCH FROM last_autovacuum)::bigint AS last_autovacuum
                        FROM pg_stat_user_tables
                        WHERE n_dead_tup > 0
                        ORDER BY n_dead_tup DESC
                        LIMIT 15
                    ) b
                ), '[]'::json),
                'missing_indexes', COALESCE((
                    SELECT json_agg(m) FROM (
                        SELECT schemaname AS schema,
                               relname AS name,
                               seq_scan,
                               idx_scan,
                               n_live_tup
                        FROM pg_stat_user_tables
                        WHERE seq_scan > 100 AND COALESCE(idx_scan, 0) < seq_scan AND n_live_tup > 1000
                        ORDER BY (seq_scan - COALESCE(idx_scan, 0)) DESC
                        LIMIT 10
                    ) m
                ), '[]'::json)
            )::text;"#;
            let sql_slow = r#"SELECT COALESCE(json_agg(s), '[]'::json)::text FROM (
                SELECT calls,
                       round(total_exec_time::numeric, 2) AS total_ms,
                       round(mean_exec_time::numeric, 2) AS mean_ms,
                       round(max_exec_time::numeric, 2) AS max_ms,
                       rows,
                       shared_blks_hit,
                       shared_blks_read,
                       left(regexp_replace(query, '\s+', ' ', 'g'), 300) AS query
                FROM pg_stat_statements
                WHERE dbid = (SELECT oid FROM pg_database WHERE datname = current_database())
                ORDER BY total_exec_time DESC
                LIMIT 20
            ) s;"#;
            let b64_main = base64::engine::general_purpose::STANDARD.encode(sql_main.as_bytes());
            let b64_slow = base64::engine::general_purpose::STANDARD.encode(sql_slow.as_bytes());
            let cmd = format!(
                "psql -U app -d app -q -c 'CREATE EXTENSION IF NOT EXISTS pg_stat_statements;' >/dev/null 2>&1 || true; \
                 printf '%s' {b64_main} | base64 -d | psql -U app -d app -At; \
                 echo '---SLOW---'; \
                 printf '%s' {b64_slow} | base64 -d | psql -U app -d app -At 2>/dev/null || echo 'DISABLED'"
            );
            let ans = state
                .requests
                .exec_on_pod(host_id, &pod_id, &cmd, 15)
                .await
                .ok_or_else(|| ApiError::new(StatusCode::GATEWAY_TIMEOUT, "database host did not respond in time"))?;
            let stdout = ans["stdout"].as_str().unwrap_or_default();
            let (main_part, slow_part) = stdout.split_once("---SLOW---").unwrap_or((stdout, "DISABLED"));
            let mut stats: Value = serde_json::from_str(main_part.trim()).unwrap_or_else(|_| json!({}));
            let slow_trimmed = slow_part.trim();
            let (pgss_enabled, slow_queries) = if slow_trimmed == "DISABLED" || slow_trimmed.is_empty() {
                (false, json!([]))
            } else {
                match serde_json::from_str::<Value>(slow_trimmed) {
                    Ok(v) if v.is_array() => (true, v),
                    _ => (false, json!([])),
                }
            };
            let warnings = pg_health_warnings(&stats);
            if let Some(obj) = stats.as_object_mut() {
                obj.insert("pg_stat_statements_enabled".into(), json!(pgss_enabled));
                obj.insert("slow_queries".into(), slow_queries);
                obj.insert("warnings".into(), json!(warnings));
            }
            Ok(Json(json!({
                "project": name,
                "database": database,
                "engine": "postgres",
                "pod_id": pod_id,
                "host": host_name,
                "health": stats,
            })))
        }
        Engine::Redis => {
            let lua = "local res = {}; for _, e in ipairs(redis.call('SLOWLOG', 'GET', 15)) do \
                       local cmd = table.concat(e[4], ' '); \
                       table.insert(res, e[1] .. '|' .. e[2] .. '|' .. e[3] .. '|' .. string.sub(cmd, 1, 240)); \
                       end; return table.concat(res, '\\n')";
            let cmd = format!(
                "redis-cli --no-auth-warning -a \"$REDIS_PASSWORD\" INFO && echo '---SLOW---' && \
                 redis-cli --no-auth-warning -a \"$REDIS_PASSWORD\" --raw EVAL {} 0",
                shell_quote(lua)
            );
            let ans = state
                .requests
                .exec_on_pod(host_id, &pod_id, &cmd, 15)
                .await
                .ok_or_else(|| ApiError::new(StatusCode::GATEWAY_TIMEOUT, "database host did not respond in time"))?;
            let stdout = ans["stdout"].as_str().unwrap_or_default();
            let (info_part, slow_part) = stdout.split_once("---SLOW---").unwrap_or((stdout, ""));
            let health = parse_redis_health(info_part, slow_part);
            Ok(Json(json!({
                "project": name,
                "database": database,
                "engine": "redis",
                "pod_id": pod_id,
                "host": host_name,
                "health": health,
            })))
        }
    }
}

#[derive(Deserialize)]
struct CancelQueryBody {
    pid: i32,
    #[serde(default)]
    terminate: bool,
}

async fn cancel_query(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, database)): Path<(String, String)>,
    Json(body): Json<CancelQueryBody>,
) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, OWNER).await?;
    let (project_id, _, app, db_spec) = load_project_db(&state, org, &name, &database).await?;
    crate::rbac::allow(&actor, &crate::rbac::caps(&state, &actor).await?, &app.spec.environment, "owner")?;
    if db_spec.engine != Engine::Postgres {
        return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "query cancellation is for PostgreSQL databases"));
    }
    if body.pid <= 0 {
        return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "pid must be a positive integer"));
    }
    let (pod_id, host_id, _) = find_db_pod(&state, project_id, &database, false).await?;

    let mut tx = state.pool.begin().await?;
    db::audit(
        &mut tx,
        Some(actor.token_id),
        &actor.name,
        "database.cancel_query",
        &format!("{name}/{database}"),
        json!({ "pid": body.pid, "terminate": body.terminate }),
    )
    .await?;
    tx.commit().await?;

    let func = if body.terminate { "pg_terminate_backend" } else { "pg_cancel_backend" };
    let cmd = format!("psql -U app -d app -tAc 'SELECT {func}({});'", body.pid);
    let ans = state
        .requests
        .exec_on_pod(host_id, &pod_id, &cmd, 10)
        .await
        .ok_or_else(|| ApiError::new(StatusCode::GATEWAY_TIMEOUT, "database host did not respond in time"))?;
    if ans["exit_code"].as_i64() != Some(0) {
        let err = ans["stderr"].as_str().or(ans["error"].as_str()).unwrap_or("cancel failed").trim();
        return Err(ApiError::new(StatusCode::BAD_GATEWAY, err.to_string()));
    }
    let signalled = ans["stdout"].as_str().unwrap_or_default().trim() == "t";
    Ok(Json(json!({
        "project": name,
        "database": database,
        "pid": body.pid,
        "terminate": body.terminate,
        "signalled": signalled,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc4180_csv_with_quotes_commas_and_newlines() {
        let csv = "id,name,bio\n1,\"Alice, Inc.\",\"line 1\nline \"\"2\"\"\"\n2,Bob,\n";
        let rows = parse_csv_rows(csv);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0], vec!["id", "name", "bio"]);
        assert_eq!(rows[1], vec!["1", "Alice, Inc.", "line 1\nline \"2\""]);
        assert_eq!(rows[2], vec!["2", "Bob", ""]);
    }

    #[test]
    fn parses_redis_tokens_and_enforces_read_only_allowlist() {
        let t1 = parse_redis_tokens("SCAN 0 MATCH \"user:*\" COUNT 20").unwrap();
        assert_eq!(t1, vec!["SCAN", "0", "MATCH", "user:*", "COUNT", "20"]);
        assert!(is_redis_read_only(&t1));

        let t2 = parse_redis_tokens("CONFIG GET maxmemory").unwrap();
        assert!(is_redis_read_only(&t2));

        let t3 = parse_redis_tokens("CONFIG SET maxmemory 100mb").unwrap();
        assert!(!is_redis_read_only(&t3));

        let t4 = parse_redis_tokens("FLUSHALL").unwrap();
        assert!(!is_redis_read_only(&t4));

        assert!(parse_redis_tokens("GET \"unclosed").is_err());
    }

    #[test]
    fn parses_redis_info_overview() {
        let info = "# Server\r\nredis_version:7.2.4\r\n# Clients\r\nconnected_clients:12\r\n\
                    # Memory\r\nused_memory:1048576\r\nused_memory_human:1.00M\r\nmaxmemory:536870912\r\n\
                    # Stats\r\nkeyspace_hits:900\r\nkeyspace_misses:100\r\nevicted_keys:0\r\n\
                    # Keyspace\r\ndb0:keys=42,expires=5,avg_ttl=1000\r\n";
        let v = parse_redis_overview(info);
        assert_eq!(v["version"], "7.2.4");
        assert_eq!(v["connected_clients"], 12);
        assert_eq!(v["hit_ratio_pct"], 90.0);
        assert_eq!(v["total_keys"], 42);
        assert_eq!(v["keyspace"][0]["db"], "db0");
    }

    #[test]
    fn builds_valid_cloned_app_without_prod_backups_or_replicas() {
        let src_yaml = r#"
apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: prod
spec:
  zone: eu-de-1
  databases:
    main:
      engine: postgres
      version: "17"
      storage: 10Gi
      readReplicas: 2
      resources:
        cpu: 1
        memory: 1Gi
"#;
        let src = Application::parse(src_yaml).unwrap();
        let src_db = &src.spec.databases["main"];

        // Cross-project branch into a new staging project.
        let staged = build_cloned_app(&src, src_db, None, "staging", "main", None, "staging").unwrap();
        assert_eq!(staged.metadata.name, "staging");
        assert_eq!(staged.spec.environment, "staging");
        assert_eq!(staged.spec.databases["main"].read_replicas, 0);
        assert!(staged.spec.databases["main"].backup.is_none());

        // Same-project clone refuses smaller storage.
        assert!(build_cloned_app(&src, src_db, Some(&src), "prod", "main-dev", Some("5Gi"), "production").is_err());

        // Same-project clone with larger storage succeeds and keeps original DB untouched.
        let same = build_cloned_app(&src, src_db, Some(&src), "prod", "main-dev", Some("20Gi"), "production").unwrap();
        assert!(same.spec.databases.contains_key("main"));
        assert_eq!(same.spec.databases["main-dev"].storage, "20Gi");
    }

    #[test]
    fn generates_postgres_and_redis_health_warnings_and_parses_slowlog() {
        let pg = json!({
            "connections": { "total": 85, "max_connections": 100, "pct": 85.0, "idle_in_transaction": 2 },
            "cache_hit_ratio_pct": 91.5,
            "deadlocks": 1,
            "bloat": [{ "schema": "public", "name": "events", "n_dead_tup": 12000, "dead_pct": 33.0 }]
        });
        let warnings = pg_health_warnings(&pg);
        assert_eq!(warnings.len(), 5, "{warnings:?}");

        let slow = parse_redis_slowlog("42|1730000000|15400|KEYS *\n43|1730000001|2200|HGETALL big:hash\n");
        assert_eq!(slow.len(), 2);
        assert_eq!(slow[0]["id"], 42);
        assert_eq!(slow[0]["duration_ms"], 15.4);
        assert_eq!(slow[0]["command"], "KEYS *");

        let redis_info = "redis_version:7.2.4\r\nused_memory:90000000\r\nused_memory_human:85.83M\r\nmaxmemory:100000000\r\nmem_fragmentation_ratio:2.10\r\nevicted_keys:3\r\nconnected_clients:5\r\nkeyspace_hits:80\r\nkeyspace_misses:20\r\n";
        let rh = parse_redis_health(redis_info, "42|1730000000|15400|KEYS *\n");
        assert_eq!(rh["memory"]["pct"], 90.0);
        assert_eq!(rh["stats"]["hit_ratio_pct"], 80.0);
        assert_eq!(rh["warnings"].as_array().unwrap().len(), 3);
    }
}
