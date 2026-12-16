//! `fyrtal-dbtool`: a database's backups in an S3 bucket, and the way back.
//!
//! It runs inside the database's own image (PostgreSQL or Redis), which has
//! the database's client programs but nothing that speaks HTTP. The supervisor
//! mounts it read-only at `/usr/local/bin/fyrtal-dbtool` into the pods that
//! need it: the backup and restore jobs, and a PostgreSQL pod that archives
//! its write-ahead log.
//!
//! In the bucket, under the database's prefix:
//!
//! ```text
//! dumps/20261128T020000Z.pgdump.enc   a logical dump (pg_dump, custom format), or .rdb.enc for Redis
//! base/20261128T020000Z.tar.enc       a base backup (pg_basebackup), with point-in-time recovery
//! wal/000000010000000000000003.enc    a segment of the write-ahead log, likewise
//! ```
//!
//! Everything is encrypted with the database's backup key before it leaves
//! (see `crypt.rs`). Names start with the time, so they sort by it.
//!
//! - `backup`: a dump, and with point-in-time recovery a base backup too; then
//!   what is older than the retention, except the newest of each kind.
//! - `restore [--latest | --dump NAME | --time T]`: first a dump of what is
//!   there now, so a restore can itself be undone; then the chosen state is
//!   restored into a new database that takes the live one's place. For `--time`, the
//!   newest base backup before T is started in a PostgreSQL of its own and
//!   replays the archived log up to T; its contents are then copied over.
//! - `wal-push PATH` and `wal-fetch NAME DEST`: PostgreSQL's `archive_command`
//!   and `restore_command`.
//! - `list`: what the bucket holds for the database.

mod crypt;
mod s3;
mod sqlite;
mod time;

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::process::Command;

use crate::s3::{Object, Upload, S3};

const PITR_DIR: &str = "/tmp/fyrtal-pitr";
const PITR_PORT: &str = "5433";

struct Config {
    s3: S3,
    prefix: String,
    key_hex: String,
    engine: String,
    retention_days: Option<u32>,
    point_in_time: bool,
}

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

impl Config {
    fn from_env() -> Result<Self> {
        let mut prefix = var("FYRTAL_BACKUP_PREFIX").unwrap_or_default();
        if !prefix.is_empty() && !prefix.ends_with('/') {
            prefix.push('/');
        }
        Ok(Self {
            s3: S3::from_env()?,
            prefix: prefix.trim_start_matches('/').to_string(),
            key_hex: var("FYRTAL_BACKUP_KEY").ok_or_else(|| anyhow!("FYRTAL_BACKUP_KEY is not set"))?,
            engine: var("FYRTAL_BACKUP_ENGINE").unwrap_or_else(|| "postgres".into()),
            retention_days: var("FYRTAL_BACKUP_RETENTION_DAYS").and_then(|d| d.parse().ok()).filter(|d| *d > 0),
            point_in_time: var("FYRTAL_BACKUP_POINT_IN_TIME").is_some_and(|v| v == "true" || v == "1"),
        })
    }

    fn key(&self) -> Result<ring::aead::LessSafeKey> {
        crypt::key_from_hex(&self.key_hex)
    }

    fn at(&self, path: &str) -> String {
        format!("{}{path}", self.prefix)
    }
}

fn database_url() -> Result<String> {
    var("DATABASE_URL").ok_or_else(|| anyhow!("DATABASE_URL is not set"))
}

/// Reads until `buf` holds `n` bytes or the reader is done; returns how many it holds.
async fn fill<R: AsyncRead + Unpin>(reader: &mut R, buf: &mut Vec<u8>, n: usize) -> Result<usize> {
    buf.clear();
    buf.resize(n, 0);
    let mut got = 0;
    while got < n {
        let read = reader.read(&mut buf[got..]).await?;
        if read == 0 {
            break;
        }
        got += read;
    }
    buf.truncate(got);
    Ok(got)
}

/// Encrypts everything `reader` gives into the object being uploaded. Returns the bytes read.
async fn encrypt_into<R: AsyncRead + Unpin>(reader: &mut R, upload: &mut Upload<'_>, key: ring::aead::LessSafeKey) -> Result<u64> {
    let (mut sealer, header) = crypt::Sealer::new(key)?;
    upload.write(&header).await?;
    let mut current = Vec::with_capacity(crypt::CHUNK);
    let mut next = Vec::with_capacity(crypt::CHUNK);
    let mut total = fill(reader, &mut current, crypt::CHUNK).await? as u64;
    loop {
        // Only a full chunk can have more after it; a short one is the last.
        let more = if current.len() == crypt::CHUNK { fill(reader, &mut next, crypt::CHUNK).await? } else { 0 };
        total += more as u64;
        let last = more == 0;
        upload.write(&sealer.seal(&current, last)?).await?;
        if last {
            return Ok(total);
        }
        std::mem::swap(&mut current, &mut next);
    }
}

/// Decrypts an object as it arrives and writes what it held to `out`. Returns the bytes written.
async fn decrypt_from<W: AsyncWrite + Unpin>(mut response: reqwest::Response, out: &mut W, key: ring::aead::LessSafeKey) -> Result<u64> {
    let mut buffer: Vec<u8> = Vec::new();
    let mut key = Some(key);
    let mut opener: Option<crypt::Opener> = None;
    let mut written = 0u64;
    while let Some(bytes) = response.chunk().await.context("reading from the bucket")? {
        buffer.extend_from_slice(&bytes);
        if opener.is_none() && buffer.len() >= crypt::HEADER {
            opener = Some(crypt::Opener::new(key.take().expect("taken once"), &buffer[..crypt::HEADER])?);
            buffer.drain(..crypt::HEADER);
        }
        if let Some(o) = opener.as_mut() {
            // A record is surely not the last while more follows it.
            while buffer.len() > crypt::RECORD {
                let plain = o.open(&buffer[..crypt::RECORD], false)?;
                out.write_all(&plain).await?;
                written += plain.len() as u64;
                buffer.drain(..crypt::RECORD);
            }
        }
    }
    let mut o = opener.ok_or_else(|| anyhow!("the object is too short to be a backup"))?;
    if buffer.len() < crypt::TAG {
        bail!("the object was cut short");
    }
    let plain = o.open(&buffer, true)?;
    out.write_all(&plain).await?;
    out.flush().await?;
    Ok(written + plain.len() as u64)
}

/// Runs a program whose output is encrypted into `key`; the upload is kept only if the program succeeds.
async fn program_into(config: &Config, program: &str, args: &[&str], key: &str) -> Result<u64> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("starting {program}"))?;
    let mut stdout = child.stdout.take().expect("piped");
    let mut upload = Upload::new(&config.s3, key);
    let copied = encrypt_into(&mut stdout, &mut upload, config.key()?).await;
    let status = child.wait().await?;
    match copied {
        Ok(bytes) if status.success() => {
            upload.finish().await?;
            Ok(bytes)
        }
        Ok(_) => {
            upload.abort().await;
            bail!("{program} failed ({status}); nothing was kept")
        }
        Err(e) => {
            upload.abort().await;
            Err(e)
        }
    }
}

fn megabytes(bytes: u64) -> String {
    format!("{:.1} MB", bytes as f64 / 1_000_000.0)
}

fn sqlite_target() -> Result<(String, String)> {
    let url = var("SQLITE_URL").ok_or_else(|| anyhow!("SQLITE_URL is not set"))?;
    let token = var("SQLITE_AUTH_TOKEN").ok_or_else(|| anyhow!("SQLITE_AUTH_TOKEN is not set"))?;
    Ok((url, token))
}

/// A dump of the database, as it is now, under `dumps/`.
async fn dump(config: &Config, suffix: &str) -> Result<String> {
    let stamp = time::compact(time::now());
    if config.engine == "sqlite" {
        let (url, token) = sqlite_target()?;
        let sql = sqlite::dump_sql(&url, &token).await?;
        let key = config.at(&format!("dumps/{stamp}{suffix}.sql.enc"));
        let mut upload = Upload::new(&config.s3, &key);
        let mut cursor = std::io::Cursor::new(sql.into_bytes());
        let bytes = match encrypt_into(&mut cursor, &mut upload, config.key()?).await {
            Ok(b) => {
                upload.finish().await?;
                b
            }
            Err(e) => {
                upload.abort().await;
                return Err(e);
            }
        };
        println!("dump: s3://{}/{key} ({})", config.s3.bucket(), megabytes(bytes));
        return Ok(key);
    }
    if config.engine == "redis" {
        let url = var("REDIS_URL").ok_or_else(|| anyhow!("REDIS_URL is not set"))?;
        let file = "/tmp/fyrtal-backup.rdb";
        let status = Command::new("redis-cli").args(["--no-auth-warning", "-u", &url, "--rdb", file]).status().await.context("starting redis-cli")?;
        if !status.success() {
            bail!("redis-cli could not take a snapshot ({status})");
        }
        let key = config.at(&format!("dumps/{stamp}{suffix}.rdb.enc"));
        let mut upload = Upload::new(&config.s3, &key);
        let mut f = tokio::fs::File::open(file).await?;
        let copied = encrypt_into(&mut f, &mut upload, config.key()?).await;
        let _ = tokio::fs::remove_file(file).await;
        let bytes = match copied {
            Ok(b) => {
                upload.finish().await?;
                b
            }
            Err(e) => {
                upload.abort().await;
                return Err(e);
            }
        };
        println!("dump: s3://{}/{key} ({})", config.s3.bucket(), megabytes(bytes));
        return Ok(key);
    }
    let url = database_url()?;
    let key = config.at(&format!("dumps/{stamp}{suffix}.pgdump.enc"));
    let bytes = program_into(config, "pg_dump", &["--format=custom", "--no-owner", "--no-privileges", "--dbname", &url], &key).await?;
    println!("dump: s3://{}/{key} ({})", config.s3.bucket(), megabytes(bytes));
    Ok(key)
}

/// A base backup for point-in-time recovery, under `base/`.
async fn base_backup(config: &Config) -> Result<()> {
    let url = database_url()?;
    let key = config.at(&format!("base/{}.tar.enc", time::compact(time::now())));
    let bytes = program_into(
        config,
        "pg_basebackup",
        &["--dbname", &url, "--pgdata", "-", "--format=tar", "--wal-method=fetch", "--checkpoint=fast"],
        &key,
    )
    .await?;
    println!("base backup: s3://{}/{key} ({})", config.s3.bucket(), megabytes(bytes));
    Ok(())
}

/// Which objects retention removes: those older than the cutoff, but never the newest one.
pub fn expired(objects: &[Object], cutoff: i64) -> Vec<Object> {
    let newest = objects.iter().map(|o| o.last_modified).max();
    objects.iter().filter(|o| o.last_modified < cutoff && Some(o.last_modified) != newest).cloned().collect()
}

/// Log segments no kept base backup needs: older than the oldest kept one, with an hour to spare.
pub fn expired_wal(wal: &[Object], kept_bases: &[Object]) -> Vec<Object> {
    let Some(oldest) = kept_bases.iter().map(|b| b.last_modified).min() else {
        return Vec::new();
    };
    wal.iter().filter(|w| w.last_modified < oldest - 3600).cloned().collect()
}

async fn retention(config: &Config) -> Result<()> {
    let Some(days) = config.retention_days else {
        return Ok(());
    };
    let cutoff = time::now() - i64::from(days) * 86_400;
    let mut removed = 0;
    for dir in ["dumps/", "base/"] {
        let objects = config.s3.list(&config.at(dir)).await?;
        for o in expired(&objects, cutoff) {
            config.s3.delete(&o.key).await?;
            removed += 1;
        }
    }
    let bases = config.s3.list(&config.at("base/")).await?;
    let wal = config.s3.list(&config.at("wal/")).await?;
    for o in expired_wal(&wal, &bases) {
        config.s3.delete(&o.key).await?;
        removed += 1;
    }
    println!("retention: {days} days; removed {removed} older object(s), the newest of each kind is always kept");
    Ok(())
}

async fn backup(config: &Config) -> Result<()> {
    dump(config, "").await?;
    if config.point_in_time && config.engine == "postgres" {
        base_backup(config).await?;
    }
    retention(config).await
}

/// The time a backup's name starts with.
fn stamp_of(key: &str) -> Option<i64> {
    let name = key.rsplit('/').next()?;
    time::parse(name.get(..16)?)
}

async fn download_to(config: &Config, key: &str, file: &str) -> Result<u64> {
    let response = config.s3.get(key).await?.ok_or_else(|| anyhow!("there is no {key} in the bucket"))?;
    let mut out = tokio::fs::File::create(file).await?;
    decrypt_from(response, &mut out, config.key()?).await
}

/// The address of another database on the same server: `postgres://…/app` with `name` for `app`.
pub fn sibling_url(url: &str, name: &str) -> Option<String> {
    let (server, database) = url.rsplit_once('/')?;
    if database.is_empty() || server.ends_with('/') {
        return None;
    }
    Some(format!("{server}/{name}"))
}

/// The statements that put the restored database in the place of the live one. Run on
/// the server's maintenance database, in one session.
pub fn swap_sql(live: &str, restored: &str, replaced: &str) -> String {
    format!(
        "ALTER DATABASE \"{live}\" WITH ALLOW_CONNECTIONS false;\n\
         SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{live}' AND pid <> pg_backend_pid();\n\
         ALTER DATABASE \"{live}\" RENAME TO \"{replaced}\";\n\
         ALTER DATABASE \"{restored}\" RENAME TO \"{live}\";\n"
    )
}

async fn psql_run(url: &str, sql: &str) -> Result<()> {
    let status = Command::new("psql")
        .args(["-X", "-q", "-v", "ON_ERROR_STOP=1", "--dbname", url, "-c", sql])
        .status()
        .await
        .context("starting psql")?;
    if !status.success() {
        bail!("psql failed ({status})");
    }
    Ok(())
}

/// Makes the database exactly what the dump holds. The dump is restored into a new
/// database beside the live one, so a restore that fails leaves the live one as it
/// was. Then the live one is closed to connections, its sessions are ended, and the
/// two change names; the one replaced is dropped (a dump of it is already in the bucket).
/// Tables made after the dump are gone, as they were not there when it was taken.
async fn load_dump(file: &str) -> Result<()> {
    let url = database_url()?;
    let live = var("FYRTAL_DB_NAME").unwrap_or_else(|| "app".into());
    let (restored, replaced) = (format!("{live}_fyrtal_restoring"), format!("{live}_fyrtal_replaced"));
    let maintenance = sibling_url(&url, "postgres").ok_or_else(|| anyhow!("DATABASE_URL does not end in a database's name"))?;
    let restored_url = sibling_url(&url, &restored).expect("checked above");
    psql_run(&maintenance, &format!("DROP DATABASE IF EXISTS \"{restored}\"")).await?;
    psql_run(&maintenance, &format!("DROP DATABASE IF EXISTS \"{replaced}\"")).await?;
    psql_run(&maintenance, &format!("CREATE DATABASE \"{restored}\"")).await?;
    let status = Command::new("pg_restore")
        .args(["--no-owner", "--no-privileges", "--exit-on-error", "--dbname", &restored_url, file])
        .status()
        .await
        .context("starting pg_restore")?;
    if !status.success() {
        let _ = psql_run(&maintenance, &format!("DROP DATABASE IF EXISTS \"{restored}\"")).await;
        bail!("pg_restore failed ({status}); the database is as it was");
    }
    println!("restored beside the database; putting it in its place");
    if let Err(e) = psql_run(&maintenance, &swap_sql(&live, &restored, &replaced)).await {
        // Whatever step failed, the live database takes connections again.
        let _ = psql_run(&maintenance, &format!("ALTER DATABASE \"{live}\" WITH ALLOW_CONNECTIONS true")).await;
        return Err(e.context("the restored database could not be put in place; the database is as it was"));
    }
    psql_run(&maintenance, &format!("DROP DATABASE IF EXISTS \"{replaced}\"")).await?;
    Ok(())
}

async fn psql_value(args: &[&str], query: &str) -> Option<String> {
    let out = Command::new("psql").args(args).args(["-Atqc", query]).stderr(Stdio::null()).output().await.ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Brings a base backup up to `target` in a PostgreSQL of its own and dumps it to `file`.
async fn recover_to(config: &Config, target: i64, file: &str) -> Result<()> {
    let bases = config.s3.list(&config.at("base/")).await?;
    let base = bases
        .iter()
        .filter(|b| stamp_of(&b.key).is_some_and(|t| t <= target))
        .max_by_key(|b| stamp_of(&b.key))
        .ok_or_else(|| {
            let earliest = bases.iter().filter_map(|b| stamp_of(&b.key)).min();
            match earliest {
                Some(t) => anyhow!("the earliest point that can be recovered is {}", time::postgres(t)),
                None => anyhow!("there is no base backup yet; point-in-time recovery starts with the first backup after it was switched on"),
            }
        })?;
    println!("starting from base backup {} and replaying the log up to {}", base.key, time::postgres(target));
    let _ = tokio::fs::remove_dir_all(PITR_DIR).await;
    let data = format!("{PITR_DIR}/data");
    tokio::fs::create_dir_all(&data).await?;

    let mut tar = Command::new("tar").args(["-x", "-C", &data, "-f", "-"]).stdin(Stdio::piped()).spawn().context("starting tar")?;
    let mut stdin = tar.stdin.take().expect("piped");
    let response = config.s3.get(&base.key).await?.ok_or_else(|| anyhow!("{} has gone from the bucket", base.key))?;
    decrypt_from(response, &mut stdin, config.key()?).await?;
    drop(stdin);
    if !tar.wait().await?.success() {
        bail!("the base backup could not be unpacked");
    }

    std::fs::write(format!("{data}/recovery.signal"), b"")?;
    let _ = std::fs::remove_file(format!("{data}/postmaster.pid"));
    let hba = format!("{PITR_DIR}/hba.conf");
    std::fs::write(&hba, "local all all trust\n")?;
    for program in [vec!["chown", "-R", "postgres:postgres", PITR_DIR], vec!["chmod", "700", &data]] {
        if !Command::new(program[0]).args(&program[1..]).status().await?.success() {
            bail!("cannot prepare {PITR_DIR}");
        }
    }
    let me = std::env::current_exe().context("finding this program")?;
    let restore_command = format!("{} wal-fetch %f %p", me.display());
    let target_text = time::postgres(target);
    let settings = [
        "listen_addresses=".to_string(),
        format!("port={PITR_PORT}"),
        format!("unix_socket_directories={PITR_DIR}"),
        // Never archive from here: this copy must not write into the bucket.
        "archive_mode=off".to_string(),
        format!("hba_file={hba}"),
        format!("restore_command={restore_command}"),
        format!("recovery_target_time={target_text}"),
        "recovery_target_action=promote".to_string(),
    ];
    let mut args: Vec<String> = vec!["postgres".into(), "postgres".into(), "-D".into(), data.clone()];
    for s in &settings {
        args.push("-c".into());
        args.push(s.clone());
    }
    let mut server = Command::new("gosu").args(&args).kill_on_drop(true).spawn().context("starting PostgreSQL for the recovery")?;

    let user = var("FYRTAL_DB_USER").unwrap_or_else(|| "app".into());
    let db = var("FYRTAL_DB_NAME").unwrap_or_else(|| "app".into());
    let connect = ["-h", PITR_DIR, "-p", PITR_PORT, "-U", &user, "-d", &db];
    let started = std::time::Instant::now();
    let mut said = std::time::Instant::now();
    loop {
        if let Some(status) = server.try_wait()? {
            bail!(
                "the recovery stopped ({status}): most often the archived log does not reach {target_text} yet, \
                 because the newest segment is archived within a minute; choose an earlier time or wait"
            );
        }
        if psql_value(&connect, "select pg_is_in_recovery()").await.as_deref() == Some("f") {
            break;
        }
        if said.elapsed() >= Duration::from_secs(30) {
            println!("replaying the log… {}s", started.elapsed().as_secs());
            said = std::time::Instant::now();
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    println!("recovered to {target_text} in {}s", started.elapsed().as_secs());
    let mut dump_args: Vec<&str> = vec!["--format=custom", "--no-owner", "--no-privileges", "--file", file];
    dump_args.extend_from_slice(&connect);
    let status = Command::new("pg_dump").args(&dump_args).status().await?;
    let _ = server.start_kill();
    let _ = server.wait().await;
    let _ = tokio::fs::remove_dir_all(PITR_DIR).await;
    if !status.success() {
        bail!("cannot read the recovered database ({status})");
    }
    Ok(())
}

enum Point {
    Latest,
    Dump(String),
    Time(i64),
}

async fn restore(config: &Config, point: Point) -> Result<()> {
    if config.engine == "sqlite" {
        let key = match &point {
            Point::Dump(name) => {
                if name.contains('/') { name.clone() } else { config.at(&format!("dumps/{name}")) }
            }
            Point::Latest => {
                let dumps = config.s3.list(&config.at("dumps/")).await?;
                dumps
                    .iter()
                    .filter(|o| o.key.ends_with(".sql.enc") && !o.key.contains("-before-restore"))
                    .max_by_key(|o| o.key.clone())
                    .map(|o| o.key.clone())
                    .ok_or_else(|| anyhow!("there is no dump in the bucket yet"))?
            }
            Point::Time(_) => bail!("point-in-time recovery is for PostgreSQL; a SQLite database is restored from a dump"),
        };
        if !key.starts_with(&config.prefix) {
            bail!("{key} is not one of this database's backups");
        }
        let file = "/tmp/fyrtal-restore.sql";
        println!("restoring from {key}");
        let bytes = download_to(config, &key, file).await?;
        println!("downloaded and decrypted {}", megabytes(bytes));
        let before = dump(config, "-before-restore").await.context("keeping the database as it is before replacing it")?;
        println!("the database as it was is kept as {before}");
        let sql = tokio::fs::read_to_string(file).await.context("reading decrypted SQLite dump")?;
        let (url, token) = sqlite_target()?;
        let n = sqlite::restore_sql(&url, &token, &sql).await?;
        let _ = tokio::fs::remove_file(file).await;
        println!("the restore is complete ({n} statements)");
        return Ok(());
    }
    if config.engine != "postgres" {
        bail!("restoring from the bucket is for PostgreSQL and SQLite; a Redis database is restored from its volume's snapshots");
    }
    let file = "/tmp/fyrtal-restore.dump";
    match &point {
        Point::Latest | Point::Dump(_) => {
            let key = match &point {
                Point::Dump(name) => {
                    if name.contains('/') { name.clone() } else { config.at(&format!("dumps/{name}")) }
                }
                _ => {
                    let dumps = config.s3.list(&config.at("dumps/")).await?;
                    dumps
                        .iter()
                        .filter(|o| o.key.ends_with(".pgdump.enc") && !o.key.contains("-before-restore"))
                        .max_by_key(|o| o.key.clone())
                        .map(|o| o.key.clone())
                        .ok_or_else(|| anyhow!("there is no dump in the bucket yet"))?
                }
            };
            if !key.starts_with(&config.prefix) {
                bail!("{key} is not one of this database's backups");
            }
            println!("restoring from {key}");
            let bytes = download_to(config, &key, file).await?;
            println!("downloaded and decrypted {}", megabytes(bytes));
        }
        Point::Time(t) => recover_to(config, *t, file).await?,
    }
    // What is there now is kept first, so this restore can itself be undone.
    let before = dump(config, "-before-restore").await.context("keeping the database as it is before replacing it")?;
    println!("the database as it was is kept as {before}");
    load_dump(file).await?;
    let _ = tokio::fs::remove_file(file).await;
    println!("the restore is complete");
    Ok(())
}

async fn wal_push(config: &Config, path: &str) -> Result<()> {
    let name = Path::new(path).file_name().and_then(|n| n.to_str()).ok_or_else(|| anyhow!("{path} names no file"))?;
    let key = config.at(&format!("wal/{name}.enc"));
    let mut upload = Upload::new(&config.s3, &key);
    let mut f = tokio::fs::File::open(path).await.with_context(|| format!("opening {path}"))?;
    encrypt_into(&mut f, &mut upload, config.key()?).await?;
    upload.finish().await?;
    Ok(())
}

/// Exits 1 without fuss when the segment is not there: PostgreSQL asks for ones that do not exist yet.
async fn wal_fetch(config: &Config, name: &str, dest: &str) -> Result<bool> {
    if name.contains('/') {
        bail!("{name} is not a segment's name");
    }
    let Some(response) = config.s3.get(&config.at(&format!("wal/{name}.enc"))).await? else {
        return Ok(false);
    };
    let partial = format!("{dest}.fyrtal-partial");
    let mut out = tokio::fs::File::create(&partial).await?;
    decrypt_from(response, &mut out, config.key()?).await?;
    tokio::fs::rename(&partial, dest).await?;
    Ok(true)
}

async fn list(config: &Config) -> Result<()> {
    for (what, dir) in [("dumps", "dumps/"), ("base backups", "base/")] {
        let objects = config.s3.list(&config.at(dir)).await?;
        println!("{what}: {}", objects.len());
        for o in &objects {
            println!("  {}  {}  {}", o.key.rsplit('/').next().unwrap_or_default(), time::postgres(o.last_modified), megabytes(o.size));
        }
    }
    let wal = config.s3.list(&config.at("wal/")).await?;
    if let (Some(first), Some(last)) = (wal.first(), wal.last()) {
        println!("log segments: {} (from {} to {})", wal.len(), time::postgres(first.last_modified), time::postgres(last.last_modified));
    } else {
        println!("log segments: none");
    }
    Ok(())
}

async fn run(args: &[String]) -> Result<i32> {
    let config = Config::from_env()?;
    match args.first().map(String::as_str) {
        Some("backup") => backup(&config).await.map(|_| 0),
        Some("restore") => {
            let point = match (args.get(1).map(String::as_str), args.get(2)) {
                (None | Some("--latest"), _) => Point::Latest,
                (Some("--dump"), Some(name)) => Point::Dump(name.clone()),
                (Some("--time"), Some(t)) => Point::Time(time::parse(t).ok_or_else(|| anyhow!("{t:?} is not a time; write 2026-11-28T15:13:07Z"))?),
                _ => bail!("restore takes --latest, --dump NAME or --time TIME"),
            };
            restore(&config, point).await.map(|_| 0)
        }
        Some("wal-push") => wal_push(&config, args.get(1).ok_or_else(|| anyhow!("wal-push takes a path"))?).await.map(|_| 0),
        Some("wal-fetch") => {
            let (Some(name), Some(dest)) = (args.get(1), args.get(2)) else { bail!("wal-fetch takes a name and a path") };
            Ok(if wal_fetch(&config, name, dest).await? { 0 } else { 1 })
        }
        Some("list") => list(&config).await.map(|_| 0),
        _ => bail!("usage: fyrtal-dbtool backup | restore [--latest | --dump NAME | --time TIME] | wal-push PATH | wal-fetch NAME DEST | list"),
    }
}

/// Installs the Post-Quantum-first `aws-lc-rs` TLS provider for S3 HTTPS requests.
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
    let args: Vec<String> = std::env::args().skip(1).collect();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("starting the runtime");
    match runtime.block_on(run(&args)) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("fyrtal-dbtool: {e:#}");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(key: &str, at: i64) -> Object {
        Object { key: key.into(), last_modified: at, size: 1 }
    }

    #[test]
    fn retention_keeps_the_newest_whatever_its_age() {
        let day = 86_400;
        let objects = vec![object("d/1", 0), object("d/2", 10 * day), object("d/3", 20 * day)];
        let gone: Vec<String> = expired(&objects, 15 * day).into_iter().map(|o| o.key).collect();
        assert_eq!(gone, vec!["d/1", "d/2"]);
        let gone: Vec<String> = expired(&objects, 100 * day).into_iter().map(|o| o.key).collect();
        assert_eq!(gone, vec!["d/1", "d/2"], "all old, but the newest stays");
    }

    #[test]
    fn log_segments_go_only_once_no_kept_base_needs_them() {
        let wal = vec![object("w/1", 1000), object("w/2", 9000), object("w/3", 20000)];
        assert!(expired_wal(&wal, &[]).is_empty(), "without a base backup nothing is removed");
        let gone: Vec<String> = expired_wal(&wal, &[object("b/1", 13000), object("b/2", 30000)]).into_iter().map(|o| o.key).collect();
        assert_eq!(gone, vec!["w/1", "w/2"]);
    }

    #[test]
    fn the_restored_database_takes_the_live_ones_place() {
        assert_eq!(sibling_url("postgres://app:pw@localhost:5432/app", "postgres").as_deref(), Some("postgres://app:pw@localhost:5432/postgres"));
        assert_eq!(sibling_url("postgres://app:pw@localhost:5432/", "x"), None);
        let sql = swap_sql("app", "app_fyrtal_restoring", "app_fyrtal_replaced");
        let order: Vec<usize> = ["ALLOW_CONNECTIONS false", "pg_terminate_backend", "RENAME TO \"app_fyrtal_replaced\"", "\"app_fyrtal_restoring\" RENAME TO \"app\""]
            .iter()
            .map(|step| sql.find(step).unwrap_or_else(|| panic!("{step} missing")))
            .collect();
        assert!(order.windows(2).all(|w| w[0] < w[1]), "closed, emptied, then renamed: {sql}");
    }

    #[test]
    fn a_backups_time_is_read_from_its_name() {
        assert_eq!(stamp_of("shop/main/base/20261128T020000Z.tar.enc"), time::parse("2026-11-28T02:00:00Z"));
        assert_eq!(stamp_of("shop/main/dumps/20261128T020000Z-before-restore.pgdump.enc"), time::parse("2026-11-28T02:00:00Z"));
        assert_eq!(stamp_of("shop/main/base/garbage"), None);
    }

    #[tokio::test]
    async fn encrypting_a_stream_and_reading_it_back() {
        // The same chunking as an upload, with the bucket replaced by memory.
        std::env::set_var("FYRTAL_BACKUP_KEY", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        for len in [0usize, 5, crypt::CHUNK, crypt::CHUNK * 2 + 3] {
            let data: Vec<u8> = (0..len).map(|i| (i % 253) as u8).collect();
            let key = crypt::key_from_hex(&std::env::var("FYRTAL_BACKUP_KEY").unwrap()).unwrap();
            let (mut sealer, header) = crypt::Sealer::new(key).unwrap();
            let mut sealed = header;
            let mut reader = &data[..];
            let mut current = Vec::new();
            let mut next = Vec::new();
            fill(&mut reader, &mut current, crypt::CHUNK).await.unwrap();
            loop {
                let more = if current.len() == crypt::CHUNK { fill(&mut reader, &mut next, crypt::CHUNK).await.unwrap() } else { 0 };
                sealed.extend(sealer.seal(&current, more == 0).unwrap());
                if more == 0 {
                    break;
                }
                std::mem::swap(&mut current, &mut next);
            }
            let mut opener = crypt::Opener::new(crypt::key_from_hex(&std::env::var("FYRTAL_BACKUP_KEY").unwrap()).unwrap(), &sealed[..crypt::HEADER]).unwrap();
            let records: Vec<&[u8]> = sealed[crypt::HEADER..].chunks(crypt::RECORD).collect();
            let mut back = Vec::new();
            for (i, r) in records.iter().enumerate() {
                back.extend(opener.open(r, i + 1 == records.len()).unwrap());
            }
            assert_eq!(back, data, "{len} bytes");
        }
    }
}
