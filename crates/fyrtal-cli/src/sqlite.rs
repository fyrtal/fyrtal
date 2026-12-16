//! Interactive SQLite (libSQL) shell, dump, and load over the Hrana HTTP v2 pipeline.

use std::io::{self, IsTerminal, Read, Write};
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use serde_json::{json, Value};

const BATCH_SIZE: usize = 50;

pub struct HranaClient {
    http: reqwest::Client,
    endpoint: String,
    token: String,
    baton: Option<String>,
}

impl HranaClient {
    pub fn new(url: &str, token: &str) -> Result<Self> {
        let endpoint = format!("{}/v2/pipeline", url.trim_end_matches('/'));
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(120))
            .build()
            .context("building HTTP client for SQLite")?;
        Ok(Self {
            http,
            endpoint,
            token: token.to_string(),
            baton: None,
        })
    }

    pub async fn pipeline(&mut self, statements: &[&str], close: bool) -> Result<Vec<Value>> {
        let mut requests: Vec<Value> = statements
            .iter()
            .map(|sql| json!({ "type": "execute", "stmt": { "sql": sql } }))
            .collect();
        if close {
            requests.push(json!({ "type": "close" }));
        }
        let body = json!({
            "baton": self.baton,
            "requests": requests,
        });
        let resp = self
            .http
            .post(&self.endpoint)
            .bearer_auth(&self.token)
            .json(&body)
            .send()
            .await
            .with_context(|| format!("reaching SQLite server at {}", self.endpoint))?;
        let status = resp.status();
        let text = resp.text().await.context("reading SQLite server response")?;
        if !status.is_success() {
            let msg = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| v["error"].as_str().map(str::to_string))
                .unwrap_or_else(|| text.trim().to_string());
            bail!("SQLite server returned {status}: {msg}");
        }
        let parsed: Value = serde_json::from_str(&text).context("parsing SQLite server response")?;
        self.baton = parsed["baton"].as_str().map(str::to_string);
        let results = parsed["results"]
            .as_array()
            .ok_or_else(|| anyhow!("SQLite server response missing results"))?;
        let mut out = Vec::with_capacity(statements.len());
        for (i, res) in results.iter().take(statements.len()).enumerate() {
            if res["type"] != "ok" {
                let msg = res["error"]["message"]
                    .as_str()
                    .unwrap_or("statement failed");
                bail!("SQL statement {} failed: {msg}", i + 1);
            }
            out.push(res["response"]["result"].clone());
        }
        Ok(out)
    }

    pub async fn query(&mut self, sql: &str) -> Result<Value> {
        let mut res = self.pipeline(&[sql], false).await?;
        Ok(res.pop().unwrap_or(Value::Null))
    }

    pub async fn close(mut self) {
        if self.baton.is_some() {
            let _ = self.pipeline(&[], true).await;
        }
    }
}

fn quoted_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn cell_display(cell: &Value) -> String {
    match cell["type"].as_str() {
        Some("null") | None => "NULL".to_string(),
        Some("blob") => {
            let b64 = cell["base64"].as_str().unwrap_or_default();
            let pad = b64.bytes().rev().take_while(|&c| c == b'=').count();
            let bytes = (b64.len() * 3 / 4).saturating_sub(pad);
            format!("<blob, {bytes} bytes>")
        }
        _ => match &cell["value"] {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        },
    }
}

fn cell_str(cell: &Value) -> Option<&str> {
    match cell["type"].as_str() {
        Some("text") => cell["value"].as_str(),
        _ => None,
    }
}

pub fn sql_literal(cell: &Value) -> Result<String> {
    match cell["type"].as_str() {
        Some("null") | None => Ok("NULL".to_string()),
        Some("integer") => Ok(match &cell["value"] {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        }),
        Some("float") => {
            let v = cell["value"]
                .as_f64()
                .or_else(|| cell["value"].as_str().and_then(|s| s.parse().ok()))
                .ok_or_else(|| anyhow!("invalid float cell: {cell}"))?;
            if v.is_nan() {
                Ok("NULL".to_string())
            } else if v.is_infinite() {
                Ok(if v.is_sign_positive() { "9e999" } else { "-9e999" }.to_string())
            } else {
                let s = format!("{v}");
                if s.contains('.') || s.contains('e') || s.contains('E') {
                    Ok(s)
                } else {
                    Ok(format!("{s}.0"))
                }
            }
        }
        Some("text") => {
            let s = cell["value"].as_str().unwrap_or_default();
            if s.contains('\0') {
                let hex: String = s.as_bytes().iter().map(|b| format!("{b:02X}")).collect();
                Ok(format!("CAST(X'{hex}' AS TEXT)"))
            } else {
                Ok(format!("'{}'", s.replace('\'', "''")))
            }
        }
        Some("blob") => {
            let b64 = cell["base64"].as_str().unwrap_or_default();
            let raw = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .context("decoding SQLite blob cell")?;
            let hex: String = raw.iter().map(|b| format!("{b:02X}")).collect();
            Ok(format!("X'{hex}'"))
        }
        Some(other) => bail!("unsupported SQLite cell type {other:?}"),
    }
}

pub fn format_table(result: &Value) -> String {
    let cols: Vec<String> = result["cols"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|c| c["name"].as_str().unwrap_or_default().to_string())
                .collect()
        })
        .unwrap_or_default();
    let rows: Vec<Vec<String>> = result["rows"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|r| {
                    r.as_array()
                        .map(|cells| cells.iter().map(cell_display).collect())
                        .unwrap_or_default()
                })
                .collect()
        })
        .unwrap_or_default();

    if cols.is_empty() {
        let affected = result["affected_row_count"].as_u64().unwrap_or(0);
        return format!("OK ({affected} row{} affected)\n", if affected == 1 { "" } else { "s" });
    }

    let mut widths: Vec<usize> = cols.iter().map(|c| c.chars().count()).collect();
    for r in &rows {
        for (i, cell) in r.iter().enumerate() {
            if let Some(w) = widths.get_mut(i) {
                *w = (*w).max(cell.chars().count());
            }
        }
    }

    let mut out = String::new();
    let write_row = |out: &mut String, cells: &[String]| {
        for (i, cell) in cells.iter().enumerate() {
            if i > 0 {
                out.push_str(" | ");
            }
            let w = widths.get(i).copied().unwrap_or(0);
            out.push_str(cell);
            let pad = w.saturating_sub(cell.chars().count());
            for _ in 0..pad {
                out.push(' ');
            }
        }
        out.push('\n');
    };

    write_row(&mut out, &cols);
    for (i, w) in widths.iter().enumerate() {
        if i > 0 {
            out.push_str("-+-");
        }
        for _ in 0..*w {
            out.push('-');
        }
    }
    out.push('\n');
    for r in &rows {
        write_row(&mut out, r);
    }
    out
}

pub fn split_statements(sql: &str) -> Vec<String> {
    let bytes = sql.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_trigger_body = false;

    while i < bytes.len() {
        match bytes[i] {
            b'\'' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\'' {
                        i += 1;
                        if i < bytes.len() && bytes[i] == b'\'' {
                            i += 1;
                        } else {
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            b'"' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'"' {
                        i += 1;
                        if i < bytes.len() && bytes[i] == b'"' {
                            i += 1;
                        } else {
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            b'`' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'`' {
                        i += 1;
                        if i < bytes.len() && bytes[i] == b'`' {
                            i += 1;
                        } else {
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            b'-' if i + 1 < bytes.len() && bytes[i + 1] == b'-' => {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
            }
            b';' => {
                let candidate = sql[start..i].trim();
                if in_trigger_body {
                    let ends_with_end = candidate
                        .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                        .find(|w| !w.is_empty())
                        .is_some_and(|w| w.eq_ignore_ascii_case("END"));
                    if ends_with_end {
                        in_trigger_body = false;
                        if !candidate.is_empty() {
                            out.push(candidate.to_string());
                        }
                        start = i + 1;
                    }
                    i += 1;
                } else {
                    if !candidate.is_empty() && !is_only_comments(candidate) {
                        out.push(candidate.to_string());
                    }
                    i += 1;
                    start = i;
                }
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let word_start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                if !in_trigger_body && sql[word_start..i].eq_ignore_ascii_case("BEGIN") {
                    let prefix = sql[start..word_start].to_ascii_uppercase();
                    if prefix.contains("CREATE") && prefix.contains("TRIGGER") {
                        in_trigger_body = true;
                    }
                }
            }
            _ => i += 1,
        }
    }

    let tail = sql[start..].trim();
    if !tail.is_empty() && !is_only_comments(tail) {
        out.push(tail.to_string());
    }
    out
}

fn is_only_comments(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
        } else if bytes[i] == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            return false;
        }
    }
    true
}

/// Interactive (or piped) SQLite shell over Hrana HTTP.
pub async fn shell(url: &str, token: &str) -> Result<bool> {
    let mut client = HranaClient::new(url, token)?;
    let interactive = io::stdin().is_terminal();
    if interactive {
        eprintln!("Connected to SQLite (libSQL). End statements with ';', or use .tables, .schema, .quit.");
    }

    let stdin = io::stdin();
    let mut buf = String::new();
    let mut line = String::new();
    let mut had_error = false;

    loop {
        if interactive {
            eprint!("{}", if buf.trim().is_empty() { "sqlite> " } else { "   ...> " });
            let _ = io::stderr().flush();
        }
        line.clear();
        let n = stdin.read_line(&mut line).context("reading stdin")?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if buf.trim().is_empty() && trimmed.starts_with('.') {
            let mut parts = trimmed.split_whitespace();
            match parts.next().unwrap_or_default() {
                ".quit" | ".exit" => break,
                ".help" => {
                    println!(".tables          List user tables");
                    println!(".schema [NAME]   Show CREATE statements");
                    println!(".quit            Exit the shell");
                }
                ".tables" => {
                    match client
                        .query(
                            "SELECT name FROM sqlite_master \
                             WHERE type = 'table' AND name NOT LIKE 'sqlite_%' \
                               AND name NOT LIKE '_litestream_%' AND name NOT LIKE 'libsql_%' \
                             ORDER BY name",
                        )
                        .await
                    {
                        Ok(res) => print!("{}", format_table(&res)),
                        Err(e) => {
                            eprintln!("error: {e:#}");
                            had_error = true;
                        }
                    }
                }
                ".schema" => {
                    let sql = match parts.next() {
                        Some(name) => format!(
                            "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL AND name = '{}' ORDER BY rowid",
                            name.replace('\'', "''")
                        ),
                        None => "SELECT sql FROM sqlite_master \
                                 WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' \
                                   AND name NOT LIKE '_litestream_%' AND name NOT LIKE 'libsql_%' \
                                 ORDER BY rowid"
                            .to_string(),
                    };
                    match client.query(&sql).await {
                        Ok(res) => {
                            if let Some(rows) = res["rows"].as_array() {
                                for r in rows {
                                    if let Some(ddl) = r.get(0).and_then(cell_str) {
                                        println!("{};", ddl.trim_end().trim_end_matches(';'));
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            eprintln!("error: {e:#}");
                            had_error = true;
                        }
                    }
                }
                other => {
                    eprintln!("unknown command {other:?} (try .help)");
                    had_error = true;
                }
            }
            continue;
        }

        buf.push_str(&line);
        if buf.trim_end().ends_with(';') {
            let stmts = split_statements(&buf);
            buf.clear();
            for stmt in stmts {
                match client.query(&stmt).await {
                    Ok(res) => print!("{}", format_table(&res)),
                    Err(e) => {
                        eprintln!("error: {e:#}");
                        had_error = true;
                        if !interactive {
                            client.close().await;
                            return Ok(false);
                        }
                    }
                }
            }
        }
    }

    // Run any trailing statement without a final semicolon (common in piped one-liners).
    for stmt in split_statements(&buf) {
        match client.query(&stmt).await {
            Ok(res) => print!("{}", format_table(&res)),
            Err(e) => {
                eprintln!("error: {e:#}");
                had_error = true;
            }
        }
    }

    client.close().await;
    Ok(!had_error)
}

/// Dumps a SQLite database as a logical SQL script to `output` or stdout.
pub async fn dump(url: &str, token: &str, output: Option<&Path>) -> Result<()> {
    let mut client = HranaClient::new(url, token)?;
    let mut out = String::new();
    out.push_str("PRAGMA foreign_keys=OFF;\nBEGIN TRANSACTION;\n");

    let tables = client
        .query(
            "SELECT name, sql FROM sqlite_master \
             WHERE type = 'table' AND sql IS NOT NULL \
               AND name NOT LIKE 'sqlite_%' \
               AND name NOT LIKE '_litestream_%' \
               AND name NOT LIKE 'libsql_%' \
             ORDER BY rowid",
        )
        .await?;

    let table_rows = tables["rows"].as_array().cloned().unwrap_or_default();
    for row in &table_rows {
        let Some(name) = row.get(0).and_then(cell_str) else { continue };
        let Some(ddl) = row.get(1).and_then(cell_str) else { continue };
        out.push_str(ddl.trim_end());
        if !ddl.trim_end().ends_with(';') {
            out.push(';');
        }
        out.push('\n');

        let data = client.query(&format!("SELECT * FROM {}", quoted_ident(name))).await?;
        if let Some(rows) = data["rows"].as_array() {
            for r in rows {
                let Some(cells) = r.as_array() else { continue };
                let mut vals = Vec::with_capacity(cells.len());
                for c in cells {
                    vals.push(sql_literal(c)?);
                }
                out.push_str(&format!(
                    "INSERT INTO {} VALUES({});\n",
                    quoted_ident(name),
                    vals.join(",")
                ));
            }
        }
    }

    let has_seq = client
        .query("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_sequence'")
        .await?;
    if has_seq["rows"].as_array().is_some_and(|r| !r.is_empty()) {
        out.push_str("DELETE FROM sqlite_sequence;\n");
        let seq_rows = client.query("SELECT name, seq FROM sqlite_sequence").await?;
        if let Some(rows) = seq_rows["rows"].as_array() {
            for r in rows {
                let Some(cells) = r.as_array() else { continue };
                if cells.len() >= 2 {
                    out.push_str(&format!(
                        "INSERT INTO sqlite_sequence VALUES({},{});\n",
                        sql_literal(&cells[0])?,
                        sql_literal(&cells[1])?,
                    ));
                }
            }
        }
    }

    let objects = client
        .query(
            "SELECT sql FROM sqlite_master \
             WHERE type IN ('index', 'view', 'trigger') AND sql IS NOT NULL \
               AND name NOT LIKE 'sqlite_%' \
               AND name NOT LIKE '_litestream_%' \
               AND name NOT LIKE 'libsql_%' \
             ORDER BY CASE type WHEN 'index' THEN 1 WHEN 'view' THEN 2 ELSE 3 END, rowid",
        )
        .await?;
    if let Some(rows) = objects["rows"].as_array() {
        for row in rows {
            if let Some(ddl) = row.get(0).and_then(cell_str) {
                out.push_str(ddl.trim_end());
                if !ddl.trim_end().ends_with(';') {
                    out.push(';');
                }
                out.push('\n');
            }
        }
    }

    out.push_str("COMMIT;\nPRAGMA foreign_keys=ON;\n");
    client.close().await;

    match output {
        Some(path) => std::fs::write(path, out).with_context(|| format!("writing {}", path.display()))?,
        None => {
            let mut stdout = io::stdout().lock();
            stdout.write_all(out.as_bytes()).context("writing dump to stdout")?;
            stdout.flush()?;
        }
    }
    Ok(())
}

/// Loads a SQL script (from `file` or `-` for stdin) into a SQLite database over Hrana HTTP.
pub async fn load(url: &str, token: &str, file: &Path) -> Result<usize> {
    let sql = if file.as_os_str() == "-" {
        let mut s = String::new();
        io::stdin().read_to_string(&mut s).context("reading SQL from stdin")?;
        s
    } else {
        std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?
    };
    let stmts = split_statements(&sql);
    let mut client = HranaClient::new(url, token)?;
    for (idx, chunk) in stmts.chunks(BATCH_SIZE).enumerate() {
        let is_last = (idx + 1) * BATCH_SIZE >= stmts.len();
        let refs: Vec<&str> = chunk.iter().map(String::as_str).collect();
        client.pipeline(&refs, is_last).await?;
    }
    if stmts.is_empty() {
        client.close().await;
    }
    Ok(stmts.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_table_output_cleanly() {
        let res = json!({
            "cols": [{"name": "id"}, {"name": "name"}],
            "rows": [
                [{"type": "integer", "value": "1"}, {"type": "text", "value": "alpha"}],
                [{"type": "integer", "value": "2"}, {"type": "null"}]
            ],
            "affected_row_count": 0
        });
        let table = format_table(&res);
        assert_eq!(table, "id | name \n---+------\n1  | alpha\n2  | NULL \n");
    }

    #[test]
    fn formats_dml_affected_rows() {
        let res = json!({ "cols": [], "rows": [], "affected_row_count": 3 });
        assert_eq!(format_table(&res), "OK (3 rows affected)\n");
    }
}
