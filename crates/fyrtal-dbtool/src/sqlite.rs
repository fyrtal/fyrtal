//! SQLite (libSQL `sqld`) logical dump and restore over the Hrana HTTP v2 pipeline.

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
            .header("content-type", "application/json")
            .body(body.to_string())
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

/// Formats one Hrana cell value as a valid SQLite SQL literal.
pub fn sql_literal(cell: &Value) -> Result<String> {
    match cell["type"].as_str() {
        Some("null") | None => Ok("NULL".to_string()),
        Some("integer") => {
            let s = match &cell["value"] {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            Ok(s)
        }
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

fn cell_str(cell: &Value) -> Option<&str> {
    match cell["type"].as_str() {
        Some("text") => cell["value"].as_str(),
        _ => None,
    }
}

/// Dumps the entire SQLite database as a logical SQL script over Hrana HTTP.
pub async fn dump_sql(url: &str, token: &str) -> Result<String> {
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

    // Preserve AUTOINCREMENT counters when sqlite_sequence exists.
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
    Ok(out)
}

/// Splits a SQLite SQL script into individual statements, respecting quotes,
/// comments, and `CREATE TRIGGER ... BEGIN ... END;` blocks.
pub fn split_statements(sql: &str) -> Vec<String> {
    let bytes = sql.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_trigger_body = false;

    while i < bytes.len() {
        match bytes[i] {
            // Single-quoted string literal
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
            // Double-quoted identifier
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
            // Backtick-quoted identifier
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
            // Line comment
            b'-' if i + 1 < bytes.len() && bytes[i + 1] == b'-' => {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            // Block comment
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
            }
            // Statement terminator
            b';' => {
                let candidate = sql[start..i].trim();
                if in_trigger_body {
                    // Check if the token immediately before `;` is `END`.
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

/// Replaces the database's user objects with the contents of `sql` over Hrana HTTP.
pub async fn restore_sql(url: &str, token: &str, sql: &str) -> Result<usize> {
    let stmts = split_statements(sql);
    let mut client = HranaClient::new(url, token)?;

    // Disable foreign keys and drop existing user objects so the dump applies cleanly.
    client.pipeline(&["PRAGMA foreign_keys=OFF"], false).await?;
    let existing = client
        .query(
            "SELECT type, name FROM sqlite_master \
             WHERE type IN ('view', 'trigger', 'table') \
               AND name NOT LIKE 'sqlite_%' \
               AND name NOT LIKE '_litestream_%' \
               AND name NOT LIKE 'libsql_%' \
             ORDER BY CASE type WHEN 'view' THEN 1 WHEN 'trigger' THEN 2 ELSE 3 END",
        )
        .await?;
    let mut drops = Vec::new();
    if let Some(rows) = existing["rows"].as_array() {
        for r in rows {
            let Some(kind) = r.get(0).and_then(cell_str) else { continue };
            let Some(name) = r.get(1).and_then(cell_str) else { continue };
            let kw = match kind {
                "view" => "VIEW",
                "trigger" => "TRIGGER",
                "table" => "TABLE",
                _ => continue,
            };
            drops.push(format!("DROP {kw} IF EXISTS {}", quoted_ident(name)));
        }
    }
    for chunk in drops.chunks(BATCH_SIZE) {
        let refs: Vec<&str> = chunk.iter().map(String::as_str).collect();
        client.pipeline(&refs, false).await?;
    }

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
    fn formats_every_sqlite_cell_type() {
        assert_eq!(sql_literal(&json!({"type": "null"})).unwrap(), "NULL");
        assert_eq!(sql_literal(&json!({"type": "integer", "value": "42"})).unwrap(), "42");
        assert_eq!(sql_literal(&json!({"type": "float", "value": 3.5})).unwrap(), "3.5");
        assert_eq!(sql_literal(&json!({"type": "float", "value": 2.0})).unwrap(), "2.0");
        assert_eq!(sql_literal(&json!({"type": "text", "value": "it's ok"})).unwrap(), "'it''s ok'");
        assert_eq!(sql_literal(&json!({"type": "blob", "base64": "AQID"})).unwrap(), "X'010203'");
    }

    #[test]
    fn splits_statements_with_quotes_comments_and_triggers() {
        let sql = "
            -- leading comment
            PRAGMA foreign_keys=OFF;
            CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);
            INSERT INTO notes VALUES(1, 'hello; ''world'' -- not a comment');
            /* block; comment */
            CREATE TRIGGER tr AFTER INSERT ON notes BEGIN
                INSERT INTO notes VALUES(99, 'inside; trigger');
            END;
            COMMIT;
        ";
        let stmts = split_statements(sql);
        assert_eq!(stmts.len(), 5);
        assert!(stmts[0].ends_with("PRAGMA foreign_keys=OFF"));
        assert!(stmts[1].starts_with("CREATE TABLE notes"));
        assert!(stmts[2].contains("'hello; ''world'' -- not a comment'"));
        assert!(stmts[3].contains("CREATE TRIGGER tr") && stmts[3].ends_with("END"));
        assert_eq!(stmts[4], "COMMIT");
    }
}
