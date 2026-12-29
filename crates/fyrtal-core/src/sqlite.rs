//! SQLite databases: `engine: sqlite` runs libSQL's server, `sqld`, and this is
//! what the control plane does for one.
//!
//! The server takes no password. It is given the public half of an Ed25519 key
//! pair and lets in whoever presents a token signed with the private half. Both
//! are worked out from the password the platform already keeps for every
//! database, so nothing more is stored, and changing that password changes both.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::{Digest, Sha256};

fn key_pair(password: &str) -> Ed25519KeyPair {
    let mut hash = Sha256::new();
    hash.update(b"fyrtal sqlite auth key v1\0");
    hash.update(password.as_bytes());
    // Any 32 bytes are a seed.
    Ed25519KeyPair::from_seed_unchecked(&hash.finalize()).expect("32 bytes are an Ed25519 seed")
}

/// What the server checks tokens against, as it wants it in `SQLD_AUTH_JWT_KEY`.
pub fn auth_key(password: &str) -> String {
    URL_SAFE_NO_PAD.encode(key_pair(password).public_key().as_ref())
}

/// A token the server accepts. It does not run out: it stops working when the
/// database's password, and so the key, is changed. Always the same for the same
/// password, so a pod is not restarted for a token that only looks new.
pub fn token(password: &str, read_only: bool) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"JWT"}"#);
    let claims = URL_SAFE_NO_PAD.encode(if read_only { br#"{"a":"ro"}"# } else { br#"{"a":"rw"}"# });
    let signed = format!("{header}.{claims}");
    let signature = URL_SAFE_NO_PAD.encode(key_pair(password).sign(signed.as_bytes()).as_ref());
    format!("{signed}.{signature}")
}

/// Asks the server in `pod` to run `requests`, which are requests of libSQL's
/// "Hrana over HTTP" pipeline, and gives back one result for each: `{"type":"ok",
/// "response":…}` or `{"type":"error","error":{"message":…}}`.
///
/// The image has no HTTP client, so the request is written to the server's port by
/// the shell itself. The token is one the pod already holds, named here and read
/// there: it is not part of the command.
pub async fn ask(
    requests_to: &crate::requests::Requests,
    host: uuid::Uuid,
    pod: &str,
    read_only: bool,
    mut requests: Vec<serde_json::Value>,
    timeout_secs: u64,
) -> Result<Vec<serde_json::Value>, String> {
    use fyrtal_spec::app::{SQLITE_POD_READ_TOKEN, SQLITE_POD_TOKEN, SQLITE_PORT};
    let asked = requests.len();
    requests.push(serde_json::json!({ "type": "close" }));
    let body = base64::engine::general_purpose::STANDARD.encode(serde_json::json!({ "requests": requests }).to_string());
    let token_var = if read_only { SQLITE_POD_READ_TOKEN } else { SQLITE_POD_TOKEN };
    // Lengths are counted in bytes, which is what Content-Length says.
    let script = format!(
        "LC_ALL=C; b=$(printf %s \"$1\" | base64 -d); exec 3<>/dev/tcp/localhost/{SQLITE_PORT} || exit 7; \
         printf \"POST /v2/pipeline HTTP/1.0\\r\\nHost: localhost\\r\\nAuthorization: Bearer %s\\r\\nContent-Type: application/json\\r\\nContent-Length: %s\\r\\n\\r\\n%s\" \
         \"${{!2}}\" \"${{#b}}\" \"$b\" >&3; cat <&3"
    );
    let command = format!("bash -c '{script}' _ {body} {token_var}");
    let answer = requests_to
        .exec_on_pod(host, pod, &command, timeout_secs)
        .await
        .ok_or_else(|| "the database's host did not answer in time".to_string())?;
    if answer["exit_code"].as_i64() != Some(0) {
        let code = answer["exit_code"].as_i64();
        let why = answer["error"].as_str().filter(|s| !s.is_empty()).or(answer["stderr"].as_str()).unwrap_or_default().trim();
        return Err(match code {
            Some(127) => "the SQLite pod image does not have `bash` and `base64`, which console queries need".to_string(),
            Some(7) => format!("the database's server is not accepting connections on port {SQLITE_PORT}"),
            _ if !why.is_empty() => why.to_string(),
            _ => "the database's server could not be reached".to_string(),
        });
    }
    let (results, _) = read_answer(answer["stdout"].as_str().unwrap_or_default())?;
    Ok(results.into_iter().take(asked).collect())
}

/// Takes an HTTP answer apart: the results in its body, or what the server said instead.
fn read_answer(raw: &str) -> Result<(Vec<serde_json::Value>, u16), String> {
    let (head, body) = raw.split_once("\r\n\r\n").ok_or_else(|| "the database's server gave no answer".to_string())?;
    let status: u16 = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if status != 200 {
        // An error comes as `{"error": "…"}`; anything else is passed on as it is.
        let said = serde_json::from_str::<serde_json::Value>(body)
            .ok()
            .and_then(|v| v["error"].as_str().map(str::to_string))
            .unwrap_or_else(|| body.trim().to_string());
        return Err(if said.is_empty() { format!("the database's server answered {status}") } else { said.chars().take(400).collect() });
    }
    let parsed: serde_json::Value = serde_json::from_str(body).map_err(|_| "the database's server gave an answer that cannot be read".to_string())?;
    Ok((parsed["results"].as_array().cloned().unwrap_or_default(), status))
}

/// One statement, as a request of the pipeline.
pub fn execute(sql: &str) -> serde_json::Value {
    serde_json::json!({ "type": "execute", "stmt": { "sql": sql } })
}

/// Column names, stringified row values, and affected-row count from one SQLite statement.
pub type QueryRows = (Vec<String>, Vec<Vec<String>>, u64);

/// The rows of a result, or the error the server gave for it.
pub fn rows_of(result: &serde_json::Value) -> Result<QueryRows, String> {
    if result["type"] != "ok" {
        return Err(result["error"]["message"].as_str().unwrap_or("the statement failed").to_string());
    }
    let answer = &result["response"]["result"];
    let columns = answer["cols"].as_array().map(|c| c.iter().map(|c| c["name"].as_str().unwrap_or_default().to_string()).collect()).unwrap_or_default();
    let rows = answer["rows"]
        .as_array()
        .map(|rows| rows.iter().map(|row| row.as_array().map(|cells| cells.iter().map(cell_text).collect()).unwrap_or_default()).collect())
        .unwrap_or_default();
    Ok((columns, rows, answer["affected_row_count"].as_u64().unwrap_or(0)))
}

/// A value as the console shows it. Nothing for NULL, as the other engines' tables have it.
fn cell_text(cell: &serde_json::Value) -> String {
    match cell["type"].as_str() {
        Some("null") | None => String::new(),
        Some("blob") => {
            let bytes = cell["base64"].as_str().map_or(0, |b| {
                let pad = b.bytes().rev().take_while(|&c| c == b'=').count();
                (b.len() * 3 / 4).saturating_sub(pad)
            });
            format!("<blob, {bytes} bytes>")
        }
        _ => match &cell["value"] {
            serde_json::Value::String(text) => text.clone(),
            other => other.to_string(),
        },
    }
}

/// A name as SQLite wants it quoted.
pub fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{UnparsedPublicKey, ED25519};

    #[test]
    fn a_token_is_signed_by_the_key_the_server_is_given() {
        let key = URL_SAFE_NO_PAD.decode(auth_key("secret")).unwrap();
        assert_eq!(key.len(), 32);
        for read_only in [false, true] {
            let token = token("secret", read_only);
            let (signed, signature) = token.rsplit_once('.').unwrap();
            let signature = URL_SAFE_NO_PAD.decode(signature).unwrap();
            UnparsedPublicKey::new(&ED25519, &key).verify(signed.as_bytes(), &signature).unwrap();
            let claims = URL_SAFE_NO_PAD.decode(signed.split('.').nth(1).unwrap()).unwrap();
            assert_eq!(claims, if read_only { br#"{"a":"ro"}"#.to_vec() } else { br#"{"a":"rw"}"#.to_vec() });
        }
    }

    #[test]
    fn the_same_password_gives_the_same_key_and_token_and_another_gives_others() {
        assert_eq!(auth_key("a"), auth_key("a"));
        assert_eq!(token("a", false), token("a", false));
        assert_ne!(auth_key("a"), auth_key("b"));
        assert_ne!(token("a", false), token("b", false));
        assert_ne!(token("a", false), token("a", true));
    }

    #[test]
    fn an_answer_is_taken_apart() {
        let raw = "HTTP/1.0 200 OK\r\ncontent-type: application/json\r\n\r\n{\"baton\":null,\"results\":[{\"type\":\"ok\",\"response\":{\"type\":\"execute\",\"result\":{\"cols\":[{\"name\":\"n\"},{\"name\":\"t\"},{\"name\":\"z\"}],\"rows\":[[{\"type\":\"integer\",\"value\":\"7\"},{\"type\":\"text\",\"value\":\"a\"},{\"type\":\"null\"}]],\"affected_row_count\":0}}},{\"type\":\"error\",\"error\":{\"message\":\"no such table: x\"}}]}";
        let (results, _) = read_answer(raw).unwrap();
        let (columns, rows, _) = rows_of(&results[0]).unwrap();
        assert_eq!(columns, ["n", "t", "z"]);
        assert_eq!(rows, [["7".to_string(), "a".to_string(), String::new()]]);
        assert_eq!(rows_of(&results[1]).unwrap_err(), "no such table: x");
        assert!(read_answer("HTTP/1.0 401 Unauthorized\r\n\r\n").unwrap_err().contains("401"));
        assert_eq!(cell_text(&serde_json::json!({ "type": "blob", "base64": "AA==" })), "<blob, 1 bytes>");
        assert_eq!(cell_text(&serde_json::json!({ "type": "blob", "base64": "AAA=" })), "<blob, 2 bytes>");
        assert_eq!(cell_text(&serde_json::json!({ "type": "blob", "base64": "AAAA" })), "<blob, 3 bytes>");
        assert_eq!(quoted("a\"b"), "\"a\"\"b\"");
    }

    /// Not a check: prints a key and tokens to try against a real server by hand.
    #[test]
    #[ignore]
    fn print_for_a_real_server() {
        println!("KEY={}\nRW={}\nRO={}", auth_key("try"), token("try", false), token("try", true));
    }
}
