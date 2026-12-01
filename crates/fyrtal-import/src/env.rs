//! Reading many secrets at once from whatever a person has at hand.

use crate::util::is_env_name;

/// Parses a list of variables for bulk secret import.
///
/// Accepts a `.env` file, the output of `heroku config` and of
/// `heroku config --shell`, and a JSON object of strings. Returns the pairs
/// in the order they appear; a name given twice keeps its last value. An
/// invalid name is an error that says which line it is on, because silently
/// skipping a secret is worse than refusing the paste.
pub fn parse_env(text: &str) -> Result<Vec<(String, String)>, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut put = |name: String, value: String| match pairs.iter_mut().find(|(n, _)| *n == name) {
        Some(pair) => pair.1 = value,
        None => pairs.push((name, value)),
    };

    if text.trim_start().starts_with('{') {
        let object: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(text).map_err(|e| format!("this looks like JSON but is not a valid object: {e}"))?;
        for (name, value) in object {
            if !is_env_name(&name) {
                return Err(format!("{name:?} is not a valid name: use letters, digits and _ and do not start with a digit"));
            }
            let value = match value {
                serde_json::Value::String(s) => s,
                serde_json::Value::Number(n) => n.to_string(),
                serde_json::Value::Bool(b) => b.to_string(),
                _ => return Err(format!("the value of {name} must be a string")),
            };
            put(name, value);
        }
        return Ok(pairs);
    }

    let lines: Vec<&str> = text.lines().collect();
    let mut at = 0;
    while at < lines.len() {
        let number = at + 1;
        let line = lines[at].trim();
        at += 1;
        // `=== my-app Config Vars` heads the output of `heroku config`.
        if line.is_empty() || line.starts_with('#') || line.starts_with("===") {
            continue;
        }
        let line = match line.strip_prefix("export") {
            Some(rest) if rest.starts_with([' ', '\t']) => rest.trim_start(),
            _ => line,
        };
        let Some(split) = line.find(['=', ':']) else {
            return Err(format!("line {number}: expected NAME=value"));
        };
        let name = line[..split].trim_end();
        if !is_env_name(name) {
            return Err(format!(
                "line {number}: {name:?} is not a valid name: use letters, digits and _ and do not start with a digit"
            ));
        }
        let rest = &line[split + 1..];
        let value = if line.as_bytes()[split] == b':' {
            // `heroku config` prints `NAME:   value`, the value as it is.
            rest.trim().to_string()
        } else {
            let rest = rest.trim_start();
            match rest.chars().next() {
                Some(quote @ ('"' | '\'')) => {
                    // A quoted value may run over several lines; scan incrementally so parsing stays O(N).
                    let mut value = String::new();
                    let mut chunk = &rest[1..];
                    let mut pending_escape = false;
                    loop {
                        if let Some(after) = unquote_chunk(chunk, quote, &mut value, &mut pending_escape) {
                            let after = after.trim();
                            if !after.is_empty() && !after.starts_with('#') {
                                return Err(format!("line {number}: unexpected text after the closing quote of {name}"));
                            }
                            break value;
                        }
                        if at < lines.len() {
                            if pending_escape {
                                value.push('\\');
                                pending_escape = false;
                            }
                            value.push('\n');
                            chunk = lines[at];
                            at += 1;
                        } else {
                            return Err(format!("line {number}: the quote that opens the value of {name} is never closed"));
                        }
                    }
                }
                // Unquoted: a `#` after a space starts a comment.
                _ => {
                    let end = rest.find(" #").or_else(|| rest.find("\t#")).unwrap_or(rest.len());
                    rest[..end].trim_end().to_string()
                }
            }
        };
        put(name.to_string(), value);
    }
    Ok(pairs)
}

/// Scans one line of a quoted value into `value`. Returns the slice after the
/// closing quote if it closed on this line, or `None` if it continues.
/// Single quotes take everything literally; double quotes know the usual escapes.
fn unquote_chunk<'a>(body: &'a str, quote: char, value: &mut String, pending_escape: &mut bool) -> Option<&'a str> {
    let mut chars = body.char_indices();
    while let Some((i, c)) = chars.next() {
        if *pending_escape {
            *pending_escape = false;
            match c {
                'n' => value.push('\n'),
                'r' => value.push('\r'),
                't' => value.push('\t'),
                escaped @ ('"' | '\\' | '$' | '`' | '\'') => value.push(escaped),
                other => {
                    value.push('\\');
                    value.push(other);
                }
            }
            continue;
        }
        if c == quote {
            return Some(&body[i + 1..]);
        }
        if c == '\\' && quote == '"' {
            *pending_escape = true;
            continue;
        }
        value.push(c);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(text: &str) -> Vec<(String, String)> {
        parse_env(text).unwrap()
    }

    fn pair(name: &str, value: &str) -> (String, String) {
        (name.to_string(), value.to_string())
    }

    #[test]
    fn reads_a_dotenv_file() {
        let text = r#"
# Payment provider
STRIPE_KEY=sk_live_123
export SESSION_SECRET="a b\tc \"quoted\" \\ $x"
  LITERAL='no $expansion\n here'   # trailing comment
EMPTY=
SPACED = padded value   # comment
URL=https://example.com/a?b=c#fragment
QUOTED_EMPTY=""
"#;
        assert_eq!(
            pairs(text),
            [
                pair("STRIPE_KEY", "sk_live_123"),
                pair("SESSION_SECRET", "a b\tc \"quoted\" \\ $x"),
                pair("LITERAL", "no $expansion\\n here"),
                pair("EMPTY", ""),
                pair("SPACED", "padded value"),
                pair("URL", "https://example.com/a?b=c#fragment"),
                pair("QUOTED_EMPTY", ""),
            ]
        );
    }

    #[test]
    fn a_quoted_value_may_span_lines() {
        let text = "PRIVATE_KEY=\"-----BEGIN-----\nabc\\ndef\n-----END-----\"\nAFTER=1\r\n";
        assert_eq!(pairs(text), [pair("PRIVATE_KEY", "-----BEGIN-----\nabc\ndef\n-----END-----"), pair("AFTER", "1")]);
    }

    #[test]
    fn reads_the_output_of_heroku_config() {
        let text = "=== shop Config Vars\n\nDATABASE_URL:      postgres://u:p@ec2.example.com:5432/d1?sslmode=require\nRAILS_ENV:         production\nSECRET_KEY_BASE:   0a1b=2c\nEMPTY:\n";
        assert_eq!(
            pairs(text),
            [
                pair("DATABASE_URL", "postgres://u:p@ec2.example.com:5432/d1?sslmode=require"),
                pair("RAILS_ENV", "production"),
                pair("SECRET_KEY_BASE", "0a1b=2c"),
                pair("EMPTY", ""),
            ]
        );
    }

    #[test]
    fn reads_the_output_of_heroku_config_shell() {
        let text = "DATABASE_URL=postgres://u:p@host:5432/d1\nMOTD='hello world'\nRAILS_ENV=production\n";
        assert_eq!(
            pairs(text),
            [pair("DATABASE_URL", "postgres://u:p@host:5432/d1"), pair("MOTD", "hello world"), pair("RAILS_ENV", "production")]
        );
    }

    #[test]
    fn reads_a_json_object() {
        let text = r#" {"API_KEY": "abc", "PORT": 8080, "DEBUG": false, "MULTI": "a\nb"} "#;
        assert_eq!(pairs(text), [pair("API_KEY", "abc"), pair("PORT", "8080"), pair("DEBUG", "false"), pair("MULTI", "a\nb")]);
        assert!(parse_env(r#"{"A": {"nested": 1}}"#).unwrap_err().contains("value of A must be a string"));
        assert!(parse_env(r#"{"A": "#).unwrap_err().contains("not a valid object"));
        assert!(parse_env(r#"{"my-key": "x"}"#).unwrap_err().contains("\"my-key\" is not a valid name"));
    }

    #[test]
    fn the_last_value_of_a_name_wins_in_its_first_place() {
        assert_eq!(pairs("A=1\nB=2\nA=3\n"), [pair("A", "3"), pair("B", "2")]);
        assert!(pairs("").is_empty());
        assert!(pairs("# nothing\n\n").is_empty());
    }

    #[test]
    fn refuses_bad_lines_and_names_them() {
        let e = parse_env("GOOD=1\n\n2FA_KEY=x\n").unwrap_err();
        assert!(e.starts_with("line 3:") && e.contains("\"2FA_KEY\""), "{e}");
        let e = parse_env("my-key=x").unwrap_err();
        assert!(e.starts_with("line 1:") && e.contains("\"my-key\""), "{e}");
        let e = parse_env("A=1\njust some words\n").unwrap_err();
        assert!(e.starts_with("line 2:") && e.contains("NAME=value"), "{e}");
        let e = parse_env("A=1\nB=\"never closed\nC=2\n").unwrap_err();
        assert!(e.starts_with("line 2:") && e.contains("never closed"), "{e}");
        let e = parse_env("A=\"x\" y\n").unwrap_err();
        assert!(e.starts_with("line 1:") && e.contains("after the closing quote"), "{e}");
        // The value itself never shows up in an error.
        assert!(!parse_env("bad name=hunter2\n").unwrap_err().contains("hunter2"));
    }
}
