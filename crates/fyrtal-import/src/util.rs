//! Small helpers every source shares: names, secrets, sizes, durations.

/// Longest name of a service, job or database.
pub(crate) const MAX_RESOURCE_NAME: usize = 30;

/// The rule `fyrtal-spec` applies to every name: a-z, 0-9 and `-`, starting
/// with a letter and not ending with `-`.
pub(crate) fn is_name(name: &str, max: usize) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= max
        && bytes[0].is_ascii_lowercase()
        && !name.ends_with('-')
        && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// The rule for names of environment variables and secrets.
pub(crate) fn is_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_') && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Makes a valid name out of any text: `My_API.v2` becomes `my-api-v2`.
/// `fallback` is used when nothing is left and in front of a leading digit.
pub(crate) fn sanitize_name(raw: &str, max: usize, fallback: &str) -> String {
    let mut out = String::new();
    for c in raw.chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    if out.starts_with(|c: char| c.is_ascii_digit()) {
        out = format!("{fallback}-{out}");
    }
    out.truncate(max);
    let out = out.trim_end_matches('-');
    if out.is_empty() {
        fallback.to_string()
    } else {
        out.to_string()
    }
}

/// Hands out resource names. A name identifies one resource across services,
/// jobs and databases, so all three draw from the same set.
#[derive(Default)]
pub(crate) struct Names(Vec<String>);

impl Names {
    /// A valid name close to `raw` that nobody has yet.
    pub(crate) fn claim(&mut self, raw: &str, fallback: &str) -> String {
        let base = sanitize_name(raw, MAX_RESOURCE_NAME, fallback);
        let mut name = base.clone();
        let mut n = 2;
        while self.0.contains(&name) {
            let suffix = format!("-{n}");
            let keep = base.len().min(MAX_RESOURCE_NAME - suffix.len());
            name = format!("{}{suffix}", base[..keep].trim_end_matches('-'));
            n += 1;
        }
        self.0.push(name.clone());
        name
    }
}

/// Whether a variable's name says its value must not be shown.
pub(crate) fn looks_secret(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    // PASS also covers PASSWORD and PASSWD.
    ["KEY", "SECRET", "TOKEN", "PASS", "CREDENTIAL"].iter().any(|word| upper.contains(word))
}

/// Whether the value is an address that carries a password: `scheme://user:password@host`.
pub(crate) fn url_has_password(value: &str) -> bool {
    let Some(at) = value.find("://") else { return false };
    let rest = &value[at + 3..];
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    match authority.rfind('@') {
        Some(end) => authority[..end].split_once(':').is_some_and(|(_, password)| !password.is_empty()),
        None => false,
    }
}

/// Compose and Fly fill `${NAME}` in from the shell; Fyrtal does not.
pub(crate) fn has_substitution(value: &str) -> bool {
    value.contains("${")
}

/// `512Mi` or `2Gi`, whichever is exact.
pub(crate) fn size_text(mb: u64) -> String {
    if mb >= 1024 && mb.is_multiple_of(1024) {
        format!("{}Gi", mb / 1024)
    } else {
        format!("{mb}Mi")
    }
}

/// Parses a memory size as Compose and Fly write it (`512M`, `1g`, `256mb`,
/// `0.5gb`) into mebibytes, rounding up. A bare number counts in `bare` bytes.
pub(crate) fn parse_memory_mb(text: &str, bare: u64) -> Option<u64> {
    let text = text.trim();
    let split = text.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let value: f64 = number.parse().ok()?;
    let bytes = match unit.trim().to_ascii_lowercase().as_str() {
        "" => bare as f64,
        "b" => 1.0,
        "k" | "kb" | "ki" | "kib" => 1024.0,
        "m" | "mb" | "mi" | "mib" => 1024.0 * 1024.0,
        "g" | "gb" | "gi" | "gib" => 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    let mb = (value * bytes / (1024.0 * 1024.0)).ceil();
    (1.0..1e9).contains(&mb).then_some(mb as u64)
}

/// Parses `90s`, `1m30s` or `500ms` into whole seconds, rounding up and never
/// below one: a health check cannot run more often than that.
pub(crate) fn parse_duration_secs(text: &str) -> Option<u64> {
    let mut rest = text.trim();
    if rest.is_empty() {
        return None;
    }
    let mut seconds = 0.0;
    while !rest.is_empty() {
        let split = rest.find(|c: char| !c.is_ascii_digit() && c != '.')?;
        let value: f64 = rest[..split].parse().ok()?;
        rest = &rest[split..];
        let unit_end = rest.find(|c: char| c.is_ascii_digit()).unwrap_or(rest.len());
        seconds += value
            * match &rest[..unit_end] {
                "h" => 3600.0,
                "m" => 60.0,
                "s" => 1.0,
                "ms" => 1e-3,
                "us" | "µs" => 1e-6,
                "ns" => 1e-9,
                _ => return None,
            };
        rest = &rest[unit_end..];
    }
    Some((seconds.ceil() as u64).max(1))
}

/// Splits a command line into words the way a shell would, without running
/// one: quotes group, a backslash escapes. `None` when a quote is left open.
pub(crate) fn split_words(line: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut started = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                started = true;
                loop {
                    match chars.next()? {
                        '\'' => break,
                        other => word.push(other),
                    }
                }
            }
            '"' => {
                started = true;
                loop {
                    match chars.next()? {
                        '"' => break,
                        '\\' => match chars.next()? {
                            escaped @ ('"' | '\\' | '$' | '`') => word.push(escaped),
                            other => {
                                word.push('\\');
                                word.push(other);
                            }
                        },
                        other => word.push(other),
                    }
                }
            }
            '\\' => {
                started = true;
                word.push(chars.next()?);
            }
            c if c.is_whitespace() => {
                if started {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            other => {
                started = true;
                word.push(other);
            }
        }
    }
    if started {
        words.push(word);
    }
    Some(words)
}

/// The command for a line that needs a shell to make sense of it.
pub(crate) fn shell(line: &str) -> Vec<String> {
    vec!["sh".to_string(), "-c".to_string(), line.to_string()]
}

/// A list of names for a sentence: `a, b and c`.
pub(crate) fn sentence_list(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [head @ .., last] => format!("{} and {last}", head.join(", ")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_made_valid() {
        assert_eq!(sanitize_name("My_API.v2", 30, "service"), "my-api-v2");
        assert_eq!(sanitize_name("__web__", 30, "service"), "web");
        assert_eq!(sanitize_name("2fa", 30, "service"), "service-2fa");
        assert_eq!(sanitize_name("---", 30, "service"), "service");
        assert_eq!(sanitize_name("ÄÖ", 30, "service"), "service");
        let long = sanitize_name(&"a-".repeat(40), 30, "service");
        assert!(is_name(&long, 30), "{long}");
        assert_eq!(long.len(), 29);
    }

    #[test]
    fn names_are_handed_out_once() {
        let mut names = Names::default();
        assert_eq!(names.claim("web_app", "service"), "web-app");
        assert_eq!(names.claim("web-app", "service"), "web-app-2");
        assert_eq!(names.claim("web.app", "service"), "web-app-3");
        let long = "x".repeat(30);
        assert_eq!(names.claim(&long, "service"), long);
        let second = names.claim(&long, "service");
        assert_eq!(second, format!("{}-2", "x".repeat(28)));
        assert!(is_name(&second, 30));
    }

    #[test]
    fn secrets_are_recognised_by_name_and_by_value() {
        for name in ["API_KEY", "session_secret", "GITHUB_TOKEN", "DB_PASSWORD", "SMTP_PASS", "AWS_CREDENTIALS"] {
            assert!(looks_secret(name), "{name}");
        }
        for name in ["RAILS_ENV", "PORT", "LOG_LEVEL", "DATABASE_URL"] {
            assert!(!looks_secret(name), "{name}");
        }
        assert!(url_has_password("postgres://app:hunter2@db:5432/app"));
        assert!(url_has_password("redis://:hunter2@cache"));
        assert!(!url_has_password("redis://cache:6379/0"));
        assert!(!url_has_password("https://user@example.com/x"));
        assert!(!url_has_password("https://example.com/a:b@c"));
        assert!(!url_has_password("plain"));
    }

    #[test]
    fn sizes_and_durations() {
        assert_eq!(parse_memory_mb("512M", 1), Some(512));
        assert_eq!(parse_memory_mb("1g", 1), Some(1024));
        assert_eq!(parse_memory_mb("0.5gb", 1), Some(512));
        assert_eq!(parse_memory_mb("268435456", 1), Some(256));
        assert_eq!(parse_memory_mb("2048", 1024 * 1024), Some(2048));
        assert_eq!(parse_memory_mb("lots", 1), None);
        assert_eq!(size_text(512), "512Mi");
        assert_eq!(size_text(2048), "2Gi");
        assert_eq!(size_text(1536), "1536Mi");

        assert_eq!(parse_duration_secs("10s"), Some(10));
        assert_eq!(parse_duration_secs("1m30s"), Some(90));
        assert_eq!(parse_duration_secs("500ms"), Some(1));
        assert_eq!(parse_duration_secs("1h"), Some(3600));
        assert_eq!(parse_duration_secs("soon"), None);
        assert_eq!(parse_duration_secs("10"), None);
    }

    #[test]
    fn command_lines_are_split_like_a_shell_would() {
        let words = |s| split_words(s).unwrap();
        assert_eq!(words("bundle exec puma -p 8080"), ["bundle", "exec", "puma", "-p", "8080"]);
        assert_eq!(words(r#"sh -c "echo \"hi\" there" ''"#), ["sh", "-c", "echo \"hi\" there", ""]);
        assert_eq!(words(r"a\ b 'c d'e"), ["a b", "c de"]);
        assert!(words("   ").is_empty());
        assert_eq!(split_words("echo 'open"), None);
    }
}
