//! Writing YAML by hand.
//!
//! The spec a person gets is meant to be read and edited, so it is laid out
//! like the examples and carries comments. A serializer gives neither. The
//! price is that quoting is our job: everything that YAML could read as
//! something other than the string we mean is quoted.

/// Words YAML parsers read as booleans or nothing rather than as text.
const RESERVED: [&str; 10] = ["true", "false", "yes", "no", "on", "off", "null", "y", "n", "~"];

/// A string as a YAML scalar: plain where that is safe, double-quoted otherwise.
pub(crate) fn scalar(text: &str) -> String {
    if is_plain_safe(text) {
        text.to_string()
    } else {
        quoted(text)
    }
}

/// A string in double quotes, whatever it contains.
pub(crate) fn quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            // Control characters and the line breaks only Unicode knows.
            c if c.is_control() || matches!(c, '\u{85}' | '\u{2028}' | '\u{2029}' | '\u{feff}') => {
                let code = c as u32;
                if code <= 0xff {
                    out.push_str(&format!("\\x{code:02x}"));
                } else {
                    out.push_str(&format!("\\u{code:04x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Whether the text means the same string without quotes, in a block mapping
/// or sequence and inside `[...]`. Deliberately narrow: when in doubt, quote.
fn is_plain_safe(text: &str) -> bool {
    let bytes = text.as_bytes();
    let Some(&first) = bytes.first() else { return false };
    // Numbers, dates and most indicators start with something else.
    let start_ok = match first {
        b'a'..=b'z' | b'A'..=b'Z' | b'_' | b'/' | b'$' => true,
        // A command-line flag such as `-c` or `--port=1`.
        b'-' => match bytes.get(1) {
            Some(b'-') => bytes.get(2).is_some_and(u8::is_ascii_alphabetic),
            Some(second) => second.is_ascii_alphabetic(),
            None => false,
        },
        b'.' => bytes.get(1) == Some(&b'/'),
        _ => false,
    };
    start_ok
        && bytes.iter().all(|b| (b' '..=b'~').contains(b))
        && !text.ends_with(' ')
        && !text.ends_with(':')
        && !text.contains(": ")
        && !text.contains(" #")
        // These end a scalar inside `[...]`.
        && !text.contains([',', '[', ']', '{', '}'])
        && !RESERVED.contains(&text.to_ascii_lowercase().as_str())
}

/// Appends `- item` to a block sequence. Text of several lines is written as
/// a literal block, the way a person writes a script into a spec.
pub(crate) fn push_item(out: &mut String, indent: usize, text: &str) {
    let pad = " ".repeat(indent);
    match literal_block(text) {
        Some((header, body)) => {
            out.push_str(&format!("{pad}- {header}\n"));
            for line in body.split('\n') {
                if line.is_empty() {
                    out.push('\n');
                } else {
                    out.push_str(&format!("{pad}  {line}\n"));
                }
            }
        }
        None => out.push_str(&format!("{pad}- {}\n", scalar(text))),
    }
}

/// The header (`|` or `|-`) and the lines for a literal block, when the text
/// has several lines and survives being written as one unchanged.
fn literal_block(text: &str) -> Option<(&'static str, &str)> {
    let (header, body) = match text.strip_suffix('\n') {
        Some(body) => ("|", body),
        None => ("|-", text),
    };
    let fits = body.contains('\n')
        && !body.ends_with('\n')
        // A first line that is empty or indented would need an indentation indicator.
        && !body.starts_with([' ', '\n'])
        && body.chars().all(|c| c == '\n' || (!c.is_control() && !matches!(c, '\u{85}' | '\u{2028}' | '\u{2029}' | '\u{feff}')))
        // A line of spaces only would be read back as an empty one.
        && body.split('\n').all(|line| line.is_empty() || !line.trim_matches(' ').is_empty());
    fits.then_some((header, body))
}

/// Text for a `#` comment: one line, whatever was in it.
pub(crate) fn comment(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Strings that have burnt people: each must come back exactly.
    const NASTY: &[&str] = &[
        "",
        "yes",
        "No",
        "null",
        "~",
        "true",
        "1.10",
        "0x1f",
        "1e3",
        "8080",
        "-1",
        "-",
        "--",
        "-c",
        "--port=8080",
        ".inf",
        "./run.sh",
        "a: b",
        "a:",
        "a #b",
        "#b",
        "key=value, other",
        "[x]",
        "{x}",
        "*star",
        "&anchor",
        "!tag",
        "%percent",
        "@at",
        "`tick`",
        "'single'",
        "\"double\"",
        "back\\slash",
        " leading",
        "trailing ",
        "tab\there",
        "line one\nline two",
        "line one\nline two\n",
        "line one\n\nline three\n",
        "\nstarts empty",
        "  indented\nfirst line",
        "trailing blank\n\n",
        "spaces only\n   \nin a line",
        "carriage\r\nreturn",
        "ünïcödé ☃",
        "bell\u{7}",
        "next\u{85}line",
        "echo \"shop front\" > /tmp/index.html; exec httpd -f -v -p 8080 -h /tmp",
        "postgres://app:p@ss:w0rd@localhost:5432/app?sslmode=disable",
        "2024-01-01",
        "12:30:00",
        "$PORT",
        "/usr/bin/env",
    ];

    #[test]
    fn every_string_survives_as_a_scalar_in_block_and_flow_context() {
        for text in NASTY {
            let block = format!("value: {}\n", scalar(text));
            let back: std::collections::BTreeMap<String, String> = serde_yaml_ng::from_str(&block).unwrap_or_else(|e| panic!("{block:?}: {e}"));
            assert_eq!(back["value"], *text, "{block:?}");

            let flow = format!("[{}, {}]\n", scalar(text), quoted(text));
            let back: Vec<String> = serde_yaml_ng::from_str(&flow).unwrap_or_else(|e| panic!("{flow:?}: {e}"));
            assert_eq!(back, [*text, *text], "{flow:?}");

            let key = format!("{}: 1\n", scalar(text));
            let back: std::collections::BTreeMap<String, u8> = serde_yaml_ng::from_str(&key).unwrap_or_else(|e| panic!("{key:?}: {e}"));
            assert!(back.contains_key(*text), "{key:?}");
        }
    }

    #[test]
    fn every_string_survives_as_a_list_item() {
        let mut out = String::from("command:\n");
        for text in NASTY {
            push_item(&mut out, 2, text);
        }
        let back: std::collections::BTreeMap<String, Vec<String>> = serde_yaml_ng::from_str(&out).unwrap_or_else(|e| panic!("{out}: {e}"));
        assert_eq!(back["command"], NASTY, "{out}");
    }

    #[test]
    fn readable_text_stays_unquoted_and_scripts_become_blocks() {
        assert_eq!(scalar("docker.io/library/busybox:1.36"), "docker.io/library/busybox:1.36");
        assert_eq!(scalar("bundle exec puma -C config/puma.rb"), "bundle exec puma -C config/puma.rb");
        assert_eq!(scalar("-c"), "-c");
        assert_eq!(scalar("yes"), "\"yes\"");
        assert_eq!(scalar("1.10"), "\"1.10\"");
        let mut out = String::new();
        push_item(&mut out, 2, "set -e\nrake db:migrate\n");
        assert_eq!(out, "  - |\n    set -e\n    rake db:migrate\n");
        assert_eq!(comment("two\nlines"), "two lines");
    }
}
