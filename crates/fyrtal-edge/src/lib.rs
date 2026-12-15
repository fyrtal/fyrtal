//! fyrtal-edge: the public front door of a Fyrtal installation.
//!
//! Public traffic reaches pods without a TLS-to-TLS hop. On port 443 the edge
//! reads only the server name from the start of the TLS handshake, picks one of
//! the pod supervisors that serve that name, and passes the bytes through
//! untouched. The supervisor terminates TLS, so the edge never sees plaintext
//! and holds no certificates or keys. The client's address travels in a PROXY
//! protocol v2 header ahead of the handshake.
//!
//! On port 80 it answers ACME HTTP-01 challenges and redirects known hosts to
//! HTTPS. Nothing else is served there.
//!
//! Which names go where is read from a routes file that another program
//! rewrites; see [`table`].

pub mod http;
pub mod proxy;
pub mod quic;
pub mod serve;
pub mod sni;
pub mod stats;
pub mod table;

/// Longest host name DNS allows, in bytes.
const MAX_HOST_NAME: usize = 253;

/// Brings a host name to the one spelling used as a key in the routing table:
/// lower case, without the trailing dot of a fully qualified name.
///
/// Returns `None` for anything that is not a plain DNS name. Names come from
/// strangers (the TLS handshake, the `Host` header) and end up in a redirect
/// response, so only letters, digits, `-`, `_` and `.` are let through.
pub fn normalise_host(raw: &str) -> Option<String> {
    let name = raw.strip_suffix('.').unwrap_or(raw);
    if name.is_empty() || name.len() > MAX_HOST_NAME {
        return None;
    }
    let plain = name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    plain.then(|| name.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lowercases_and_strips_one_trailing_dot() {
        assert_eq!(normalise_host("Shop.Example.COM.").as_deref(), Some("shop.example.com"));
        assert_eq!(normalise_host("a.b..").as_deref(), Some("a.b."));
    }

    #[test]
    fn refuses_names_that_are_not_plain_dns_names() {
        for bad in ["", ".", "a b", "a\r\nb", "a/b", "[::1]", "é.example", &"a".repeat(254)] {
            assert_eq!(normalise_host(bad), None, "{bad:?}");
        }
    }
}
