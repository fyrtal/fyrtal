//! The little that is served on port 80.
//!
//! Plain HTTP exists here for two reasons only: a certificate authority
//! fetches ACME HTTP-01 challenges over it, and people who type a bare host
//! name must be sent on to HTTPS. Every response closes the connection, so
//! only the head of the first request is ever read.

use crate::normalise_host;
use crate::table::Table;

/// The most request head bytes the edge is willing to buffer.
pub const MAX_HEAD: usize = 8 * 1024;

const ACME_PREFIX: &str = "/.well-known/acme-challenge/";

/// The parts of a request the edge cares about.
#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    /// Path and query exactly as sent, always starting with `/`.
    pub target: String,
    /// The raw value of the `Host` header.
    pub host: Option<String>,
}

/// What the bytes received so far amount to.
#[derive(Debug, PartialEq, Eq)]
pub enum Head {
    /// The blank line that ends the head has not arrived yet.
    NeedMore,
    /// This is not an HTTP/1 request the edge understands.
    Bad,
    Request(Request),
}

/// The response to send for the bytes read so far, or `None` to keep reading.
///
/// A head that reaches [`MAX_HEAD`] without ending is answered as malformed.
pub fn answer(buf: &[u8], table: &Table) -> Option<Vec<u8>> {
    match parse_head(buf) {
        Head::NeedMore if buf.len() < MAX_HEAD => None,
        Head::NeedMore | Head::Bad => Some(bad_request()),
        Head::Request(request) => Some(respond(&request, table)),
    }
}

/// Parses a request head: the request line and the headers up to the blank line.
pub fn parse_head(buf: &[u8]) -> Head {
    let Some(end) = head_end(buf) else {
        return Head::NeedMore;
    };
    let Ok(text) = std::str::from_utf8(&buf[..end]) else {
        return Head::Bad;
    };
    let mut lines = text.split('\n').map(|line| line.strip_suffix('\r').unwrap_or(line));
    let Some((method, target)) = lines.next().and_then(request_line) else {
        return Head::Bad;
    };
    let mut host = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Head::Bad;
        };
        if name.is_empty() || name.bytes().any(|b| b.is_ascii_whitespace()) {
            return Head::Bad;
        }
        if name.eq_ignore_ascii_case("host") {
            // Two Host headers are how requests get smuggled past proxies.
            if host.is_some() {
                return Head::Bad;
            }
            host = Some(value.trim().to_string());
        }
    }
    Head::Request(Request { method: method.to_string(), target: target.to_string(), host })
}

/// Where the head stops: the offset of the line break that is followed by an
/// empty line.
fn head_end(buf: &[u8]) -> Option<usize> {
    (0..buf.len()).find(|&i| buf[i] == b'\n' && (buf[i + 1..].starts_with(b"\n") || buf[i + 1..].starts_with(b"\r\n")))
}

/// Splits `GET /path HTTP/1.1` into method and target, refusing anything else.
fn request_line(line: &str) -> Option<(&str, &str)> {
    let mut parts = line.split(' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let method_ok = !method.is_empty() && method.bytes().all(|b| b.is_ascii_uppercase());
    // Only printable ASCII: the target is copied into the Location header.
    let target_ok = target.starts_with('/') && target.bytes().all(|b| b.is_ascii_graphic());
    let version_ok = matches!(version, "HTTP/1.1" | "HTTP/1.0");
    (method_ok && target_ok && version_ok).then_some((method, target))
}

/// Decides what a well-formed request gets.
pub fn respond(request: &Request, table: &Table) -> Vec<u8> {
    let head_only = request.method == "HEAD";
    let path = request.target.split('?').next().unwrap_or_default();
    if request.method == "GET" {
        if let Some(key) = path.strip_prefix(ACME_PREFIX).and_then(|token| table.challenge(token)) {
            return response("200 OK", None, key, false);
        }
    }
    if let Some(host) = request.host.as_deref().and_then(host_without_port) {
        if table.has_route(&host) {
            let location = format!("https://{host}{}", request.target);
            return response("308 Permanent Redirect", Some(&location), "This site is served over HTTPS.\n", head_only);
        }
    }
    response("404 Not Found", None, "Not found.\n", head_only)
}

/// The response to a request that could not be understood.
pub fn bad_request() -> Vec<u8> {
    response("400 Bad Request", None, "Bad request.\n", false)
}

/// The normalised host name from a `Host` header value such as `Example.com:80`.
fn host_without_port(value: &str) -> Option<String> {
    let name = match value.rsplit_once(':') {
        Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => value,
    };
    normalise_host(name)
}

fn response(status: &str, location: Option<&str>, body: &str, head_only: bool) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n", body.len());
    if let Some(location) = location {
        out.push_str(&format!("Location: {location}\r\n"));
    }
    out.push_str("Connection: close\r\n\r\n");
    if !head_only {
        out.push_str(body);
    }
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table() -> Table {
        Table::parse(
            br#"{ "routes": { "shop.example.com": ["127.0.0.1:8443"] },
                  "challenges": { "tok-123_abc": "tok-123_abc.thumbprint" } }"#,
        )
        .unwrap()
    }

    /// The response to `request` as text, split into head and body.
    fn get(request: &str) -> (String, String) {
        let bytes = answer(request.as_bytes(), &table()).expect("a complete request gets a response");
        let text = String::from_utf8(bytes).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        (head.to_string(), body.to_string())
    }

    fn status(head: &str) -> &str {
        head.lines().next().unwrap()
    }

    #[test]
    fn challenge_hit_serves_the_key_authorization_exactly() {
        let (head, body) = get("GET /.well-known/acme-challenge/tok-123_abc HTTP/1.1\r\nHost: shop.example.com\r\n\r\n");
        assert_eq!(status(&head), "HTTP/1.1 200 OK");
        assert!(head.contains("\r\nContent-Type: text/plain"));
        assert!(head.contains("\r\nContent-Length: 22"));
        assert!(head.contains("\r\nConnection: close"));
        assert_eq!(body, "tok-123_abc.thumbprint");
    }

    #[test]
    fn challenge_is_served_for_any_host() {
        for host in ["Host: unknown.example\r\n", ""] {
            let (head, body) = get(&format!("GET /.well-known/acme-challenge/tok-123_abc HTTP/1.1\r\n{host}\r\n"));
            assert_eq!(status(&head), "HTTP/1.1 200 OK");
            assert_eq!(body, "tok-123_abc.thumbprint");
        }
    }

    #[test]
    fn challenge_miss_on_a_known_host_redirects() {
        let (head, _) = get("GET /.well-known/acme-challenge/other HTTP/1.1\r\nHost: shop.example.com\r\n\r\n");
        assert_eq!(status(&head), "HTTP/1.1 308 Permanent Redirect");
        assert!(head.contains("\r\nLocation: https://shop.example.com/.well-known/acme-challenge/other\r\n"));
    }

    #[test]
    fn challenge_miss_on_an_unknown_host_is_not_found() {
        let (head, body) = get("GET /.well-known/acme-challenge/other HTTP/1.1\r\nHost: nope.example\r\n\r\n");
        assert_eq!(status(&head), "HTTP/1.1 404 Not Found");
        assert_eq!(body, "Not found.\n");
    }

    #[test]
    fn challenge_is_only_served_to_get() {
        let (head, _) = get("POST /.well-known/acme-challenge/tok-123_abc HTTP/1.1\r\nHost: nope.example\r\n\r\n");
        assert_eq!(status(&head), "HTTP/1.1 404 Not Found");
    }

    #[test]
    fn redirect_keeps_path_and_query() {
        let (head, _) = get("GET /cart/items?id=7&sort=asc HTTP/1.1\r\nHost: shop.example.com\r\n\r\n");
        assert_eq!(status(&head), "HTTP/1.1 308 Permanent Redirect");
        assert!(head.contains("\r\nLocation: https://shop.example.com/cart/items?id=7&sort=asc\r\n"));
        assert!(head.contains("\r\nConnection: close"));
    }

    #[test]
    fn redirect_normalises_the_host_header() {
        for host in ["SHOP.Example.com:80", "shop.example.com.", "  shop.example.com  ", "Shop.example.com.:8080"] {
            let (head, _) = get(&format!("GET / HTTP/1.1\r\nUser-Agent: x\r\nhOsT:{host}\r\nAccept: */*\r\n\r\n"));
            assert!(head.contains("\r\nLocation: https://shop.example.com/\r\n"), "{host:?}: {head}");
        }
    }

    #[test]
    fn redirect_applies_to_other_methods_and_http_1_0() {
        let (head, _) = get("POST /submit HTTP/1.0\r\nHost: shop.example.com\r\n\r\n");
        assert_eq!(status(&head), "HTTP/1.1 308 Permanent Redirect");
    }

    #[test]
    fn head_requests_get_no_body() {
        let (head, body) = get("HEAD /x HTTP/1.1\r\nHost: shop.example.com\r\n\r\n");
        assert_eq!(status(&head), "HTTP/1.1 308 Permanent Redirect");
        assert_eq!(body, "");
    }

    #[test]
    fn unknown_or_absent_host_is_not_found() {
        for request in [
            "GET / HTTP/1.1\r\nHost: other.example.com\r\n\r\n",
            "GET / HTTP/1.1\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: [::1]:80\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: shop.example.com/evil\r\n\r\n",
        ] {
            let (head, _) = get(request);
            assert_eq!(status(&head), "HTTP/1.1 404 Not Found", "{request:?}");
            assert!(head.contains("\r\nConnection: close"));
        }
    }

    #[test]
    fn bare_line_feeds_are_accepted() {
        let (head, _) = get("GET /a HTTP/1.1\nHost: shop.example.com\n\n");
        assert!(head.contains("\r\nLocation: https://shop.example.com/a\r\n"));
    }

    #[test]
    fn malformed_requests_are_bad_requests() {
        for request in [
            "\r\n\r\n",
            "GET\r\n\r\n",
            "GET /\r\n\r\n",
            "GET / HTTP/2.0\r\n\r\n",
            "GET / HTTP/1.1 extra\r\n\r\n",
            "GET  / HTTP/1.1\r\n\r\n",
            "get / HTTP/1.1\r\n\r\n",
            "GET nopath HTTP/1.1\r\n\r\n",
            "GET http://shop.example.com/ HTTP/1.1\r\n\r\n",
            "GET /a\tb HTTP/1.1\r\nHost: shop.example.com\r\n\r\n",
            "GET / HTTP/1.1\r\nno colon here\r\n\r\n",
            "GET / HTTP/1.1\r\n: empty name\r\n\r\n",
            "GET / HTTP/1.1\r\nHost : shop.example.com\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: shop.example.com\r\nHost: shop.example.com\r\n\r\n",
        ] {
            let (head, body) = get(request);
            assert_eq!(status(&head), "HTTP/1.1 400 Bad Request", "{request:?}");
            assert!(head.contains("\r\nConnection: close"));
            assert_eq!(body, "Bad request.\n");
        }
    }

    #[test]
    fn bytes_that_are_not_text_are_a_bad_request() {
        let response = answer(b"GET /\xff\xfe HTTP/1.1\r\n\r\n", &table()).unwrap();
        assert!(response.starts_with(b"HTTP/1.1 400 "));
        let response = answer(b"\x16\x03\x01\x00\x05hello\r\n\r\n", &table()).unwrap();
        assert!(response.starts_with(b"HTTP/1.1 400 "));
    }

    #[test]
    fn incomplete_head_waits_for_more() {
        let request = "GET / HTTP/1.1\r\nHost: shop.example.com\r\n\r\n";
        for len in 0..request.len() {
            assert_eq!(answer(&request.as_bytes()[..len], &table()), None, "{len} bytes");
        }
        assert!(answer(request.as_bytes(), &table()).is_some());
    }

    #[test]
    fn oversized_head_is_a_bad_request() {
        let mut request = b"GET / HTTP/1.1\r\nHost: shop.example.com\r\nX-Padding: ".to_vec();
        request.resize(MAX_HEAD - 1, b'a');
        assert_eq!(answer(&request, &table()), None);
        request.push(b'a');
        let response = answer(&request, &table()).unwrap();
        assert!(response.starts_with(b"HTTP/1.1 400 Bad Request\r\n"));
    }

    #[test]
    fn the_location_header_cannot_be_split() {
        // A line break in the target ends the request line, so it can never
        // reach the Location header.
        let (head, _) = get("GET /a\r\nSet-Cookie: x=1 HTTP/1.1\r\nHost: shop.example.com\r\n\r\n");
        assert_eq!(status(&head), "HTTP/1.1 400 Bad Request");
    }
}
