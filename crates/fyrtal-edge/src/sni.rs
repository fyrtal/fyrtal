//! Finds the server name in the first bytes of a TLS connection.
//!
//! The name sits in the ClientHello, which is sent in the clear. That is the
//! only part of the handshake the edge ever interprets. The parser is written
//! for input from strangers: every length is checked before it is used, and
//! anything unexpected is reported as "no name" rather than guessed at.

use crate::normalise_host;

/// The most ClientHello bytes the edge is willing to buffer.
pub const MAX_HELLO: usize = 16 * 1024;

/// TLS record type for handshake messages.
const RECORD_HANDSHAKE: u8 = 22;
/// Every TLS version since SSL 3.0 starts its record version with this byte.
const RECORD_VERSION_MAJOR: u8 = 3;
/// Largest payload a plaintext TLS record may carry.
const MAX_RECORD: usize = 16 * 1024;
/// Handshake message type of the ClientHello.
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
/// Extension number of `server_name`.
const EXTENSION_SERVER_NAME: u16 = 0;
/// The only name type `server_name` defines.
const NAME_TYPE_HOST: u8 = 0;

/// What the bytes received so far say about the server name.
#[derive(Debug, PartialEq, Eq)]
pub enum Sni {
    /// The ClientHello is not complete yet. Read more and ask again.
    NeedMore,
    /// This is not a TLS ClientHello, or it is one that names no usable host.
    /// More bytes will not change that.
    Missing,
    /// The host the client asked for, lower case and without a trailing dot.
    Name(String),
}

/// Incremental ClientHello SNI reader so fragmented TCP reads do not re-parse from byte 0.
#[derive(Default)]
pub struct SniReader {
    record_offset: usize,
    handshake: Vec<u8>,
}

impl SniReader {
    /// Inspects any newly arrived bytes appended to `buf`.
    pub fn feed(&mut self, buf: &[u8]) -> Sni {
        loop {
            match hello_body(&self.handshake) {
                Body::Complete(body) => return server_name(body).map_or(Sni::Missing, Sni::Name),
                Body::Invalid => return Sni::Missing,
                Body::Partial => {}
            }
            let rest = &buf[self.record_offset..];
            let Some(&record_type) = rest.first() else {
                return Sni::NeedMore;
            };
            if record_type != RECORD_HANDSHAKE {
                return Sni::Missing;
            }
            if rest.get(1).is_some_and(|&major| major != RECORD_VERSION_MAJOR) {
                return Sni::Missing;
            }
            let (Some(&high), Some(&low)) = (rest.get(3), rest.get(4)) else {
                return Sni::NeedMore;
            };
            let len = usize::from(u16::from_be_bytes([high, low]));
            if len == 0 || len > MAX_RECORD {
                return Sni::Missing;
            }
            let Some(payload) = rest.get(5..5 + len) else {
                return Sni::NeedMore;
            };
            self.handshake.extend_from_slice(payload);
            self.record_offset += 5 + len;
        }
    }
}

/// Looks for the server name in `buf`, the bytes read from a new connection.
///
/// A ClientHello may be cut into several TLS records, so the handshake bytes
/// of each complete record are joined before the message is examined. Bytes
/// after the ClientHello are ignored.
pub fn parse_sni(buf: &[u8]) -> Sni {
    SniReader::default().feed(buf)
}

/// Looks for the server name in raw TLS handshake bytes (without 5-byte TLS
/// record headers), as carried inside QUIC Initial `CRYPTO` frames.
pub fn parse_handshake_sni(handshake: &[u8]) -> Sni {
    match hello_body(handshake) {
        Body::Complete(body) => server_name(body).map_or(Sni::Missing, Sni::Name),
        Body::Invalid => Sni::Missing,
        Body::Partial => Sni::NeedMore,
    }
}

/// How much of the ClientHello message the joined handshake bytes hold.
enum Body<'a> {
    Partial,
    Invalid,
    Complete(&'a [u8]),
}

/// Checks the four byte handshake header and returns the message behind it
/// once all of it has arrived.
fn hello_body(handshake: &[u8]) -> Body<'_> {
    let Some(&message_type) = handshake.first() else {
        return Body::Partial;
    };
    if message_type != HANDSHAKE_CLIENT_HELLO {
        return Body::Invalid;
    }
    let Some(len) = handshake.get(1..4) else {
        return Body::Partial;
    };
    let len = usize::from(len[0]) << 16 | usize::from(len[1]) << 8 | usize::from(len[2]);
    if len > MAX_HELLO {
        // It could never fit in the buffer, so there is no point in waiting for it.
        return Body::Invalid;
    }
    match handshake.get(4..4 + len) {
        Some(body) => Body::Complete(body),
        None => Body::Partial,
    }
}

/// Walks a complete ClientHello to the `server_name` extension.
fn server_name(body: &[u8]) -> Option<String> {
    let mut hello = Cursor(body);
    hello.take(2)?; // legacy_version
    hello.take(32)?; // random
    hello.block8()?; // session id
    hello.block16()?; // cipher suites
    hello.block8()?; // compression methods
    let mut extensions = Cursor(hello.block16()?);
    while !extensions.is_empty() {
        let kind = extensions.u16()?;
        let data = extensions.block16()?;
        if kind == EXTENSION_SERVER_NAME {
            return host_name(data);
        }
    }
    None
}

/// Reads the first host name out of the body of a `server_name` extension.
fn host_name(extension: &[u8]) -> Option<String> {
    let mut names = Cursor(Cursor(extension).block16()?);
    while !names.is_empty() {
        let kind = names.u8()?;
        let name = names.block16()?;
        if kind == NAME_TYPE_HOST {
            return normalise_host(std::str::from_utf8(name).ok()?);
        }
    }
    None
}

/// Reads fields off the front of a byte slice. Every read that would run past
/// the end returns `None`, so a lying length field cannot cause a panic.
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let taken = self.0.get(..len)?;
        self.0 = &self.0[len..];
        Some(taken)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    /// A field preceded by its length in one byte.
    fn block8(&mut self) -> Option<&'a [u8]> {
        let len = self.u8()?;
        self.take(usize::from(len))
    }

    /// A field preceded by its length in two bytes.
    fn block16(&mut self) -> Option<&'a [u8]> {
        let len = self.u16()?;
        self.take(usize::from(len))
    }
}

/// Builds ClientHello bytes for tests, here and in the end-to-end tests.
#[cfg(test)]
pub(crate) mod testing {
    fn block8(out: &mut Vec<u8>, data: &[u8]) {
        out.push(u8::try_from(data.len()).unwrap());
        out.extend_from_slice(data);
    }

    fn block16(out: &mut Vec<u8>, data: &[u8]) {
        out.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
        out.extend_from_slice(data);
    }

    fn extension(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
        out.extend_from_slice(&kind.to_be_bytes());
        block16(out, data);
    }

    /// The body of a `server_name` extension naming one host.
    pub(crate) fn server_name_extension(name: &[u8]) -> Vec<u8> {
        let mut entry = vec![0u8];
        block16(&mut entry, name);
        let mut list = Vec::new();
        block16(&mut list, &entry);
        list
    }

    /// A ClientHello handshake message shaped like the one a TLS 1.3 client
    /// sends, with `extensions` (number, body) in the order given.
    pub(crate) fn hello_with_extensions(extensions: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend((0u8..32).map(|i| i.wrapping_mul(7).wrapping_add(1))); // random
        block8(&mut body, &[0xab; 32]); // session id
        block16(&mut body, &[0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2b, 0xc0, 0x2f]);
        block8(&mut body, &[0]); // compression: none
        let mut all = Vec::new();
        for (kind, data) in extensions {
            extension(&mut all, *kind, data);
        }
        block16(&mut body, &all);

        let len = u32::try_from(body.len()).unwrap().to_be_bytes();
        let mut message = vec![1, len[1], len[2], len[3]];
        message.extend_from_slice(&body);
        message
    }

    /// A ClientHello handshake message. `before` and `after` put the
    /// extensions a real client sends on either side of the server name.
    pub(crate) fn hello_message(name: Option<&str>, before: bool, after: bool) -> Vec<u8> {
        let mut extensions = Vec::new();
        if before {
            extensions.push((10, vec![0x00, 0x04, 0x00, 0x1d, 0x00, 0x17])); // supported_groups
            extensions.push((11, vec![0x01, 0x00])); // ec_point_formats
        }
        if let Some(name) = name {
            extensions.push((0, server_name_extension(name.as_bytes())));
        }
        if after {
            extensions.push((16, vec![0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1']));
            extensions.push((43, vec![0x02, 0x03, 0x04])); // supported_versions
            let mut key_share = vec![0x00, 0x24, 0x00, 0x1d, 0x00, 0x20];
            key_share.extend([0x5a; 32]);
            extensions.push((51, key_share));
        }
        hello_with_extensions(&extensions)
    }

    /// Wraps a handshake message in TLS records, cutting it at each offset in
    /// `cuts` so that it spans several records.
    pub(crate) fn in_records(message: &[u8], cuts: &[usize]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut start = 0;
        for &end in cuts.iter().chain([&message.len()]) {
            out.extend_from_slice(&[22, 0x03, 0x01]);
            block16(&mut out, &message[start..end]);
            start = end;
        }
        out
    }

    /// What a client puts on the wire to open a connection to `name`.
    pub(crate) fn client_hello(name: &str) -> Vec<u8> {
        in_records(&hello_message(Some(name), true, true), &[])
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    fn name(text: &str) -> Sni {
        Sni::Name(text.to_string())
    }

    #[test]
    fn finds_the_name() {
        assert_eq!(parse_sni(&client_hello("shop.example.com")), name("shop.example.com"));
    }

    #[test]
    fn finds_the_name_wherever_the_extension_sits() {
        for (before, after) in [(false, false), (true, false), (false, true), (true, true)] {
            let hello = in_records(&hello_message(Some("shop.example.com"), before, after), &[]);
            assert_eq!(parse_sni(&hello), name("shop.example.com"), "before={before} after={after}");
        }
    }

    #[test]
    fn hello_without_a_server_name_has_no_name() {
        for (before, after) in [(false, false), (true, true)] {
            let hello = in_records(&hello_message(None, before, after), &[]);
            assert_eq!(parse_sni(&hello), Sni::Missing);
        }
    }

    #[test]
    fn hello_without_any_extensions_block_has_no_name() {
        let mut message = hello_with_extensions(&[]);
        message.truncate(message.len() - 2);
        let len = message.len() - 4;
        message[3] = u8::try_from(len).unwrap();
        assert_eq!(parse_sni(&in_records(&message, &[])), Sni::Missing);
    }

    #[test]
    fn uppercase_and_trailing_dot_are_normalised() {
        assert_eq!(parse_sni(&client_hello("Shop.EXAMPLE.com")), name("shop.example.com"));
        assert_eq!(parse_sni(&client_hello("shop.example.com.")), name("shop.example.com"));
        assert_eq!(parse_sni(&client_hello("SHOP.example.COM.")), name("shop.example.com"));
    }

    #[test]
    fn names_that_are_not_host_names_are_refused() {
        for bad in ["", ".", "shop example.com", "shop.example.com\r\nX: y", "a/b"] {
            assert_eq!(parse_sni(&client_hello(bad)), Sni::Missing, "{bad:?}");
        }
        let not_utf8 = hello_with_extensions(&[(0, server_name_extension(&[0xff, 0xfe, b'a']))]);
        assert_eq!(parse_sni(&in_records(&not_utf8, &[])), Sni::Missing);
    }

    #[test]
    fn hello_split_across_two_records() {
        let message = hello_message(Some("shop.example.com"), true, true);
        for cut in 1..message.len() {
            let hello = in_records(&message, &[cut]);
            assert_eq!(parse_sni(&hello), name("shop.example.com"), "cut at {cut}");
        }
    }

    #[test]
    fn hello_split_across_many_records() {
        let message = hello_message(Some("shop.example.com"), true, true);
        let cuts: Vec<usize> = (1..message.len()).step_by(7).collect();
        assert_eq!(parse_sni(&in_records(&message, &cuts)), name("shop.example.com"));
    }

    #[test]
    fn every_truncation_asks_for_more() {
        let message = hello_message(Some("shop.example.com"), true, true);
        for hello in [in_records(&message, &[]), in_records(&message, &[40]), in_records(&message, &[3, 90])] {
            for len in 0..hello.len() {
                assert_eq!(parse_sni(&hello[..len]), Sni::NeedMore, "{len} of {} bytes", hello.len());
            }
            assert_eq!(parse_sni(&hello), name("shop.example.com"));
        }
    }

    #[test]
    fn bytes_after_the_hello_are_ignored() {
        let mut hello = client_hello("shop.example.com");
        hello.extend_from_slice(&[23, 3, 3, 0, 5, 1, 2, 3]);
        assert_eq!(parse_sni(&hello), name("shop.example.com"));
    }

    #[test]
    fn garbage_is_not_tls() {
        assert_eq!(parse_sni(b""), Sni::NeedMore);
        assert_eq!(parse_sni(b"G"), Sni::Missing);
        assert_eq!(parse_sni(b"GET / HTTP/1.1\r\nHost: shop.example.com\r\n\r\n"), Sni::Missing);
        assert_eq!(parse_sni(&[0u8; 64]), Sni::Missing);
        assert_eq!(parse_sni(&[0xff; 64]), Sni::Missing);
        assert_eq!(parse_sni(&[22, 2]), Sni::Missing); // not a TLS record version
        assert_eq!(parse_sni(&[22, 3, 3, 0, 0]), Sni::Missing); // empty record
        assert_eq!(parse_sni(&[22, 3, 3, 0xff, 0xff]), Sni::Missing); // record too large
        assert_eq!(parse_sni(&[22, 3, 3, 0, 1, 2]), Sni::Missing); // a ServerHello
        assert_eq!(parse_sni(&[21, 3, 3, 0, 2, 2, 40]), Sni::Missing); // an alert
        assert_eq!(parse_sni(&[22, 3, 3, 0, 4, 1, 0xff, 0xff, 0xff]), Sni::Missing); // absurd length
    }

    #[test]
    fn second_record_of_another_type_is_refused() {
        let message = hello_message(Some("shop.example.com"), true, true);
        let mut hello = in_records(&message[..20], &[]);
        hello.extend_from_slice(&[23, 3, 3, 0, 1, 0]);
        assert_eq!(parse_sni(&hello), Sni::Missing);
    }

    #[test]
    fn lying_lengths_inside_the_hello_never_panic() {
        // Records stay well formed while the message inside is cut short, so
        // the inner length fields point past the end.
        let message = hello_message(Some("shop.example.com"), true, true);
        for len in 4..message.len() {
            let mut cut = message[..len].to_vec();
            let body = u32::try_from(len - 4).unwrap().to_be_bytes();
            cut[1..4].copy_from_slice(&body[1..]);
            assert_eq!(parse_sni(&in_records(&cut, &[])), Sni::Missing, "message cut to {len}");
        }
    }

    #[test]
    fn corrupted_bytes_never_panic() {
        let hello = client_hello("shop.example.com");
        for position in 0..hello.len() {
            for value in [0x00, 0x01, 0x7f, 0x80, 0xff] {
                let mut corrupt = hello.clone();
                corrupt[position] = value;
                let _ = parse_sni(&corrupt);
                let _ = parse_sni(&corrupt[..position + 1]);
            }
        }
    }
}
