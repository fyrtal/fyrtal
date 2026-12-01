//! The PROXY protocol v2 header.
//!
//! The pod's supervisor sees the edge as the peer of every connection. This
//! short binary header, sent before anything else, tells it who the client
//! really is.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// The twelve bytes every v2 header starts with.
pub const SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";
/// Protocol version 2, command PROXY.
const VERSION_COMMAND: u8 = 0x21;
/// TCP over IPv4.
const TCP4: u8 = 0x11;
/// TCP over IPv6.
const TCP6: u8 = 0x21;

/// Builds the header for a connection that arrived from `src` on `dst`.
///
/// Both addresses must be written in the same family. A dual-stack listener
/// reports IPv4 clients as IPv4-mapped IPv6 addresses, so when both ends are
/// really IPv4 the header says IPv4, which is what the backend would expect
/// to log. In any other mix both are written as IPv6.
pub fn proxy_v2_header(src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
    let mut header = Vec::with_capacity(52);
    header.extend_from_slice(&SIGNATURE);
    header.push(VERSION_COMMAND);
    match (real_v4(src.ip()), real_v4(dst.ip())) {
        (Some(from), Some(to)) => {
            header.push(TCP4);
            header.extend_from_slice(&12u16.to_be_bytes());
            header.extend_from_slice(&from.octets());
            header.extend_from_slice(&to.octets());
        }
        _ => {
            header.push(TCP6);
            header.extend_from_slice(&36u16.to_be_bytes());
            header.extend_from_slice(&as_v6_octets(src.ip()));
            header.extend_from_slice(&as_v6_octets(dst.ip()));
        }
    }
    header.extend_from_slice(&src.port().to_be_bytes());
    header.extend_from_slice(&dst.port().to_be_bytes());
    header
}

/// The kind of the addition that carries the edge's signature. The protocol
/// leaves the range 0xE0 to 0xEF to whoever uses it.
pub const SIGNATURE_TLV: u8 = 0xE1;
const SIGNED_AS: &[u8] = b"fyrtal-edge-v1";

/// Adds to a header the proof that an edge of this installation wrote it.
///
/// A pod's public port can be reached by others than the edge, and the header
/// is what tells the pod who the client is, so it must not be believed from
/// anyone. The proof is the time and a keyed digest over the time and the
/// addresses, made with a key only the installation's edges and pods have.
/// Whoever overhears one cannot use it for another client, nor for long.
pub fn sign(header: &mut Vec<u8>, key: &[u8], now_secs: u64) {
    let time = now_secs.to_be_bytes();
    let mac = ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key), &signed_bytes(&time, header[13], &header[16..]));
    header.push(SIGNATURE_TLV);
    header.extend_from_slice(&40u16.to_be_bytes());
    header.extend_from_slice(&time);
    header.extend_from_slice(mac.as_ref());
    let length = (header.len() - 16) as u16;
    header[14..16].copy_from_slice(&length.to_be_bytes());
}

/// What the digest covers: the time, the address family, and the addresses and ports.
fn signed_bytes(time: &[u8; 8], family: u8, addresses: &[u8]) -> Vec<u8> {
    [SIGNED_AS, time, &[family], addresses].concat()
}

/// The IPv4 address behind `ip`, if it is one or is an IPv4-mapped IPv6 address.
fn real_v4(ip: IpAddr) -> Option<Ipv4Addr> {
    match ip {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    }
}

fn as_v6_octets(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn a_signed_header_is_longer_by_the_proof_and_says_so() {
        let plain = proxy_v2_header(addr("203.0.113.7:51234"), addr("198.51.100.1:443"));
        let mut signed = plain.clone();
        sign(&mut signed, b"a key", 1_800_000_000);
        // One addition: its kind, its length, eight bytes of time and thirty-two of digest.
        assert_eq!(signed.len(), plain.len() + 3 + 40);
        assert_eq!(u16::from_be_bytes([signed[14], signed[15]]) as usize, signed.len() - 16);
        assert_eq!(&signed[16..plain.len()], &plain[16..], "the addresses are untouched");
        assert_eq!(signed[plain.len()], SIGNATURE_TLV);
        assert_eq!(&signed[plain.len() + 3..plain.len() + 11], &1_800_000_000u64.to_be_bytes());
        // Another key, another client or another time gives another digest.
        let digest = |key: &[u8], from: &str, at: u64| {
            let mut h = proxy_v2_header(addr(from), addr("198.51.100.1:443"));
            sign(&mut h, key, at);
            h[h.len() - 32..].to_vec()
        };
        let base = digest(b"a key", "203.0.113.7:51234", 1_800_000_000);
        assert_eq!(base, signed[signed.len() - 32..]);
        assert_ne!(base, digest(b"another key", "203.0.113.7:51234", 1_800_000_000));
        assert_ne!(base, digest(b"a key", "203.0.113.8:51234", 1_800_000_000));
        assert_ne!(base, digest(b"a key", "203.0.113.7:51234", 1_800_000_001));
    }

    #[test]
    fn ipv4_header_byte_by_byte() {
        let header = proxy_v2_header(addr("203.0.113.7:51234"), addr("198.51.100.1:443"));
        let expected: [u8; 28] = [
            0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a, // signature
            0x21, // version 2, PROXY
            0x11, // TCP over IPv4
            0x00, 0x0c, // 12 bytes follow
            203, 0, 113, 7, // source
            198, 51, 100, 1, // destination
            0xc8, 0x22, // 51234
            0x01, 0xbb, // 443
        ];
        assert_eq!(header, expected);
    }

    #[test]
    fn ipv6_header_byte_by_byte() {
        let header = proxy_v2_header(addr("[2001:db8::1]:40000"), addr("[2001:db8:ffff::2]:443"));
        let expected: [u8; 52] = [
            0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a, // signature
            0x21, // version 2, PROXY
            0x21, // TCP over IPv6
            0x00, 0x24, // 36 bytes follow
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, // source
            0x20, 0x01, 0x0d, 0xb8, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, // destination
            0x9c, 0x40, // 40000
            0x01, 0xbb, // 443
        ];
        assert_eq!(header, expected);
    }

    #[test]
    fn mapped_addresses_on_both_sides_become_ipv4() {
        let mapped = proxy_v2_header(addr("[::ffff:203.0.113.7]:51234"), addr("[::ffff:198.51.100.1]:443"));
        let plain = proxy_v2_header(addr("203.0.113.7:51234"), addr("198.51.100.1:443"));
        assert_eq!(mapped, plain);
        let half = proxy_v2_header(addr("[::ffff:203.0.113.7]:51234"), addr("198.51.100.1:443"));
        assert_eq!(half, plain);
    }

    #[test]
    fn mixed_families_are_written_as_ipv6() {
        let header = proxy_v2_header(addr("203.0.113.7:51234"), addr("[2001:db8::2]:443"));
        assert_eq!(header.len(), 52);
        assert_eq!(header[13], 0x21);
        assert_eq!(&header[14..16], &[0x00, 0x24]);
        assert_eq!(&header[16..32], &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 203, 0, 113, 7]);
        assert_eq!(&header[32..48], &addr("[2001:db8::2]:443").ip().to_string().parse::<std::net::Ipv6Addr>().unwrap().octets());
        assert_eq!(&header[48..], &[0xc8, 0x22, 0x01, 0xbb]);
    }
}
