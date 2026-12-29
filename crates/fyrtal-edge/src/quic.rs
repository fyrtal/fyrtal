//! Zero-key HTTP/3 (QUIC) pass-through router for `fyrtal-edge`.
//!
//! Preserves Fyrtal's core security invariant: `fyrtal-edge` holds zero
//! customer TLS private keys and never terminates QUIC/TLS.
//!
//! - **Initial packets (RFC 9001 §5.2 / RFC 9369):** unwrapped using the
//!   public fixed QUIC Initial salt + DCID (no private keys), reassembling
//!   fragmented `CRYPTO` frames across up to 4 datagrams (post-quantum
//!   `ClientHello`), then routed by SNI via [`crate::sni::parse_handshake_sni`].
//! - **Handshake / 1-RTT packets (`QUIC-LB`):** the pod's 20-byte Server
//!   Connection ID embeds its IPv6 address masked with `HMAC-SHA256(edge.key)`.
//!   The edge decodes the pod IPv6 statelessly and verifies it is an active
//!   backend in `routes.json` before forwarding (preventing UDP reflection).
//! - **Client IP & return path:** every datagram between edge and pod carries
//!   a 48-byte HMAC-SHA256-signed UDP envelope (`"FQ"`) naming the real client
//!   `SocketAddr`, keeping both directions stateless and surviving NAT
//!   rebinding / Wi-Fi↔5G QUIC connection migration.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf;
use ring::hmac;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::watch;

use crate::stats::{self, STATS};
use crate::sni::{self, Sni};
use crate::table::{LocalPrefix, Routes};

/// Magic + version prefix for the 48-byte signed UDP envelope between edge and pod.
pub const ENVELOPE_MAGIC: [u8; 2] = [0x46, 0x51]; // "FQ"
/// Length of the signed UDP envelope header prepended to every forwarded QUIC datagram.
pub const ENVELOPE_LEN: usize = 48;
/// Domain separation tag for the UDP envelope HMAC.
const ENVELOPE_SIGN_TAG: &[u8] = b"fyrtal-quic-env-v1";
/// Domain separation tag for the 20-byte QUIC-LB Server Connection ID mask.
const SCID_MASK_TAG: &[u8] = b"fyrtal-quic-cid-v1";
/// Version byte at offset 0 of every Fyrtal 20-byte Server Connection ID.
pub const SCID_VERSION: u8 = 0x51;
/// Total length of a Fyrtal stateless Server Connection ID.
pub const SCID_LEN: usize = 20;
/// Maximum allowed clock skew for signed UDP envelopes (matches TCP PROXYv2).
pub const SIGNATURE_AGE: u64 = 120;

/// Minimum QUIC Initial UDP datagram size per RFC 9000 §8.1 anti-amplification.
const MIN_INITIAL_DATAGRAM: usize = 1200;
/// Maximum UDP datagram buffer size (supports jumbo local frames while staying bounded).
const MAX_DATAGRAM: usize = 2048;

/// QUIC v1 (RFC 9001) version & fixed public Initial salt.
const QUIC_V1: u32 = 0x0000_0001;
const QUIC_V1_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
];

/// QUIC v2 (RFC 9369) version & fixed public Initial salt.
const QUIC_V2: u32 = 0x6b33_43cf;
const QUIC_V2_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
    0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
];

/// Bounded Initial reassembly cache limits (for fragmented post-quantum ClientHello).
const INITIAL_CACHE_MAX: usize = 4096;
const INITIAL_CACHE_TTL: Duration = Duration::from_secs(2);
const INITIAL_MAX_PACKETS: usize = 4;

/// Short-TTL cache mapping client-chosen Initial DCID → chosen backend until
/// the client switches to the pod's 20-byte stateless SCID.
const DCID_CACHE_MAX: usize = 8192;
const DCID_CACHE_TTL: Duration = Duration::from_secs(5);

/// Per-IP Initial / unknown-CID token bucket parameters.
const RATE_SHARDS: usize = 64;
const RATE_BURST: f64 = 64.0;
const RATE_REFILL_PER_SEC: f64 = 32.0;

// ---------- Signed UDP Envelope ----------

fn envelope_tag(key: &[u8], header_prefix: &[u8]) -> [u8; 16] {
    let signing = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut ctx = hmac::Context::with_key(&signing);
    ctx.update(ENVELOPE_SIGN_TAG);
    ctx.update(header_prefix);
    let digest = ctx.sign();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_ref()[..16]);
    out
}

/// Wraps `payload` with a 48-byte signed UDP envelope carrying `client`.
pub fn wrap_envelope(client: SocketAddr, key: &[u8], now_secs: u64, payload: &[u8]) -> Vec<u8> {
    let ip_v6 = match client.ip() {
        IpAddr::V6(v6) => v6,
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
    };
    let mut out = Vec::with_capacity(ENVELOPE_LEN + payload.len());
    out.extend_from_slice(&ENVELOPE_MAGIC);
    out.extend_from_slice(&ip_v6.octets());
    out.extend_from_slice(&client.port().to_be_bytes());
    out.extend_from_slice(&now_secs.to_be_bytes());
    out.extend_from_slice(&[0u8; 4]);
    let tag = envelope_tag(key, &out[..32]);
    out.extend_from_slice(&tag);
    out.extend_from_slice(payload);
    out
}

/// Verifies a 48-byte signed UDP envelope and returns `(client_addr, payload)`.
pub fn unwrap_envelope<'a>(datagram: &'a [u8], key: &[u8], now_secs: u64) -> Option<(SocketAddr, &'a [u8])> {
    if datagram.len() <= ENVELOPE_LEN || datagram[0..2] != ENVELOPE_MAGIC {
        return None;
    }
    let ts = u64::from_be_bytes(datagram[20..28].try_into().ok()?);
    if now_secs.abs_diff(ts) > SIGNATURE_AGE {
        return None;
    }
    let expected = envelope_tag(key, &datagram[..32]);
    let mut diff = 0u8;
    for (a, b) in expected.iter().zip(&datagram[32..48]) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return None;
    }
    let mut ip_octets = [0u8; 16];
    ip_octets.copy_from_slice(&datagram[2..18]);
    let v6 = Ipv6Addr::from(ip_octets);
    let ip = v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6));
    let port = u16::from_be_bytes([datagram[18], datagram[19]]);
    Some((SocketAddr::new(ip, port), &datagram[ENVELOPE_LEN..]))
}

// ---------- Stateless 20-byte QUIC-LB Server Connection ID ----------

fn scid_mask(key: &[u8], header_4b: &[u8; 4]) -> [u8; 16] {
    let signing = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut ctx = hmac::Context::with_key(&signing);
    ctx.update(SCID_MASK_TAG);
    ctx.update(header_4b);
    let digest = ctx.sign();
    let mut mask = [0u8; 16];
    mask.copy_from_slice(&digest.as_ref()[..16]);
    mask
}

/// Encodes a pod's IPv6 (or IPv4-mapped IPv6) address into a 20-byte stateless SCID.
pub fn encode_scid(pod_ip: Ipv6Addr, nonce: [u8; 3], key: &[u8]) -> [u8; SCID_LEN] {
    let header = [SCID_VERSION, nonce[0], nonce[1], nonce[2]];
    let mask = scid_mask(key, &header);
    let octets = pod_ip.octets();
    let mut out = [0u8; SCID_LEN];
    out[0..4].copy_from_slice(&header);
    for i in 0..16 {
        out[4 + i] = octets[i] ^ mask[i];
    }
    out
}

/// Decodes a 20-byte Fyrtal SCID back into the pod's IPv6 address using `edge.key`.
pub fn decode_scid(dcid: &[u8], key: &[u8]) -> Option<Ipv6Addr> {
    if dcid.len() != SCID_LEN || dcid[0] != SCID_VERSION {
        return None;
    }
    let header: [u8; 4] = dcid[0..4].try_into().ok()?;
    let mask = scid_mask(key, &header);
    let mut octets = [0u8; 16];
    for i in 0..16 {
        octets[i] = dcid[4 + i] ^ mask[i];
    }
    Some(Ipv6Addr::from(octets))
}

// ---------- RFC 9001 / RFC 9369 QUIC Initial Packet Inspection ----------

struct HkdfLen(usize);

impl hkdf::KeyType for HkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_expand_label(prk: &hkdf::Prk, label: &[u8], out: &mut [u8]) -> Option<()> {
    let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1);
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0); // empty context
    let slices = [info.as_slice()];
    let okm = prk.expand(&slices, HkdfLen(out.len())).ok()?;
    okm.fill(out).ok()?;
    Some(())
}

/// Reads a QUIC variable-length integer (RFC 9000 §16).
fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let &first = buf.get(*pos)?;
    let len = 1usize << (first >> 6);
    let slice = buf.get(*pos..*pos + len)?;
    *pos += len;
    let mut v = u64::from(first & 0x3f);
    for &b in &slice[1..] {
        v = (v << 8) | u64::from(b);
    }
    Some(v)
}

/// Parsed fields of a QUIC Initial packet's decrypted CRYPTO frames.
#[derive(Debug)]
pub struct InitialCrypto {
    pub dcid: Vec<u8>,
    pub fragments: Vec<(usize, Vec<u8>)>,
}

/// Decodes an incoming UDP datagram as a QUIC v1/v2 Initial packet and extracts
/// its `(offset, bytes)` CRYPTO frame fragments without holding any TLS keys.
///
/// Returns `None` for non-Initial packets, datagrams shorter than 1200 bytes
/// (RFC 9000 §8.1), or packets whose Initial AEAD tag does not verify.
pub fn extract_initial_crypto(datagram: &[u8]) -> Option<InitialCrypto> {
    if datagram.len() < MIN_INITIAL_DATAGRAM {
        return None;
    }
    let first = datagram[0];
    // Long header (bit 7 = 1) and Fixed bit (bit 6 = 1).
    if (first & 0xc0) != 0xc0 {
        return None;
    }
    let version = u32::from_be_bytes(datagram.get(1..5)?.try_into().ok()?);
    let packet_type = (first & 0x30) >> 4;
    let (salt, key_label, iv_label, hp_label) = match version {
        QUIC_V1 if packet_type == 0 => (&QUIC_V1_SALT, b"quic key".as_slice(), b"quic iv".as_slice(), b"quic hp".as_slice()),
        QUIC_V2 if packet_type == 1 => (&QUIC_V2_SALT, b"quicv2 key".as_slice(), b"quicv2 iv".as_slice(), b"quicv2 hp".as_slice()),
        _ => return None,
    };

    let mut pos = 5;
    let dcid_len = usize::from(*datagram.get(pos)?);
    pos += 1;
    if dcid_len > 20 {
        return None;
    }
    let dcid = datagram.get(pos..pos + dcid_len)?.to_vec();
    pos += dcid_len;

    let scid_len = usize::from(*datagram.get(pos)?);
    pos += 1;
    if scid_len > 20 {
        return None;
    }
    pos += scid_len;
    if pos > datagram.len() {
        return None;
    }

    let token_len = usize::try_from(read_varint(datagram, &mut pos)?).ok()?;
    pos = pos.checked_add(token_len)?;
    if pos > datagram.len() {
        return None;
    }

    let length = usize::try_from(read_varint(datagram, &mut pos)?).ok()?;
    let pn_offset = pos;
    let packet_end = pn_offset.checked_add(length)?;
    if packet_end > datagram.len() || length < 20 {
        return None;
    }

    // Derive client Initial secrets from the public salt + DCID.
    let initial_prk = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(&dcid);
    let mut client_secret = [0u8; 32];
    hkdf_expand_label(&initial_prk, b"client in", &mut client_secret)?;
    let client_prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &client_secret);

    let mut key_bytes = [0u8; 16];
    let mut iv_bytes = [0u8; 12];
    let mut hp_bytes = [0u8; 16];
    hkdf_expand_label(&client_prk, key_label, &mut key_bytes)?;
    hkdf_expand_label(&client_prk, iv_label, &mut iv_bytes)?;
    hkdf_expand_label(&client_prk, hp_label, &mut hp_bytes)?;

    // Header protection removal (RFC 9001 §5.4.1).
    let sample = datagram.get(pn_offset + 4..pn_offset + 20)?;
    let hp = aead::quic::HeaderProtectionKey::new(&aead::quic::AES_128, &hp_bytes).ok()?;
    let mask = hp.new_mask(sample).ok()?;

    let mut packet = datagram[..packet_end].to_vec();
    packet[0] ^= mask[0] & 0x0f;
    let pn_len = usize::from(packet[0] & 0x03) + 1;
    if pn_offset + pn_len + 16 > packet.len() {
        return None;
    }
    let mut pn: u64 = 0;
    for i in 0..pn_len {
        packet[pn_offset + i] ^= mask[1 + i];
        pn = (pn << 8) | u64::from(packet[pn_offset + i]);
    }

    // Construct AEAD nonce = iv XOR (0..0 || pn).
    let mut nonce_bytes = iv_bytes;
    let pn_be = pn.to_be_bytes();
    for i in 0..8 {
        nonce_bytes[4 + i] ^= pn_be[i];
    }
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let (aad, ciphertext) = packet.split_at_mut(pn_offset + pn_len);
    let key = LessSafeKey::new(UnboundKey::new(&aead::AES_128_GCM, &key_bytes).ok()?);
    let plaintext = key.open_in_place(nonce, Aad::from(&*aad), ciphertext).ok()?;

    let fragments = parse_crypto_frames(plaintext);
    Some(InitialCrypto { dcid, fragments })
}

fn parse_crypto_frames(payload: &[u8]) -> Vec<(usize, Vec<u8>)> {
    let mut pos = 0;
    let mut out = Vec::new();
    while pos < payload.len() {
        let frame_type = match read_varint(payload, &mut pos) {
            Some(ft) => ft,
            None => break,
        };
        match frame_type {
            0x00 => {
                // PADDING: skip contiguous zeroes quickly.
                while pos < payload.len() && payload[pos] == 0 {
                    pos += 1;
                }
            }
            0x01 => {} // PING
            0x02 | 0x03 => {
                // ACK frame: skip largest_acked, ack_delay, range_count, first_range, ranges.
                let _ = read_varint(payload, &mut pos);
                let _ = read_varint(payload, &mut pos);
                let Some(range_count) = read_varint(payload, &mut pos) else { break };
                let _ = read_varint(payload, &mut pos);
                for _ in 0..range_count.min(256) {
                    if read_varint(payload, &mut pos).is_none() || read_varint(payload, &mut pos).is_none() {
                        return out;
                    }
                }
                if frame_type == 0x03 {
                    for _ in 0..3 {
                        if read_varint(payload, &mut pos).is_none() {
                            return out;
                        }
                    }
                }
            }
            0x06 => {
                // CRYPTO frame.
                let Some(offset) = read_varint(payload, &mut pos).and_then(|v| usize::try_from(v).ok()) else {
                    break;
                };
                let Some(len) = read_varint(payload, &mut pos).and_then(|v| usize::try_from(v).ok()) else {
                    break;
                };
                let Some(slice) = payload.get(pos..pos + len) else {
                    break;
                };
                pos += len;
                if offset <= sni::MAX_HELLO && len <= sni::MAX_HELLO {
                    out.push((offset, slice.to_vec()));
                }
            }
            _ => break,
        }
    }
    out
}

/// Extracts the Destination Connection ID from any QUIC packet (Long or Short header).
/// For Short Header packets, assumes 20-byte Fyrtal SCID (`SCID_LEN`).
fn peek_dcid(datagram: &[u8]) -> Option<&[u8]> {
    let &first = datagram.first()?;
    if (first & 0x80) != 0 {
        // Long header: byte 5 is DCID length.
        let dcid_len = usize::from(*datagram.get(5)?);
        if dcid_len > 20 {
            return None;
        }
        datagram.get(6..6 + dcid_len)
    } else {
        // Short header (1-RTT): DCID starts at byte 1; Fyrtal SCIDs are fixed 20 bytes.
        datagram.get(1..1 + SCID_LEN)
    }
}

// ---------- Initial Fragment Reassembly & DCID Route Cache ----------

struct InitialEntry {
    created: Instant,
    packets: Vec<Vec<u8>>,
    crypto: BTreeMap<usize, Vec<u8>>,
}

impl InitialEntry {
    fn new() -> Self {
        Self {
            created: Instant::now(),
            packets: Vec::with_capacity(INITIAL_MAX_PACKETS),
            crypto: BTreeMap::new(),
        }
    }

    /// Reassembles contiguous bytes starting at offset 0 and attempts SNI extraction.
    fn try_sni(&self) -> Sni {
        let mut contiguous = Vec::new();
        let mut cursor = 0usize;
        for (&offset, chunk) in &self.crypto {
            if offset > cursor {
                break;
            }
            let overlap = cursor - offset;
            if overlap < chunk.len() {
                contiguous.extend_from_slice(&chunk[overlap..]);
                cursor = offset + chunk.len();
                if contiguous.len() > sni::MAX_HELLO {
                    break;
                }
            }
        }
        if contiguous.is_empty() {
            return Sni::NeedMore;
        }
        sni::parse_handshake_sni(&contiguous)
    }
}

/// Bounded short-TTL reassembly buffer for fragmented QUIC Initial packets.
#[derive(Default)]
struct InitialCache {
    entries: HashMap<(SocketAddr, Vec<u8>), InitialEntry>,
}

impl InitialCache {
    fn feed(
        &mut self,
        client: SocketAddr,
        dcid: Vec<u8>,
        raw_packet: Vec<u8>,
        fragments: Vec<(usize, Vec<u8>)>,
    ) -> InitialFeed {
        let now = Instant::now();
        if self.entries.len() >= INITIAL_CACHE_MAX {
            self.entries.retain(|_, e| now.duration_since(e.created) < INITIAL_CACHE_TTL);
            if self.entries.len() >= INITIAL_CACHE_MAX {
                self.entries.clear();
            }
        }
        let key = (client, dcid);
        let entry = self.entries.entry(key.clone()).or_insert_with(InitialEntry::new);
        if now.duration_since(entry.created) >= INITIAL_CACHE_TTL {
            *entry = InitialEntry::new();
        }
        if entry.packets.len() >= INITIAL_MAX_PACKETS {
            self.entries.remove(&key);
            return InitialFeed::Drop;
        }
        entry.packets.push(raw_packet);
        for (offset, bytes) in fragments {
            entry.crypto.entry(offset).and_modify(|existing| {
                if bytes.len() > existing.len() {
                    *existing = bytes.clone();
                }
            }).or_insert(bytes);
        }
        match entry.try_sni() {
            Sni::Name(sni) => {
                let packets = self.entries.remove(&key).map(|e| e.packets).unwrap_or_default();
                InitialFeed::Resolved { sni, packets }
            }
            Sni::Missing => {
                self.entries.remove(&key);
                InitialFeed::Drop
            }
            Sni::NeedMore => InitialFeed::NeedMore,
        }
    }
}

enum InitialFeed {
    NeedMore,
    Drop,
    Resolved { sni: String, packets: Vec<Vec<u8>> },
}

#[derive(Default)]
struct DcidCache {
    entries: HashMap<Vec<u8>, (SocketAddr, Instant)>,
}

impl DcidCache {
    fn get(&mut self, dcid: &[u8]) -> Option<SocketAddr> {
        let (addr, at) = self.entries.get(dcid).copied()?;
        if at.elapsed() <= DCID_CACHE_TTL {
            Some(addr)
        } else {
            self.entries.remove(dcid);
            None
        }
    }

    fn insert(&mut self, dcid: Vec<u8>, backend: SocketAddr) {
        if self.entries.len() >= DCID_CACHE_MAX {
            self.entries.retain(|_, (_, at)| at.elapsed() <= DCID_CACHE_TTL);
            if self.entries.len() >= DCID_CACHE_MAX {
                self.entries.clear();
            }
        }
        self.entries.insert(dcid, (backend, Instant::now()));
    }
}

// ---------- Per-IP UDP Token-Bucket Rate Limiter ----------

struct Bucket {
    tokens: f64,
    last: Instant,
}

/// 64-shard per-IP token bucket limiting QUIC Initial / unknown-CID floods.
pub struct UdpRateLimiter {
    shards: [Mutex<HashMap<IpAddr, Bucket>>; RATE_SHARDS],
}

impl Default for UdpRateLimiter {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
        }
    }
}

impl UdpRateLimiter {
    fn shard(ip: IpAddr) -> usize {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let bytes: &[u8] = match &ip {
            IpAddr::V4(v4) => &v4.octets()[..],
            IpAddr::V6(v6) => &v6.octets()[..],
        };
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        (h as usize) & (RATE_SHARDS - 1)
    }

    pub fn allow(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let now = Instant::now();
        let mut map = self.shards[Self::shard(ip)].lock().unwrap_or_else(|e| e.into_inner());
        if map.len() > 4096 {
            map.retain(|_, b| now.duration_since(b.last) < Duration::from_secs(30));
        }
        let b = map.entry(ip).or_insert(Bucket { tokens: RATE_BURST, last: now });
        let elapsed = now.duration_since(b.last).as_secs_f64();
        b.tokens = (b.tokens + elapsed * RATE_REFILL_PER_SEC).min(RATE_BURST);
        b.last = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

// ---------- Socket Binding & Worker Loop ----------

/// Opens a `SO_REUSEPORT` UDP socket on `addr` for HTTP/3 QUIC pass-through.
pub fn bind_udp_reuseport(addr: SocketAddr) -> Result<UdpSocket> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if matches!(addr, SocketAddr::V6(v6) if v6.ip().is_unspecified()) {
        socket.set_only_v6(false).context("allowing IPv4 on the IPv6 UDP socket")?;
    }
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true).context("enabling SO_REUSEPORT on UDP")?;
    let _ = socket.set_recv_buffer_size(2 * 1024 * 1024);
    let _ = socket.set_send_buffer_size(2 * 1024 * 1024);
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into()).with_context(|| format!("binding UDP {addr}"))?;
    Ok(UdpSocket::from_std(socket.into())?)
}

fn bind_backend_udp(v6: bool) -> Result<UdpSocket> {
    let addr: SocketAddr = if v6 { "[::]:0".parse()? } else { "0.0.0.0:0".parse()? };
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if v6 {
        let _ = socket.set_only_v6(false);
    }
    let _ = socket.set_recv_buffer_size(2 * 1024 * 1024);
    let _ = socket.set_send_buffer_size(2 * 1024 * 1024);
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into()).context("binding edge backend UDP socket")?;
    Ok(UdpSocket::from_std(socket.into())?)
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Resolves a stateless 20-byte Fyrtal SCID to a live backend socket address.
/// Checks `backend_for_ip` under the current key before falling back to
/// `previous_key`, since `decode_scid` returns a masked IPv6 address for any key.
fn resolve_scid_backend(table: &crate::table::Table, dcid: &[u8]) -> Option<SocketAddr> {
    let key = table.key()?;
    decode_scid(dcid, key)
        .and_then(|pod_ip| table.backend_for_ip(pod_ip))
        .or_else(|| {
            table
                .previous_key()
                .and_then(|prev| decode_scid(dcid, prev))
                .and_then(|pod_ip| table.backend_for_ip(pod_ip))
        })
}

/// Runs one HTTP/3 QUIC pass-through worker on `public_sock` until `shutdown` triggers.
pub async fn serve_quic_shared(
    public_sock: UdpSocket,
    routes: Routes,
    limiter: Arc<UdpRateLimiter>,
    local_prefix: Option<LocalPrefix>,
    mut shutdown: watch::Receiver<bool>,
) {
    let is_v6 = public_sock.local_addr().is_ok_and(|a| a.is_ipv6());
    let backend_sock = match bind_backend_udp(is_v6) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("fyrtal-edge: cannot bind backend UDP socket for HTTP/3: {e:#}");
            return;
        }
    };

    let mut pub_buf = vec![0u8; MAX_DATAGRAM];
    let mut back_buf = vec![0u8; MAX_DATAGRAM + ENVELOPE_LEN];
    let mut initial_cache = InitialCache::default();
    let mut dcid_cache = DcidCache::default();

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            // Client -> Pod path
            res = public_sock.recv_from(&mut pub_buf) => {
                let Ok((n, client)) = res else {
                    continue;
                };
                if n == 0 {
                    continue;
                }
                stats::add(&STATS.quic_in, 1);
                stats::add(&STATS.quic_bytes_in, n as u64);
                let pkt = &pub_buf[..n];
                let table = routes.current();
                let Some(key) = table.key() else {
                    continue;
                };

                // 1. Fast path: stateless 20-byte Fyrtal SCID (Handshake / 1-RTT / migration).
                // Try current key first, then previous key during rotation overlap.
                if let Some(dcid) = peek_dcid(pkt) {
                    if let Some(backend) = resolve_scid_backend(&table, dcid) {
                        let wrapped = wrap_envelope(client, key, now_secs(), pkt);
                        if backend_sock.send_to(&wrapped, backend).await.is_ok() {
                            stats::add(&STATS.quic_forwarded, 1);
                        }
                        continue;
                    }
                    // 2. Cached client-chosen Initial DCID (follow-up packets before SCID switch).
                    if let Some(backend) = dcid_cache.get(dcid) {
                        let wrapped = wrap_envelope(client, key, now_secs(), pkt);
                        if backend_sock.send_to(&wrapped, backend).await.is_ok() {
                            stats::add(&STATS.quic_forwarded, 1);
                        }
                        continue;
                    }
                }

                // 3. Initial packet path: rate-limit, decrypt Initial with public salt, extract SNI.
                if !limiter.allow(client.ip()) {
                    stats::add(&STATS.quic_rate_limited, 1);
                    continue;
                }
                let Some(parsed) = extract_initial_crypto(pkt) else {
                    continue;
                };
                match initial_cache.feed(client, parsed.dcid.clone(), pkt.to_vec(), parsed.fragments) {
                    InitialFeed::Resolved { sni, packets } => {
                        let Some(backends) = table.backends_preferring(&sni, local_prefix) else {
                            continue;
                        };
                        let Some(&backend) = backends.first() else {
                            continue;
                        };
                        dcid_cache.insert(parsed.dcid, backend);
                        let now = now_secs();
                        for buffered in packets {
                            let wrapped = wrap_envelope(client, key, now, &buffered);
                            if backend_sock.send_to(&wrapped, backend).await.is_ok() {
                                stats::add(&STATS.quic_forwarded, 1);
                            }
                        }
                    }
                    InitialFeed::NeedMore | InitialFeed::Drop => {}
                }
            }
            // Pod -> Client return path (stateless via signed envelope)
            res = backend_sock.recv_from(&mut back_buf) => {
                let Ok((n, _from_pod)) = res else {
                    continue;
                };
                let table = routes.current();
                let Some(key) = table.key() else {
                    continue;
                };
                let now = now_secs();
                let unwrapped = unwrap_envelope(&back_buf[..n], key, now)
                    .or_else(|| table.previous_key().and_then(|prev| unwrap_envelope(&back_buf[..n], prev, now)));
                if let Some((client, payload)) = unwrapped {
                    let target = match (is_v6, client) {
                        (true, SocketAddr::V4(v4)) => SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port()),
                        _ => client,
                    };
                    if public_sock.send_to(payload, target).await.is_ok() {
                        stats::add(&STATS.quic_out, 1);
                        stats::add(&STATS.quic_bytes_out, payload.len() as u64);
                    }
                }
            }
        }
    }

    // Flush in-flight pod -> client replies already en route to this worker's
    // ephemeral backend_sock before closing public_sock. Subsequent client
    // 1-RTT packets route seamlessly through the replacement edge via stateless SCIDs.
    let flush_deadline = tokio::time::Instant::now() + Duration::from_millis(250);
    loop {
        let remaining = flush_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, backend_sock.recv_from(&mut back_buf)).await {
            Ok(Ok((n, _))) => {
                let table = routes.current();
                if let Some(key) = table.key() {
                    let now = now_secs();
                    let unwrapped = unwrap_envelope(&back_buf[..n], key, now)
                        .or_else(|| table.previous_key().and_then(|prev| unwrap_envelope(&back_buf[..n], prev, now)));
                    if let Some((client, payload)) = unwrapped {
                        let target = match (is_v6, client) {
                            (true, SocketAddr::V4(v4)) => SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port()),
                            _ => client,
                        };
                        let _ = public_sock.send_to(payload, target).await;
                    }
                }
            }
            _ => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";
    const NOW: u64 = 1_800_000_000;

    #[test]
    fn signed_udp_envelope_round_trip_and_tamper_rejection() {
        let client: SocketAddr = "203.0.113.42:54321".parse().unwrap();
        let payload = b"raw-quic-datagram-bytes";
        let env = wrap_envelope(client, KEY, NOW, payload);
        assert_eq!(env.len(), ENVELOPE_LEN + payload.len());
        let (decoded_client, decoded_payload) = unwrap_envelope(&env, KEY, NOW + 5).unwrap();
        assert_eq!(decoded_client, client);
        assert_eq!(decoded_payload, payload);

        // Tampered client IP rejected.
        let mut bad = env.clone();
        bad[17] ^= 1;
        assert!(unwrap_envelope(&bad, KEY, NOW).is_none());

        // Wrong key rejected.
        assert!(unwrap_envelope(&env, b"wrong-key", NOW).is_none());

        // Replay outside SIGNATURE_AGE rejected.
        assert!(unwrap_envelope(&env, KEY, NOW + SIGNATURE_AGE + 1).is_none());

        // IPv6 client round-trip.
        let v6: SocketAddr = "[2001:db8::cafe]:4444".parse().unwrap();
        let env6 = wrap_envelope(v6, KEY, NOW, payload);
        assert_eq!(unwrap_envelope(&env6, KEY, NOW).unwrap().0, v6);
    }

    #[test]
    fn stateless_scid_round_trips_pod_ipv6() {
        let pod_ip: Ipv6Addr = "2001:db8:abcd:1::42".parse().unwrap();
        let scid = encode_scid(pod_ip, [0x11, 0x22, 0x33], KEY);
        assert_eq!(scid.len(), SCID_LEN);
        assert_eq!(scid[0], SCID_VERSION);
        assert_eq!(decode_scid(&scid, KEY), Some(pod_ip));
        // Wrong key yields a different IP (never matching the active backend set).
        assert_ne!(decode_scid(&scid, b"other-key"), Some(pod_ip));
        // Wrong version byte rejected immediately.
        let mut wrong_ver = scid;
        wrong_ver[0] = 0x00;
        assert_eq!(decode_scid(&wrong_ver, KEY), None);
    }

    /// Helper: builds a real RFC 9001 QUIC v1 Initial packet carrying `crypto_chunks`
    /// (offset, bytes) so tests verify full HKDF + header protection + AES-128-GCM decryption.
    fn build_quic_v1_initial(dcid: &[u8], pn: u32, crypto_chunks: &[(usize, &[u8])]) -> Vec<u8> {
        // Build CRYPTO frames plaintext.
        let mut plain = Vec::new();
        for &(offset, data) in crypto_chunks {
            plain.push(0x06);
            write_varint(&mut plain, offset as u64);
            write_varint(&mut plain, data.len() as u64);
            plain.extend_from_slice(data);
        }
        // Pad to ensure total packet >= 1200 bytes (RFC 9000 §8.1).
        while plain.len() < 1180 {
            plain.push(0x00);
        }

        // Derive client Initial keys per RFC 9001 §5.2.
        let initial_prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &QUIC_V1_SALT).extract(dcid);
        let mut client_secret = [0u8; 32];
        hkdf_expand_label(&initial_prk, b"client in", &mut client_secret).unwrap();
        let client_prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &client_secret);
        let mut key_bytes = [0u8; 16];
        let mut iv_bytes = [0u8; 12];
        let mut hp_bytes = [0u8; 16];
        hkdf_expand_label(&client_prk, b"quic key", &mut key_bytes).unwrap();
        hkdf_expand_label(&client_prk, b"quic iv", &mut iv_bytes).unwrap();
        hkdf_expand_label(&client_prk, b"quic hp", &mut hp_bytes).unwrap();

        let pn_bytes = pn.to_be_bytes(); // 4-byte packet number -> low 2 bits = 3
        let payload_len = pn_bytes.len() + plain.len() + 16;

        let mut header = Vec::new();
        header.push(0xc0 | 0x03); // Long header | Fixed | Initial (0) | 4-byte PN
        header.extend_from_slice(&QUIC_V1.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend_from_slice(dcid);
        header.push(0); // SCID len
        header.push(0); // Token len
        write_varint(&mut header, payload_len as u64);
        let pn_offset = header.len();
        header.extend_from_slice(&pn_bytes);

        let mut nonce_bytes = iv_bytes;
        let pn64 = u64::from(pn).to_be_bytes();
        for i in 0..8 {
            nonce_bytes[4 + i] ^= pn64[i];
        }
        let key = LessSafeKey::new(UnboundKey::new(&aead::AES_128_GCM, &key_bytes).unwrap());
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(&header[..]),
            &mut plain,
        )
        .unwrap();

        let mut pkt = header;
        pkt.extend_from_slice(&plain);

        // Apply header protection.
        let sample: [u8; 16] = pkt[pn_offset + 4..pn_offset + 20].try_into().unwrap();
        let hp = aead::quic::HeaderProtectionKey::new(&aead::quic::AES_128, &hp_bytes).unwrap();
        let mask = hp.new_mask(&sample).unwrap();
        pkt[0] ^= mask[0] & 0x0f;
        for i in 0..4 {
            pkt[pn_offset + i] ^= mask[1 + i];
        }
        pkt
    }

    fn write_varint(out: &mut Vec<u8>, v: u64) {
        if v < 64 {
            out.push(v as u8);
        } else if v < 16384 {
            out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
        } else {
            out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
        }
    }

    /// Builds a minimal valid TLS 1.3 ClientHello handshake message (without TLS record header).
    fn client_hello_handshake(host: &str) -> Vec<u8> {
        let mut sni_ext = Vec::new();
        let name_bytes = host.as_bytes();
        let list_len = 1 + 2 + name_bytes.len();
        sni_ext.extend_from_slice(&(0u16).to_be_bytes()); // extension_type = server_name
        sni_ext.extend_from_slice(&((list_len + 2) as u16).to_be_bytes());
        sni_ext.extend_from_slice(&(list_len as u16).to_be_bytes());
        sni_ext.push(0); // host_name
        sni_ext.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(name_bytes);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
        body.extend_from_slice(&[0xaa; 32]); // random
        body.push(0); // session_id len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        body.extend_from_slice(&[0x01, 0x00]); // compression
        body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&sni_ext);

        let mut hs = Vec::new();
        hs.push(1); // HandshakeType::ClientHello
        let len = body.len();
        hs.push(((len >> 16) & 0xff) as u8);
        hs.push(((len >> 8) & 0xff) as u8);
        hs.push((len & 0xff) as u8);
        hs.extend_from_slice(&body);
        hs
    }

    #[test]
    fn extracts_sni_from_single_and_fragmented_quic_v1_initial_packets() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let hello = client_hello_handshake("Shop.Example.COM");

        // Single Initial packet.
        let pkt = build_quic_v1_initial(&dcid, 0, &[(0, &hello)]);
        let extracted = extract_initial_crypto(&pkt).expect("valid QUIC v1 Initial");
        let mut cache = InitialCache::default();
        let client: SocketAddr = "198.51.100.7:41000".parse().unwrap();
        match cache.feed(client, extracted.dcid, pkt, extracted.fragments) {
            InitialFeed::Resolved { sni, packets } => {
                assert_eq!(sni, "shop.example.com");
                assert_eq!(packets.len(), 1);
            }
            _ => panic!("expected resolved SNI"),
        }

        // Fragmented post-quantum ClientHello split across 2 Initial packets (even arriving out of order!).
        let split = hello.len() / 2;
        let pkt2 = build_quic_v1_initial(&dcid, 1, &[(split, &hello[split..])]);
        let pkt1 = build_quic_v1_initial(&dcid, 0, &[(0, &hello[..split])]);
        let e2 = extract_initial_crypto(&pkt2).unwrap();
        let e1 = extract_initial_crypto(&pkt1).unwrap();
        assert!(matches!(cache.feed(client, e2.dcid, pkt2, e2.fragments), InitialFeed::NeedMore));
        match cache.feed(client, e1.dcid, pkt1, e1.fragments) {
            InitialFeed::Resolved { sni, packets } => {
                assert_eq!(sni, "shop.example.com");
                assert_eq!(packets.len(), 2);
            }
            _ => panic!("expected fragmented ClientHello to reassemble and resolve SNI"),
        }
    }

    #[test]
    fn rate_limiter_enforces_burst_per_ip() {
        let lim = UdpRateLimiter::default();
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        for _ in 0..RATE_BURST as usize {
            assert!(lim.allow(ip));
        }
        assert!(!lim.allow(ip), "burst exhausted should drop");
        // Another IP is unaffected.
        assert!(lim.allow("203.0.113.6".parse().unwrap()));
    }

    #[test]
    fn scid_resolution_falls_back_to_previous_key_during_rotation() {
        let key_old = [0x11u8; 32];
        let key_new = [0x22u8; 32];
        let key_other = [0x33u8; 32];
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let pod_ip: Ipv6Addr = "fd00:1234::42".parse().unwrap();
        let expected: SocketAddr = "[fd00:1234::42]:8443".parse().unwrap();
        let json = format!(
            r#"{{
                "key": "{}",
                "previous_key": "{}",
                "routes": {{ "shop.example": ["[fd00:1234::42]:8443"] }}
            }}"#,
            hex(&key_new),
            hex(&key_old)
        );
        let table = crate::table::Table::parse(json.as_bytes()).unwrap();

        let scid_new = encode_scid(pod_ip, [1, 2, 3], &key_new);
        let scid_old = encode_scid(pod_ip, [4, 5, 6], &key_old);
        let scid_wrong = encode_scid(pod_ip, [7, 8, 9], &key_other);
        let scid_unknown_pod = encode_scid("fd00:1234::99".parse().unwrap(), [1, 2, 3], &key_new);

        assert_eq!(resolve_scid_backend(&table, &scid_new), Some(expected));
        assert_eq!(resolve_scid_backend(&table, &scid_old), Some(expected));
        assert_eq!(resolve_scid_backend(&table, &scid_wrong), None);
        assert_eq!(resolve_scid_backend(&table, &scid_unknown_pod), None);
    }
}
