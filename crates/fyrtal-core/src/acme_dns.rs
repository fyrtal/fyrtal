//! Delegated DNS-01 authoritative responder and CNAME verifier.
//!
//! Lets customers obtain TLS certificates for custom hostnames *before* moving
//! live traffic (zero-downtime domain migration), and supports wildcard domains
//! and CDN-proxied domains where HTTP-01 cannot reach the edge.
//!
//! Each project hostname gets a deterministic delegation target under the
//! installation's ACME DNS zone (e.g. `<32-hex>.acme.fyrtal.cloud`). The
//! customer adds a single CNAME:
//!
//!   _acme-challenge.<hostname>  CNAME  <label>.<acme_dns_zone>
//!
//! Per RFC 8555, Let's Encrypt follows CNAMEs on `_acme-challenge.*` and asks
//! this responder directly for the TXT record.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use uuid::Uuid;

const TYPE_NS: u16 = 2;
const TYPE_CNAME: u16 = 5;
const TYPE_SOA: u16 = 6;
const TYPE_TXT: u16 = 16;
const TYPE_OPT: u16 = 41;
const TYPE_ANY: u16 = 255;
const CLASS_IN: u16 = 1;

const RCODE_NOERROR: u16 = 0;
const RCODE_FORMERR: u16 = 1;
const RCODE_SERVFAIL: u16 = 2;
const RCODE_REFUSED: u16 = 5;

const TXT_TTL: u32 = 60;
const SOA_TTL: u32 = 60;
const SOA_MINIMUM: u32 = 5;
const MAX_TCP_MSG: usize = 4096;

/// Strips trailing dots, lowercases, and removes a leading wildcard `*.`.
fn base_hostname(hostname: &str) -> String {
    let clean = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
    clean.strip_prefix("*.").unwrap_or(&clean).to_string()
}

/// Deterministic 32-hex-char delegation label for `(project, hostname)`.
/// Scoped to the project so two organizations cannot collide or guess each other's target.
pub fn label(project: Option<Uuid>, hostname: &str) -> String {
    let scope = match project {
        Some(id) => id.to_string(),
        None => "console".to_string(),
    };
    let digest = Sha256::digest(format!("fyrtal-acme-dns-v1:{scope}:{}", base_hostname(hostname)).as_bytes());
    digest[..16].iter().map(|b| format!("{b:02x}")).collect()
}

/// The DNS name the customer creates a CNAME on: `_acme-challenge.<base_hostname>`.
pub fn challenge_name(hostname: &str) -> String {
    format!("_acme-challenge.{}", base_hostname(hostname))
}

/// The CNAME target under the installation's ACME DNS zone.
pub fn target(zone: &str, project: Option<Uuid>, hostname: &str) -> String {
    let z = zone.trim().trim_end_matches('.').to_ascii_lowercase();
    format!("{}.{z}", label(project, hostname))
}

/// Starts the authoritative DNS-01 responder on both UDP and TCP.
pub async fn serve(udp: UdpSocket, tcp: TcpListener, pool: PgPool, zone: String) {
    let zone: Arc<str> = Arc::from(zone.trim().trim_end_matches('.').to_ascii_lowercase());
    let udp = Arc::new(udp);
    let udp_task = {
        let udp = udp.clone();
        let pool = pool.clone();
        let zone = zone.clone();
        async move {
            let mut buf = [0u8; 4096];
            loop {
                let Ok((n, peer)) = udp.recv_from(&mut buf).await else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let packet = buf[..n].to_vec();
                let udp = udp.clone();
                let pool = pool.clone();
                let zone = zone.clone();
                tokio::spawn(async move {
                    if let Some(reply) = handle_query(&packet, &zone, &pool).await {
                        let _ = udp.send_to(&reply, peer).await;
                    }
                });
            }
        }
    };
    let tcp_task = async move {
        loop {
            let Ok((stream, _)) = tcp.accept().await else {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            let pool = pool.clone();
            let zone = zone.clone();
            tokio::spawn(async move {
                let _ = handle_tcp(stream, &zone, &pool).await;
            });
        }
    };
    tokio::join!(udp_task, tcp_task);
}

async fn handle_tcp(mut stream: TcpStream, zone: &str, pool: &PgPool) -> Result<()> {
    let _ = stream.set_nodelay(true);
    let mut len_buf = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut len_buf)).await??;
    let len = usize::from(u16::from_be_bytes(len_buf));
    if !(12..=MAX_TCP_MSG).contains(&len) {
        bail!("invalid DNS TCP message length");
    }
    let mut packet = vec![0u8; len];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut packet)).await??;
    if let Some(reply) = handle_query(&packet, zone, pool).await {
        if let Ok(rlen) = u16::try_from(reply.len()) {
            let mut out = Vec::with_capacity(2 + reply.len());
            out.extend_from_slice(&rlen.to_be_bytes());
            out.extend_from_slice(&reply);
            let _ = tokio::time::timeout(Duration::from_secs(5), stream.write_all(&out)).await;
        }
    }
    Ok(())
}

/// Processes a raw DNS query packet and returns the encoded response, if applicable.
async fn handle_query(packet: &[u8], zone: &str, pool: &PgPool) -> Option<Vec<u8>> {
    let q = match parse_query(packet) {
        Ok(q) => q,
        Err(Some(id)) => return Some(build_error(id, 0, RCODE_FORMERR)),
        Err(None) => return None,
    };
    let txts = match lookup_label(&q.qname_lower, zone) {
        ZoneMatch::Outside => return Some(build_response(&q, zone, RCODE_REFUSED, &[], false)),
        ZoneMatch::Apex => Vec::new(),
        ZoneMatch::Label(lbl) if q.qtype == TYPE_TXT || q.qtype == TYPE_ANY => {
            match sqlx::query("SELECT txt_value FROM acme_dns_challenges WHERE label = $1 ORDER BY created_at")
                .bind(&lbl)
                .fetch_all(pool)
                .await
            {
                Ok(rows) => rows.into_iter().map(|r| r.get::<String, _>(0)).collect(),
                Err(e) => {
                    eprintln!("fyrtal-control: acme-dns query failed: {e}");
                    return Some(build_error(q.id, q.rd_flag, RCODE_SERVFAIL));
                }
            }
        }
        ZoneMatch::Label(_) => Vec::new(),
    };
    Some(build_response(&q, zone, RCODE_NOERROR, &txts, true))
}

#[derive(Debug, PartialEq, Eq)]
enum ZoneMatch {
    Outside,
    Apex,
    Label(String),
}

fn lookup_label(qname_lower: &str, zone: &str) -> ZoneMatch {
    if qname_lower == zone {
        return ZoneMatch::Apex;
    }
    let suffix = format!(".{zone}");
    if let Some(prefix) = qname_lower.strip_suffix(&suffix) {
        if !prefix.is_empty() && !prefix.contains('.') {
            return ZoneMatch::Label(prefix.to_string());
        }
    }
    ZoneMatch::Outside
}

struct ParsedQuery {
    id: u16,
    rd_flag: u16,
    /// Original QNAME labels (preserving 0x20 case randomization per draft-vixie-dnsext-dns0x20).
    qname_raw: String,
    qname_lower: String,
    qtype: u16,
    qclass: u16,
    has_edns: bool,
}

fn parse_query(packet: &[u8]) -> Result<ParsedQuery, Option<u16>> {
    if packet.len() < 12 {
        return Err(None);
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    // QR bit must be 0 (query) and OPCODE 0 (standard query).
    if (flags & 0x8000) != 0 || ((flags >> 11) & 0x0F) != 0 {
        return Err(Some(id));
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let arcount = u16::from_be_bytes([packet[10], packet[11]]);
    if qdcount != 1 {
        return Err(Some(id));
    }
    let (qname_raw, next) = decode_name(packet, 12).map_err(|_| Some(id))?;
    if next + 4 > packet.len() {
        return Err(Some(id));
    }
    let qtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
    let qclass = u16::from_be_bytes([packet[next + 2], packet[next + 3]]);
    let has_edns = arcount > 0 && scan_has_opt(packet, next + 4);
    Ok(ParsedQuery {
        id,
        rd_flag: flags & 0x0100,
        qname_lower: qname_raw.to_ascii_lowercase(),
        qname_raw,
        qtype,
        qclass,
        has_edns,
    })
}

fn scan_has_opt(packet: &[u8], mut offset: usize) -> bool {
    while offset < packet.len() {
        let Ok((_, next)) = decode_name(packet, offset) else {
            return false;
        };
        if next + 10 > packet.len() {
            return false;
        }
        let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let rdlen = usize::from(u16::from_be_bytes([packet[next + 8], packet[next + 9]]));
        if rtype == TYPE_OPT {
            return true;
        }
        offset = next + 10 + rdlen;
    }
    false
}

fn build_error(id: u16, rd_flag: u16, rcode: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&id.to_be_bytes());
    let flags = 0x8000 | rd_flag | (rcode & 0x000F);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&[0u8; 8]);
    out
}

fn build_response(q: &ParsedQuery, zone: &str, rcode: u16, txts: &[String], authoritative: bool) -> Vec<u8> {
    let mut answers: Vec<Vec<u8>> = Vec::new();
    let mut authority: Vec<Vec<u8>> = Vec::new();

    if rcode == RCODE_NOERROR {
        let is_apex = q.qname_lower == zone;
        if is_apex && (q.qtype == TYPE_SOA || q.qtype == TYPE_ANY) {
            answers.push(encode_soa_rr(&q.qname_raw, zone));
        }
        if is_apex && (q.qtype == TYPE_NS || q.qtype == TYPE_ANY) {
            answers.push(encode_ns_rr(&q.qname_raw, zone));
        }
        if !is_apex && (q.qtype == TYPE_TXT || q.qtype == TYPE_ANY) {
            for val in txts {
                answers.push(encode_txt_rr(&q.qname_raw, val));
            }
        }
        // RFC 2308: include SOA in authority section on NODATA responses.
        if answers.is_empty() {
            authority.push(encode_soa_rr(zone, zone));
        }
    }

    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(&q.id.to_be_bytes());
    let aa = if authoritative { 0x0400 } else { 0 };
    let flags = 0x8000 | aa | q.rd_flag | (rcode & 0x000F);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&(authority.len() as u16).to_be_bytes()); // NSCOUNT
    let arcount: u16 = if q.has_edns { 1 } else { 0 };
    out.extend_from_slice(&arcount.to_be_bytes()); // ARCOUNT

    // Question section (echoing original QNAME case).
    encode_name(&mut out, &q.qname_raw);
    out.extend_from_slice(&q.qtype.to_be_bytes());
    out.extend_from_slice(&q.qclass.to_be_bytes());

    for rr in answers {
        out.extend_from_slice(&rr);
    }
    for rr in authority {
        out.extend_from_slice(&rr);
    }
    if q.has_edns {
        // Minimal EDNS0 OPT RR: root name (0), type OPT (41), UDP payload 1232, ext RCODE/version/flags 0, RDLEN 0.
        out.push(0);
        out.extend_from_slice(&TYPE_OPT.to_be_bytes());
        out.extend_from_slice(&1232u16.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
    }
    out
}

fn encode_txt_rr(owner: &str, value: &str) -> Vec<u8> {
    let mut rdata = Vec::with_capacity(value.len() + 2);
    for chunk in value.as_bytes().chunks(255) {
        rdata.push(chunk.len() as u8);
        rdata.extend_from_slice(chunk);
    }
    if rdata.is_empty() {
        rdata.push(0);
    }
    encode_rr(owner, TYPE_TXT, TXT_TTL, &rdata)
}

fn encode_ns_rr(owner: &str, zone: &str) -> Vec<u8> {
    let mut rdata = Vec::new();
    encode_name(&mut rdata, &format!("ns1.{zone}"));
    encode_rr(owner, TYPE_NS, SOA_TTL, &rdata)
}

fn encode_soa_rr(owner: &str, zone: &str) -> Vec<u8> {
    let mut rdata = Vec::new();
    encode_name(&mut rdata, &format!("ns1.{zone}"));
    encode_name(&mut rdata, &format!("hostmaster.{zone}"));
    rdata.extend_from_slice(&1u32.to_be_bytes()); // serial
    rdata.extend_from_slice(&3600u32.to_be_bytes()); // refresh
    rdata.extend_from_slice(&600u32.to_be_bytes()); // retry
    rdata.extend_from_slice(&86400u32.to_be_bytes()); // expire
    rdata.extend_from_slice(&SOA_MINIMUM.to_be_bytes()); // minimum negative TTL
    encode_rr(owner, TYPE_SOA, SOA_TTL, &rdata)
}

fn encode_rr(owner: &str, rtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
    let mut rr = Vec::with_capacity(owner.len() + 16 + rdata.len());
    encode_name(&mut rr, owner);
    rr.extend_from_slice(&rtype.to_be_bytes());
    rr.extend_from_slice(&CLASS_IN.to_be_bytes());
    rr.extend_from_slice(&ttl.to_be_bytes());
    rr.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    rr.extend_from_slice(rdata);
    rr
}

fn encode_name(buf: &mut Vec<u8>, name: &str) {
    let trimmed = name.trim_end_matches('.');
    if !trimmed.is_empty() {
        for label in trimmed.split('.') {
            let bytes = label.as_bytes();
            let len = bytes.len().min(63);
            buf.push(len as u8);
            buf.extend_from_slice(&bytes[..len]);
        }
    }
    buf.push(0);
}

/// Decodes a DNS domain name starting at `offset`, following compression pointers safely.
fn decode_name(packet: &[u8], mut offset: usize) -> Result<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut end_offset = 0;
    let mut steps = 0;

    loop {
        if offset >= packet.len() {
            bail!("truncated DNS name");
        }
        steps += 1;
        if steps > 128 {
            bail!("DNS name pointer loop");
        }
        let len = packet[offset];
        if len == 0 {
            if !jumped {
                end_offset = offset + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= packet.len() {
                bail!("truncated DNS compression pointer");
            }
            let ptr = usize::from(((u16::from(len & 0x3F)) << 8) | u16::from(packet[offset + 1]));
            if !jumped {
                end_offset = offset + 2;
                jumped = true;
            }
            offset = ptr;
            continue;
        }
        if (len & 0xC0) != 0 {
            bail!("unsupported DNS label type");
        }
        let l = usize::from(len);
        if offset + 1 + l > packet.len() {
            bail!("truncated DNS label");
        }
        let text = std::str::from_utf8(&packet[offset + 1..offset + 1 + l])
            .context("non-UTF8 DNS label")?;
        labels.push(text.to_string());
        offset += 1 + l;
    }
    Ok((labels.join("."), end_offset))
}

// ---------- CNAME verification client ----------

/// Reads nameservers from `/etc/resolv.conf`, falling back to public resolvers.
fn system_resolvers() -> Vec<SocketAddr> {
    let mut out = Vec::new();
    if let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver") {
                if let Some(ip_str) = rest.split_whitespace().next() {
                    if let Ok(ip) = ip_str.parse::<IpAddr>() {
                        out.push(SocketAddr::new(ip, 53));
                    }
                }
            }
        }
    }
    if out.is_empty() {
        out.push("1.1.1.1:53".parse().unwrap());
        out.push("8.8.8.8:53".parse().unwrap());
    }
    out
}

/// Queries DNS for a `CNAME` record at `qname`, returning the lowercased target without trailing dot.
pub async fn lookup_cname(qname: &str, resolver_override: Option<SocketAddr>) -> Option<String> {
    let resolvers = match resolver_override {
        Some(r) => vec![r],
        None => system_resolvers(),
    };
    let mut req = Vec::with_capacity(64);
    let txid: u16 = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u16)
        .unwrap_or(0x4242))
        ^ 0x5A3C;
    req.extend_from_slice(&txid.to_be_bytes());
    req.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    req.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    req.extend_from_slice(&[0u8; 6]); // AN, NS, AR = 0
    encode_name(&mut req, qname);
    req.extend_from_slice(&TYPE_CNAME.to_be_bytes());
    req.extend_from_slice(&CLASS_IN.to_be_bytes());

    for resolver in resolvers {
        let bind_addr: SocketAddr = if resolver.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let Ok(sock) = UdpSocket::bind(bind_addr).await else {
            continue;
        };
        if sock.connect(resolver).await.is_err() {
            continue;
        }
        if sock.send(&req).await.is_err() {
            continue;
        }
        let mut resp = [0u8; 2048];
        let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut resp)).await else {
            continue;
        };
        if let Some(target) = extract_cname_answer(&resp[..n], txid) {
            return Some(target);
        }
    }
    None
}

fn extract_cname_answer(packet: &[u8], expected_txid: u16) -> Option<String> {
    if packet.len() < 12 {
        return None;
    }
    let txid = u16::from_be_bytes([packet[0], packet[1]]);
    if txid != expected_txid {
        return None;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let rcode = flags & 0x000F;
    if (flags & 0x8000) == 0 || rcode != RCODE_NOERROR {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);
    let mut offset = 12;
    for _ in 0..qdcount {
        let (_, next) = decode_name(packet, offset).ok()?;
        offset = next.checked_add(4)?;
        if offset > packet.len() {
            return None;
        }
    }
    for _ in 0..ancount {
        let (_, next) = decode_name(packet, offset).ok()?;
        if next + 10 > packet.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let rdlen = usize::from(u16::from_be_bytes([packet[next + 8], packet[next + 9]]));
        let rdata_start = next + 10;
        let rdata_end = rdata_start.checked_add(rdlen)?;
        if rdata_end > packet.len() {
            return None;
        }
        if rtype == TYPE_CNAME {
            let (target, _) = decode_name(packet, rdata_start).ok()?;
            return Some(target.trim_end_matches('.').to_ascii_lowercase());
        }
        offset = rdata_end;
    }
    None
}

/// Returns true if `_acme-challenge.<hostname>` has a CNAME pointing to `expected_target`.
pub async fn cname_points_to(hostname: &str, expected_target: &str, resolver: Option<SocketAddr>) -> bool {
    let qname = challenge_name(hostname);
    lookup_cname(&qname, resolver)
        .await
        .is_some_and(|found| found.eq_ignore_ascii_case(expected_target.trim_end_matches('.')))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_query(id: u16, qname: &str, qtype: u16, edns: bool) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&0x0100u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&(if edns { 1u16 } else { 0u16 }).to_be_bytes());
        encode_name(&mut out, qname);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        if edns {
            out.push(0);
            out.extend_from_slice(&TYPE_OPT.to_be_bytes());
            out.extend_from_slice(&1232u16.to_be_bytes());
            out.extend_from_slice(&0u32.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
        }
        out
    }

    #[test]
    fn label_is_deterministic_scoped_and_valid_dns_label() {
        let p1 = Uuid::new_v4();
        let p2 = Uuid::new_v4();
        let a = label(Some(p1), "Shop.Example.COM.");
        let b = label(Some(p1), "*.shop.example.com");
        let c = label(Some(p2), "shop.example.com");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 32);
        assert!(a.bytes().all(|ch| ch.is_ascii_hexdigit()));
        assert_eq!(challenge_name("*.Shop.Example.com."), "_acme-challenge.shop.example.com");
        assert_eq!(target("ACME.fyrtal.cloud.", Some(p1), "shop.example.com"), format!("{a}.acme.fyrtal.cloud"));
    }

    #[test]
    fn wire_txt_and_soa_responses_preserve_0x20_case_and_edns() {
        let qraw = build_query(0x1234, "AbCdEf.AcMe.FyRtAl.ClOuD", TYPE_TXT, true);
        let parsed = parse_query(&qraw).unwrap();
        assert!(parsed.has_edns);
        assert_eq!(parsed.qname_raw, "AbCdEf.AcMe.FyRtAl.ClOuD");
        assert_eq!(lookup_label(&parsed.qname_lower, "acme.fyrtal.cloud"), ZoneMatch::Label("abcdef".into()));

        let resp = build_response(&parsed, "acme.fyrtal.cloud", RCODE_NOERROR, &["tok-1".into(), "tok-2".into()], true);
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0x1234);
        let flags = u16::from_be_bytes([resp[2], resp[3]]);
        assert_ne!(flags & 0x8400, 0, "QR and AA must be set");
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 2, "two TXT answers");
        assert_eq!(u16::from_be_bytes([resp[10], resp[11]]), 1, "EDNS OPT echoed");
        let (echoed, next) = decode_name(&resp, 12).unwrap();
        assert_eq!(echoed, "AbCdEf.AcMe.FyRtAl.ClOuD");
        // Verify first TXT answer owner name preserves case and carries "tok-1".
        let (owner, rr_off) = decode_name(&resp, next + 4).unwrap();
        assert_eq!(owner, "AbCdEf.AcMe.FyRtAl.ClOuD");
        assert_eq!(u16::from_be_bytes([resp[rr_off], resp[rr_off + 1]]), TYPE_TXT);
        let rdlen = usize::from(u16::from_be_bytes([resp[rr_off + 8], resp[rr_off + 9]]));
        assert_eq!(&resp[rr_off + 10..rr_off + 10 + rdlen], b"\x05tok-1");

        // Outside zone returns REFUSED.
        let outside = parse_query(&build_query(0x2222, "other.example.com", TYPE_TXT, false)).unwrap();
        assert_eq!(lookup_label(&outside.qname_lower, "acme.fyrtal.cloud"), ZoneMatch::Outside);
        let refused = build_response(&outside, "acme.fyrtal.cloud", RCODE_REFUSED, &[], false);
        assert_eq!(u16::from_be_bytes([refused[2], refused[3]]) & 0x0F, RCODE_REFUSED);
    }

    #[tokio::test]
    async fn lookup_cname_decodes_compressed_response() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            let q = parse_query(&buf[..n]).unwrap();
            let mut rdata = Vec::new();
            encode_name(&mut rdata, "deadbeef.acme.fyrtal.cloud");
            let mut reply = Vec::new();
            reply.extend_from_slice(&q.id.to_be_bytes());
            reply.extend_from_slice(&0x8180u16.to_be_bytes());
            reply.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
            reply.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT
            reply.extend_from_slice(&0u32.to_be_bytes());
            encode_name(&mut reply, &q.qname_raw);
            reply.extend_from_slice(&TYPE_CNAME.to_be_bytes());
            reply.extend_from_slice(&CLASS_IN.to_be_bytes());
            // Use compression pointer 0xC00C pointing back to question name at offset 12.
            reply.extend_from_slice(&[0xC0, 0x0C]);
            reply.extend_from_slice(&TYPE_CNAME.to_be_bytes());
            reply.extend_from_slice(&CLASS_IN.to_be_bytes());
            reply.extend_from_slice(&60u32.to_be_bytes());
            reply.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            reply.extend_from_slice(&rdata);
            let _ = server.send_to(&reply, peer).await;
        });
        assert!(cname_points_to("shop.example.com", "deadbeef.acme.fyrtal.cloud", Some(addr)).await);
        assert!(!cname_points_to("shop.example.com", "other.acme.fyrtal.cloud", Some(addr)).await);
    }
}
