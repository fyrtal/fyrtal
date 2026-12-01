//! The host firewall: the rules that keep pods apart.
//!
//! Every pod is reachable only through its supervisor. The kernel enforces this
//! with a handful of rules that never change, whatever pods come and go, because
//! they match the `fy` prefix that all pod interfaces share:
//!
//! - nothing is forwarded *into* a pod, neither from the outside nor from another
//!   pod, so an application's own port is unreachable for everyone but the
//!   supervisor on the same host;
//! - a pod cannot open any new connection to the host itself (only NDP and
//!   replies to host-initiated connections). The host's own services (SSH, the
//!   container runtime, the agent) are closed to pods. The ports that lead to a
//!   pod's dependencies are on the pod's own `localhost`, injected by its
//!   supervisor;
//! - per-pod connection tracking caps prevent one pod from exhausting the host's
//!   shared `nf_conntrack` table, and outbound SMTP (port 25) is blocked by
//!   default to protect the host's shared IPv4 reputation;
//!
//! - a pod sends only as itself. A packet from a pod's interface is dropped
//!   unless the host would route its source address back to that interface,
//!   which is true of the pod's own addresses and of no others. So a pod can
//!   neither pose as another pod nor send traffic that points back at a stranger.
//!
//! Traffic a pod starts towards the outside world is forwarded: IPv6 as it
//! is, IPv4 translated to the host's own address. Private and link-local
//! ranges are closed to pods, so a pod reaches the internet but not the
//! network its host sits in: other hosts' own services, the control plane's
//! database, a provider's metadata service. The operator can close more.

use std::io::Write;
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};

/// Where pods' IPv4 addresses come from; see the supervisor's network setup.
const POD_V4: &str = "100.64.0.0/10";
/// Ranges that are never the internet.
const PRIVATE_V4: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
];
const PRIVATE_V6: &[&str] = &[
    "::/128",
    "::1/128",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

/// Default maximum concurrent tracked outbound connections per pod (per address family).
pub const DEFAULT_MAX_CONNS_PER_POD: u32 = 4096;

/// What pods may not reach, beyond each other.
#[derive(Clone)]
pub struct Egress {
    /// Leave private ranges open. For development, where "the outside" is a private network.
    pub allow_private: bool,
    /// Allow outbound TCP port 25 (SMTP). Closed by default to protect the host's IPv4 reputation.
    pub allow_smtp: bool,
    /// Maximum concurrent tracked outbound connections per pod (0 disables the cap).
    pub max_conns_per_pod: u32,
    /// More ranges to close, IPv4 or IPv6, such as the hosts' own public network.
    pub deny: Vec<String>,
}

impl Default for Egress {
    fn default() -> Self {
        Self {
            allow_private: false,
            allow_smtp: false,
            max_conns_per_pod: DEFAULT_MAX_CONNS_PER_POD,
            deny: Vec::new(),
        }
    }
}

/// A range as the operator wrote it, if it is one: an address with an optional prefix length.
pub fn valid_range(range: &str) -> bool {
    let (address, prefix) = range.split_once('/').unwrap_or((range, ""));
    match address.parse::<std::net::IpAddr>() {
        Ok(ip) => prefix.is_empty() || prefix.parse::<u8>().is_ok_and(|p| p <= if ip.is_ipv4() { 32 } else { 128 }),
        Err(_) => false,
    }
}

/// The whole ruleset, replaced as one unit.
pub fn ruleset(egress: &Egress) -> String {
    let mut sets = String::new();
    let mut forward_guards = String::new();
    if egress.max_conns_per_pod > 0 {
        sets.push_str(
            r#"    set pod_ct_v4 {
        type ipv4_addr
        size 65536
        flags dynamic
    }
    set pod_ct_v6 {
        type ipv6_addr
        size 65536
        flags dynamic
    }
"#,
        );
        forward_guards.push_str(&format!(
            "        iifname \"fy*\" ct state new add @pod_ct_v4 {{ ip saddr ct count over {} }} drop\n",
            egress.max_conns_per_pod
        ));
        forward_guards.push_str(&format!(
            "        iifname \"fy*\" ct state new add @pod_ct_v6 {{ ip6 saddr ct count over {} }} drop\n",
            egress.max_conns_per_pod
        ));
    }
    if !egress.allow_smtp {
        forward_guards.push_str("        iifname \"fy*\" tcp dport 25 drop\n");
    }
    let mut closed = String::new();
    if !egress.allow_private {
        closed.push_str(&format!("        iifname \"fy*\" ip daddr {{ {} }} drop\n", PRIVATE_V4.join(", ")));
        closed.push_str(&format!("        iifname \"fy*\" ip6 daddr {{ {} }} drop\n", PRIVATE_V6.join(", ")));
    }
    // Emit operator `--pod-deny` ranges as individual rules so ranges that
    // overlap PRIVATE_V4/PRIVATE_V6 or each other never fail nft interval sets.
    for range in &egress.deny {
        if range.contains(':') {
            closed.push_str(&format!("        iifname \"fy*\" ip6 daddr {range} drop\n"));
        } else {
            closed.push_str(&format!("        iifname \"fy*\" ip daddr {range} drop\n"));
        }
    }
    format!(
        r#"table inet fyrtal
delete table inet fyrtal
table inet fyrtal {{
{sets}    chain prerouting {{
        type filter hook prerouting priority raw; policy accept;
        iifname "fy*" fib saddr . iif oif missing counter drop
    }}
    chain forward {{
        type filter hook forward priority 0; policy accept;
        ct state established,related accept
        oifname "fy*" drop
{forward_guards}{closed}    }}
    chain postrouting {{
        type nat hook postrouting priority 100; policy accept;
        ip saddr {POD_V4} oifname != "fy*" masquerade
    }}
    chain input {{
        type filter hook input priority 0; policy accept;
        iifname != "fy*" accept
        ct state established,related accept
        icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert }} limit rate 20/second accept
        drop
    }}
}}
"#
    )
}

/// Loads the ruleset. Safe to repeat: the table is deleted and rebuilt atomically.
pub fn install(egress: &Egress) -> Result<()> {
    if let Some(bad) = egress.deny.iter().find(|r| !valid_range(r)) {
        bail!("{bad:?} is not an address range");
    }
    let mut nft = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("running `nft` (is nftables installed?)")?;
    nft.stdin
        .take()
        .expect("piped")
        .write_all(ruleset(egress).as_bytes())?;
    let out = nft.wait_with_output()?;
    if !out.status.success() {
        bail!("nft refused the ruleset: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ruleset_closes_pods_and_blocks_host_services() {
        let r = ruleset(&Egress::default());
        assert!(r.contains(r#"oifname "fy*" drop"#));
        assert!(!r.contains("tcp dport 7443 accept"));
        // The table is declared before it is deleted, so the first load does not fail.
        assert!(r.find("table inet fyrtal\n").unwrap() < r.find("delete table inet fyrtal").unwrap());
    }

    #[test]
    fn pods_reach_the_internet_but_not_private_networks() {
        let r = ruleset(&Egress::default());
        assert!(r.contains(r#"ip saddr 100.64.0.0/10 oifname != "fy*" masquerade"#));
        assert!(r.contains("10.0.0.0/8") && r.contains("0.0.0.0/8") && r.contains("224.0.0.0/4"));
        assert!(r.contains("fc00::/7") && r.contains("::1/128") && r.contains("::ffff:0:0/96"));
        // Replies to what a pod started come back before the rule that closes pods.
        assert!(r.find("established,related accept").unwrap() < r.find(r#"oifname "fy*" drop"#).unwrap());
    }

    #[test]
    fn the_operator_can_close_more_or_open_private_ranges_for_development() {
        let open = ruleset(&Egress { allow_private: true, ..Default::default() });
        assert!(!open.contains("daddr"));
        let more = ruleset(&Egress { allow_private: false, deny: vec!["10.20.0.0/16".into(), "203.0.113.0/24".into(), "2001:db8::/32".into()], ..Default::default() });
        assert!(more.contains(r#"iifname "fy*" ip daddr 10.20.0.0/16 drop"#));
        assert!(more.contains(r#"iifname "fy*" ip daddr 203.0.113.0/24 drop"#));
        assert!(more.contains(r#"iifname "fy*" ip6 daddr 2001:db8::/32 drop"#));
        assert!(valid_range("203.0.113.0/24") && valid_range("2001:db8::/32") && valid_range("192.0.2.1"));
        for bad in ["", "example.com", "10.0.0.0/33", "10.0.0.0/8; drop", "::/129"] {
            assert!(!valid_range(bad), "{bad:?}");
        }
    }

    #[test]
    fn default_ruleset_caps_conntrack_and_blocks_smtp() {
        let r = ruleset(&Egress::default());
        assert!(r.contains("set pod_ct_v4"));
        assert!(r.contains("set pod_ct_v6"));
        assert!(r.contains("ip saddr ct count over 4096"));
        assert!(r.contains("ip6 saddr ct count over 4096"));
        assert!(r.contains(r#"iifname "fy*" tcp dport 25 drop"#));

        let relaxed = ruleset(&Egress { allow_smtp: true, max_conns_per_pod: 0, ..Default::default() });
        assert!(!relaxed.contains("pod_ct_v4"));
        assert!(!relaxed.contains("tcp dport 25"));
    }
}
