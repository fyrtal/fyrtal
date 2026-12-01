//! Pod networking: one network namespace and one veth pair per pod.
//!
//! The pod gets a real, routed IPv6 address. Nothing is encapsulated or translated:
//! the host routes the address to the pod's end of the veth pair, and the pod's
//! default route points back at the host's end.
//!
//! Much of the internet still has no IPv6, so the pod also gets an IPv4 address
//! for connections it starts: a private one, unique on its host, which the host
//! translates to its own on the way out. Nothing reaches a pod over IPv4.
//!
//! ```text
//!   host namespace                    pod namespace
//!   ┌──────────────────┐              ┌──────────────────┐
//!   │ fy<hash>         │── veth ──────│ eth0             │
//!   │ fe80::1          │              │ <pod address>/128│
//!   │ route <pod>/128 ─┘              │ default via fe80::1
//!   └──────────────────┘              └──────────────────┘
//! ```
//!
//! On Linux, setup and teardown use direct `NETLINK_ROUTE` syscalls
//! ([`crate::netlink`]) instead of shelling out to `ip`. The command lists
//! remain as pure reference helpers and tests.

use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::{bail, Context, Result};
use fyrtal_spec::hash::fnv1a;
use tokio::process::Command;

/// Default per-pod ingress and egress bandwidth limit in Mbit/s.
pub const DEFAULT_NET_RATE_MBIT: u32 = 250;

/// Link-local address of the host's end of every pod link; the pod's gateway.
pub const GATEWAY: &str = "fe80::1";
/// The host's end of every pod link over IPv4, and the range pods' addresses
/// come from: the one reserved for exactly this, translation at a provider.
pub const GATEWAY_V4: &str = "100.64.0.1";
const V4_BASE: u32 = 0x6440_0000; // 100.64.0.0
const V4_HOST_BITS: u32 = 22;

/// The IPv4 address to try for a pod, `attempt` further on each time it turns
/// out to be taken. It follows from the pod's own address, so a pod keeps it
/// across restarts.
pub fn v4_candidate(address: &Ipv6Addr, attempt: u32) -> Ipv4Addr {
    let low = u128::from(*address) as u32;
    let space = (1u32 << V4_HOST_BITS) - 2;
    // Never the network's own address or the gateway.
    Ipv4Addr::from(V4_BASE + 2 + (low.wrapping_add(attempt)) % space)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetNames {
    /// Network namespace name; also used as the container name.
    pub netns: String,
    /// Host-side interface. Interface names are limited to 15 characters, so it is a hash.
    pub host_if: String,
}

impl NetNames {
    pub fn netns_path(&self) -> String {
        format!("/run/netns/{}", self.netns)
    }
}

pub fn names(pod_id: &str) -> NetNames {
    NetNames {
        netns: format!("fy-{pod_id}"),
        host_if: format!("fy{:010x}", fnv1a(pod_id.as_bytes()) & 0xff_ffff_ffff),
    }
}

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

/// `ip` invocations that build the pod's network, in order.
///
/// `service` is the address on the host's end of the link where the supervisor
/// listens. It lives on the pod's own interface, so it disappears with it.
pub fn setup_commands(n: &NetNames, address: &Ipv6Addr, service: Option<&Ipv6Addr>, v4: Option<&Ipv4Addr>) -> Vec<Vec<String>> {
    let ns = n.netns.as_str();
    let host_if = n.host_if.as_str();
    let pod_addr = format!("{address}/128");
    let gateway_addr = format!("{GATEWAY}/64");
    let mut cmds = vec![
        argv(&["netns", "add", ns]),
        argv(&["link", "add", host_if, "type", "veth", "peer", "name", "eth0", "netns", ns]),
        argv(&["-n", ns, "link", "set", "lo", "up"]),
        argv(&["-n", ns, "-6", "addr", "add", &pod_addr, "dev", "eth0", "nodad"]),
        argv(&["-n", ns, "link", "set", "eth0", "up"]),
        argv(&["-6", "addr", "add", &gateway_addr, "dev", host_if, "nodad"]),
        argv(&["link", "set", host_if, "up"]),
        argv(&["-6", "route", "replace", &pod_addr, "dev", host_if]),
        argv(&["-n", ns, "-6", "route", "add", "default", "via", GATEWAY, "dev", "eth0"]),
    ];
    if let Some(v4) = v4 {
        let pod_v4 = format!("{v4}/32");
        cmds.extend([
            argv(&["-n", ns, "-4", "addr", "add", &pod_v4, "dev", "eth0"]),
            argv(&["-n", ns, "-4", "route", "add", GATEWAY_V4, "dev", "eth0", "scope", "link"]),
            argv(&["-n", ns, "-4", "route", "add", "default", "via", GATEWAY_V4, "dev", "eth0"]),
            argv(&["-4", "addr", "add", &format!("{GATEWAY_V4}/32"), "dev", host_if]),
            argv(&["-4", "route", "add", &pod_v4, "dev", host_if]),
        ]);
    }
    if let Some(service) = service {
        cmds.push(argv(&["-6", "addr", "add", &format!("{service}/128"), "dev", host_if, "nodad"]));
    }
    cmds
}

/// `ip` invocations that remove the pod's network. Deleting the namespace removes
/// `eth0`, which removes its peer and the route through it; the explicit link
/// deletion only matters when a previous run died half-way.
pub fn teardown_commands(n: &NetNames) -> Vec<Vec<String>> {
    vec![
        argv(&["netns", "del", &n.netns]),
        argv(&["link", "del", &n.host_if]),
    ]
}

#[cfg(not(target_os = "linux"))]
async fn ip(args: &[String]) -> Result<()> {
    let out = Command::new("ip")
        .args(args)
        .output()
        .await
        .context("running `ip` (is iproute2 installed?)")?;
    if !out.status.success() {
        bail!(
            "ip {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// `tc` invocations that cap pod egress (on `eth0` in the pod netns) and ingress
/// (on the host's end of the veth pair) with a token bucket filter.
pub fn shaping_commands(n: &NetNames, rate_mbit: u32) -> Vec<Vec<String>> {
    if rate_mbit == 0 {
        return Vec::new();
    }
    let rate = format!("{rate_mbit}mbit");
    // ~16ms of wire speed at 250 Mbit/s (500 KiB), clamped for small and large rates.
    let burst = format!("{}kb", (rate_mbit.saturating_mul(2)).clamp(32, 512));
    vec![
        argv(&["qdisc", "replace", "dev", &n.host_if, "root", "tbf", "rate", &rate, "burst", &burst, "latency", "50ms"]),
        argv(&["-n", &n.netns, "qdisc", "replace", "dev", "eth0", "root", "tbf", "rate", &rate, "burst", &burst, "latency", "50ms"]),
    ]
}

async fn tc(args: &[String]) -> Result<()> {
    let out = Command::new("tc")
        .args(args)
        .output()
        .await
        .context("running `tc` (is iproute2 installed?)")?;
    if !out.status.success() {
        bail!(
            "tc {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

pub async fn setup(n: &NetNames, address: &Ipv6Addr, service: Option<&Ipv6Addr>, net_rate_mbit: u32) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let names = n.clone();
        let addr = *address;
        let svc = service.copied();
        tokio::task::spawn_blocking(move || crate::netlink::linux::setup(&names, &addr, svc.as_ref()))
            .await
            .context("joining netlink setup thread")??;
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Non-Linux fallback (unit/dev builds only; pods run on Linux).
        teardown(n).await;
        for cmd in setup_commands(n, address, service, None) {
            ip(&cmd).await?;
        }
        let host_if = n.host_if.as_str();
        let ns = n.netns.as_str();
        let mut claimed = None;
        for attempt in 0..32 {
            let candidate = v4_candidate(address, attempt);
            let pod_v4 = format!("{candidate}/32");
            if ip(&argv(&["-4", "route", "add", &pod_v4, "dev", host_if])).await.is_ok() {
                claimed = Some(candidate);
                break;
            }
        }
        match claimed {
            Some(v4) => {
                let pod_v4 = format!("{v4}/32");
                for cmd in [
                    argv(&["-n", ns, "-4", "addr", "add", &pod_v4, "dev", "eth0"]),
                    argv(&["-n", ns, "-4", "route", "add", GATEWAY_V4, "dev", "eth0", "scope", "link"]),
                    argv(&["-n", ns, "-4", "route", "add", "default", "via", GATEWAY_V4, "dev", "eth0"]),
                    argv(&["-4", "addr", "add", &format!("{GATEWAY_V4}/32"), "dev", host_if]),
                ] {
                    ip(&cmd).await?;
                }
            }
            None => {
                eprintln!("fyrtal-supervisor: no IPv4 address is free for the pod; it will reach the outside over IPv6 only");
            }
        }
    }
    // Best-effort traffic shaping: minimal dev containers may lack `tc` or `sch_tbf`.
    for cmd in shaping_commands(n, net_rate_mbit) {
        if let Err(e) = tc(&cmd).await {
            eprintln!("fyrtal-supervisor: bandwidth limit skipped: {e:#}");
            break;
        }
    }
    Ok(())
}

/// Best effort: every step is attempted, and "does not exist" is not an error.
pub async fn teardown(n: &NetNames) {
    #[cfg(target_os = "linux")]
    {
        let names = n.clone();
        let _ = tokio::task::spawn_blocking(move || crate::netlink::linux::teardown(&names)).await;
    }
    #[cfg(not(target_os = "linux"))]
    {
        for cmd in teardown_commands(n) {
            let _ = ip(&cmd).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_fit_kernel_limits_and_are_stable() {
        let longest = "x".repeat(40);
        for id in ["a", "api-1", longest.as_str()] {
            let n = names(id);
            assert!(n.host_if.len() <= 15, "{} is too long", n.host_if);
            assert_eq!(n, names(id));
        }
        // Pinned value: changing the hash would orphan interfaces of running pods.
        assert_eq!(names("api-1").host_if, "fya4d2d93f9d");
        assert_ne!(names("api-1").host_if, names("api-2").host_if);
    }

    #[test]
    fn setup_routes_the_address_both_ways() {
        let n = names("api-1");
        let service = "fd00:f::11".parse().unwrap();
        let cmds: Vec<String> = setup_commands(&n, &"fd00:f::10".parse().unwrap(), Some(&service), None)
            .into_iter()
            .map(|c| c.join(" "))
            .collect();
        assert_eq!(cmds.first().unwrap(), "netns add fy-api-1");
        assert!(cmds.contains(&format!("-6 route replace fd00:f::10/128 dev {}", n.host_if)));
        assert!(cmds.contains(&"-n fy-api-1 -6 route add default via fe80::1 dev eth0".to_string()));
        assert!(cmds.contains(&"-n fy-api-1 -6 addr add fd00:f::10/128 dev eth0 nodad".to_string()));
        assert_eq!(cmds.last().unwrap(), &format!("-6 addr add fd00:f::11/128 dev {} nodad", n.host_if));
        assert_eq!(setup_commands(&n, &"fd00:f::10".parse().unwrap(), None, None).len(), cmds.len() - 1);
    }

    #[test]
    fn a_pod_gets_an_ipv4_address_for_the_way_out() {
        let n = names("api-1");
        let address: Ipv6Addr = "fd00:f::10".parse().unwrap();
        let v4 = v4_candidate(&address, 0);
        assert_eq!(v4, v4_candidate(&address, 0), "the same pod, the same address");
        assert_ne!(v4, v4_candidate(&address, 1), "a taken address is followed by another");
        for low in [0u128, 1, 0x3f_ffff, 0xffff_ffff, u128::MAX] {
            let got = u32::from(v4_candidate(&Ipv6Addr::from(low), 0));
            assert!((V4_BASE + 2..V4_BASE + (1 << V4_HOST_BITS)).contains(&got), "{low:x} gave an address outside the range");
        }
        let cmds: Vec<String> = setup_commands(&n, &address, None, Some(&v4)).into_iter().map(|c| c.join(" ")).collect();
        assert!(cmds.contains(&format!("-n fy-api-1 -4 addr add {v4}/32 dev eth0")));
        assert!(cmds.contains(&"-n fy-api-1 -4 route add default via 100.64.0.1 dev eth0".to_string()));
        assert!(cmds.contains(&format!("-4 route add {v4}/32 dev {}", n.host_if)));
    }

    #[test]
    fn shaping_commands_cover_both_directions() {
        let n = names("api-1");
        assert!(shaping_commands(&n, 0).is_empty());
        let cmds: Vec<String> = shaping_commands(&n, 250).into_iter().map(|c| c.join(" ")).collect();
        assert_eq!(cmds.len(), 2);
        assert_eq!(cmds[0], format!("qdisc replace dev {} root tbf rate 250mbit burst 500kb latency 50ms", n.host_if));
        assert_eq!(cmds[1], "-n fy-api-1 qdisc replace dev eth0 root tbf rate 250mbit burst 500kb latency 50ms");
    }
}
