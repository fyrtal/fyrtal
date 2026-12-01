#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

//! Direct Linux `NETLINK_ROUTE` networking for pods.
//!
//! Replaces ~16 sequential `ip` subprocess invocations per pod start with
//! direct `unshare(CLONE_NEWNET)`, bind-mount, and `AF_NETLINK` syscalls.
//! Message encoders are pure functions so packet layout is unit-tested on
//! every platform.

use std::net::IpAddr;

const NLMSG_HDRLEN: usize = 16;
const RTA_HDRLEN: usize = 4;

const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_REPLACE: u16 = 0x0100;
const NLM_F_EXCL: u16 = 0x0200;
const NLM_F_CREATE: u16 = 0x0400;

const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_NEWADDR: u16 = 20;
const RTM_NEWROUTE: u16 = 24;

const AF_UNSPEC: u8 = 0;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

const IFF_UP: u32 = 1 << 0;

const IFLA_IFNAME: u16 = 3;
const IFLA_LINKINFO: u16 = 18;
const IFLA_NET_NS_FD: u16 = 28;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const VETH_INFO_PEER: u16 = 1;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_FLAGS: u16 = 8;
const IFA_F_NODAD: u32 = 0x02;

const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;

const RT_TABLE_MAIN: u8 = 254;
const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RTN_UNICAST: u8 = 1;

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// Builder for a single aligned netlink message.
pub struct Msg {
    buf: Vec<u8>,
}

impl Msg {
    fn new(msg_type: u16, flags: u16, seq: u32) -> Self {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_len patched in finish()
        buf.extend_from_slice(&msg_type.to_ne_bytes());
        buf.extend_from_slice(&flags.to_ne_bytes());
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid
        Self { buf }
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    fn push_attr(&mut self, attr_type: u16, payload: &[u8]) {
        let len = (RTA_HDRLEN + payload.len()) as u16;
        self.buf.extend_from_slice(&len.to_ne_bytes());
        self.buf.extend_from_slice(&attr_type.to_ne_bytes());
        self.buf.extend_from_slice(payload);
        let pad = align4(payload.len()) - payload.len();
        self.buf.resize(self.buf.len() + pad, 0);
    }

    fn push_attr_str(&mut self, attr_type: u16, s: &str) {
        let mut bytes = Vec::with_capacity(s.len() + 1);
        bytes.extend_from_slice(s.as_bytes());
        bytes.push(0);
        self.push_attr(attr_type, &bytes);
    }

    fn push_attr_u32(&mut self, attr_type: u16, v: u32) {
        self.push_attr(attr_type, &v.to_ne_bytes());
    }

    fn push_nested(&mut self, attr_type: u16, build: impl FnOnce(&mut Self)) {
        let start = self.buf.len();
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        self.buf.extend_from_slice(&attr_type.to_ne_bytes());
        build(self);
        let len = (self.buf.len() - start) as u16;
        self.buf[start..start + 2].copy_from_slice(&len.to_ne_bytes());
        let pad = align4(self.buf.len()) - self.buf.len();
        self.buf.resize(self.buf.len() + pad, 0);
    }

    fn push_ifinfomsg(&mut self, index: i32, flags: u32, change: u32) {
        self.buf.push(AF_UNSPEC); // ifi_family
        self.buf.push(0); // __ifi_pad
        self.buf.extend_from_slice(&0u16.to_ne_bytes()); // ifi_type
        self.buf.extend_from_slice(&index.to_ne_bytes());
        self.buf.extend_from_slice(&flags.to_ne_bytes());
        self.buf.extend_from_slice(&change.to_ne_bytes());
    }

    fn finish(mut self) -> Vec<u8> {
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf
    }
}

/// `ip link add <host_if> type veth peer name <peer_if> netns <peer_ns_fd>`
pub fn msg_create_veth(seq: u32, host_if: &str, peer_if: &str, peer_ns_fd: i32) -> Vec<u8> {
    let mut m = Msg::new(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, seq);
    m.push_ifinfomsg(0, 0, 0);
    m.push_attr_str(IFLA_IFNAME, host_if);
    m.push_nested(IFLA_LINKINFO, |m| {
        m.push_attr_str(IFLA_INFO_KIND, "veth");
        m.push_nested(IFLA_INFO_DATA, |m| {
            m.push_nested(VETH_INFO_PEER, |m| {
                m.push_ifinfomsg(0, 0, 0);
                m.push_attr_str(IFLA_IFNAME, peer_if);
                m.push_attr_u32(IFLA_NET_NS_FD, peer_ns_fd as u32);
            });
        });
    });
    m.finish()
}

/// `ip link set dev <index> up`
pub fn msg_link_up(seq: u32, ifindex: u32) -> Vec<u8> {
    let mut m = Msg::new(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    m.push_ifinfomsg(ifindex as i32, IFF_UP, IFF_UP);
    m.finish()
}

/// `ip link del <ifname>`
pub fn msg_delete_link(seq: u32, ifname: &str) -> Vec<u8> {
    let mut m = Msg::new(RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    m.push_ifinfomsg(0, 0, 0);
    m.push_attr_str(IFLA_IFNAME, ifname);
    m.finish()
}

/// `ip addr add <addr>/<prefix> dev <ifindex> [nodad]`
pub fn msg_add_addr(seq: u32, ifindex: u32, addr: IpAddr, prefix_len: u8, nodad: bool) -> Vec<u8> {
    let mut m = Msg::new(RTM_NEWADDR, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE, seq);
    let family = match addr {
        IpAddr::V4(_) => AF_INET,
        IpAddr::V6(_) => AF_INET6,
    };
    let flags_u8 = if nodad { IFA_F_NODAD as u8 } else { 0 };
    m.push_bytes(&[family, prefix_len, flags_u8, 0]);
    m.push_bytes(&ifindex.to_ne_bytes());
    match addr {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            m.push_attr(IFA_LOCAL, &octets);
            m.push_attr(IFA_ADDRESS, &octets);
        }
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            m.push_attr(IFA_LOCAL, &octets);
            m.push_attr(IFA_ADDRESS, &octets);
        }
    }
    if nodad {
        m.push_attr_u32(IFA_FLAGS, IFA_F_NODAD);
    }
    m.finish()
}

/// `ip route (add|replace) <dst>/<prefix> [via <gw>] dev <ifindex> [scope link]`
#[allow(clippy::too_many_arguments)]
pub fn msg_add_route(
    seq: u32,
    family_v6: bool,
    dst: Option<(IpAddr, u8)>,
    gateway: Option<IpAddr>,
    oif: u32,
    link_scope: bool,
    replace: bool,
) -> Vec<u8> {
    let extra = if replace { NLM_F_CREATE | NLM_F_REPLACE } else { NLM_F_CREATE | NLM_F_EXCL };
    let mut m = Msg::new(RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | extra, seq);
    let family = if family_v6 { AF_INET6 } else { AF_INET };
    let dst_len = dst.map_or(0, |(_, p)| p);
    let scope = if link_scope { RT_SCOPE_LINK } else { RT_SCOPE_UNIVERSE };
    m.push_bytes(&[family, dst_len, 0, 0, RT_TABLE_MAIN, RTPROT_BOOT, scope, RTN_UNICAST]);
    m.push_bytes(&0u32.to_ne_bytes()); // rtm_flags
    if let Some((ip, _)) = dst {
        match ip {
            IpAddr::V4(v4) => m.push_attr(RTA_DST, &v4.octets()),
            IpAddr::V6(v6) => m.push_attr(RTA_DST, &v6.octets()),
        }
    }
    if let Some(gw) = gateway {
        match gw {
            IpAddr::V4(v4) => m.push_attr(RTA_GATEWAY, &v4.octets()),
            IpAddr::V6(v6) => m.push_attr(RTA_GATEWAY, &v6.octets()),
        }
    }
    m.push_attr_u32(RTA_OIF, oif);
    m.finish()
}

/// Parses an `NLMSG_ERROR` reply buffer and returns the kernel errno (0 = ACK).
pub fn parse_ack(reply: &[u8]) -> Option<i32> {
    if reply.len() < NLMSG_HDRLEN + 4 {
        return None;
    }
    let msg_type = u16::from_ne_bytes([reply[4], reply[5]]);
    if msg_type != NLMSG_ERROR {
        return None;
    }
    let err = i32::from_ne_bytes([reply[16], reply[17], reply[18], reply[19]]);
    Some(-err)
}

#[cfg(target_os = "linux")]
pub mod linux {
    use super::*;
    use std::ffi::CString;
    use std::fs::{self, File};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::path::Path;

    use anyhow::{anyhow, bail, Context, Result};

    use crate::net::{v4_candidate, NetNames, GATEWAY, GATEWAY_V4};

    struct NlSocket {
        fd: OwnedFd,
        seq: u32,
    }

    impl NlSocket {
        fn open() -> Result<Self> {
            // SAFETY: opening a NETLINK_ROUTE socket with CLOEXEC.
            let raw = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                    libc::NETLINK_ROUTE,
                )
            };
            if raw < 0 {
                return Err(std::io::Error::last_os_error()).context("opening NETLINK_ROUTE socket");
            }
            // SAFETY: valid owned fd returned by socket(2).
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            sa.nl_family = libc::AF_NETLINK as u16;
            // SAFETY: binding netlink socket to kernel-assigned pid.
            let rc = unsafe {
                libc::bind(
                    fd.as_raw_fd(),
                    (&sa as *const libc::sockaddr_nl).cast(),
                    std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                return Err(std::io::Error::last_os_error()).context("binding NETLINK_ROUTE socket");
            }
            Ok(Self { fd, seq: 1 })
        }

        fn next_seq(&mut self) -> u32 {
            let s = self.seq;
            self.seq = self.seq.wrapping_add(1);
            s
        }

        fn send_ack(&self, msg: &[u8]) -> Result<()> {
            let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            sa.nl_family = libc::AF_NETLINK as u16;
            // SAFETY: valid buffer and sockaddr_nl.
            let sent = unsafe {
                libc::sendto(
                    self.fd.as_raw_fd(),
                    msg.as_ptr().cast(),
                    msg.len(),
                    0,
                    (&sa as *const libc::sockaddr_nl).cast(),
                    std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if sent < 0 {
                return Err(std::io::Error::last_os_error()).context("sending netlink message");
            }
            let mut buf = [0u8; 4096];
            // SAFETY: reading ACK into valid stack buffer.
            let n = unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                return Err(std::io::Error::last_os_error()).context("receiving netlink ACK");
            }
            match parse_ack(&buf[..n as usize]) {
                Some(0) => Ok(()),
                Some(errno) => Err(std::io::Error::from_raw_os_error(errno).into()),
                None => bail!("unexpected netlink reply"),
            }
        }
    }

    fn if_index(name: &str) -> Result<u32> {
        let c = CString::new(name)?;
        // SAFETY: valid NUL-terminated interface name.
        let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
        if idx == 0 {
            bail!("interface {name:?} not found");
        }
        Ok(idx)
    }

    /// Creates a named persistent network namespace at `/run/netns/<name>`.
    pub fn netns_add(name: &str) -> Result<()> {
        let dir = Path::new("/run/netns");
        fs::create_dir_all(dir).context("creating /run/netns")?;
        let target = dir.join(name);
        File::create(&target).with_context(|| format!("creating {}", target.display()))?;
        let target_c = CString::new(target.to_string_lossy().as_bytes())?;
        let src_c = CString::new("/proc/thread-self/ns/net")?;

        std::thread::spawn(move || -> Result<()> {
            // SAFETY: unshare(CLONE_NEWNET) isolates only this short-lived thread.
            if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
                return Err(std::io::Error::last_os_error()).context("unshare(CLONE_NEWNET)");
            }
            // SAFETY: valid C strings for MS_BIND mount.
            let rc = unsafe {
                libc::mount(
                    src_c.as_ptr(),
                    target_c.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND,
                    std::ptr::null(),
                )
            };
            if rc != 0 {
                return Err(std::io::Error::last_os_error()).context("bind-mounting netns");
            }
            Ok(())
        })
        .join()
        .map_err(|_| anyhow!("netns creation thread panicked"))?
    }

    /// Removes a named network namespace at `/run/netns/<name>` best-effort.
    pub fn netns_del(name: &str) {
        let target = Path::new("/run/netns").join(name);
        if let Ok(c) = CString::new(target.to_string_lossy().as_bytes()) {
            // SAFETY: valid C string for umount2.
            unsafe { libc::umount2(c.as_ptr(), libc::MNT_DETACH) };
        }
        let _ = fs::remove_file(&target);
    }

    /// Tears down the pod's network namespace and host veth interface directly via syscalls.
    pub fn teardown(n: &NetNames) {
        netns_del(&n.netns);
        if let Ok(mut nl) = NlSocket::open() {
            let seq = nl.next_seq();
            let _ = nl.send_ack(&msg_delete_link(seq, &n.host_if));
        }
    }

    /// Sets up the pod's netns, veth pair, IPv6 routes, and atomic CGNAT IPv4 egress via netlink.
    pub fn setup(n: &NetNames, address: &Ipv6Addr, service: Option<&Ipv6Addr>) -> Result<()> {
        teardown(n);
        netns_add(&n.netns)?;

        let ns_file = File::open(n.netns_path())
            .with_context(|| format!("opening {}", n.netns_path()))?;
        let mut host_nl = NlSocket::open()?;

        // 1. Create veth pair: host_if on host, eth0 inside pod netns.
        let seq = host_nl.next_seq();
        host_nl
            .send_ack(&msg_create_veth(seq, &n.host_if, "eth0", ns_file.as_raw_fd()))
            .context("creating veth pair via netlink")?;

        let host_idx = if_index(&n.host_if)?;
        let gw6: Ipv6Addr = GATEWAY.parse().expect("valid IPv6 link-local gateway");
        let gw4: Ipv4Addr = GATEWAY_V4.parse().expect("valid IPv4 gateway");

        // 2. Host side: fe80::1/64, UP, route <pod>/128 dev host_if, optional service_address/128.
        let seq = host_nl.next_seq();
        host_nl
            .send_ack(&msg_add_addr(seq, host_idx, IpAddr::V6(gw6), 64, true))
            .context("adding gateway IPv6 address")?;
        let seq = host_nl.next_seq();
        host_nl
            .send_ack(&msg_link_up(seq, host_idx))
            .context("bringing host veth up")?;
        let seq = host_nl.next_seq();
        host_nl
            .send_ack(&msg_add_route(seq, true, Some((IpAddr::V6(*address), 128)), None, host_idx, false, true))
            .context("adding host route to pod IPv6")?;
        if let Some(svc) = service {
            let seq = host_nl.next_seq();
            host_nl
                .send_ack(&msg_add_addr(seq, host_idx, IpAddr::V6(*svc), 128, true))
                .context("adding service IPv6 address")?;
        }

        // 3. Atomically claim a free CGNAT IPv4 /32 via NLM_F_CREATE | NLM_F_EXCL.
        let mut claimed_v4 = None;
        for attempt in 0..32 {
            let candidate = v4_candidate(address, attempt);
            let seq = host_nl.next_seq();
            if host_nl
                .send_ack(&msg_add_route(seq, false, Some((IpAddr::V4(candidate), 32)), None, host_idx, false, false))
                .is_ok()
            {
                let seq = host_nl.next_seq();
                host_nl
                    .send_ack(&msg_add_addr(seq, host_idx, IpAddr::V4(gw4), 32, false))
                    .context("adding host IPv4 gateway address")?;
                claimed_v4 = Some(candidate);
                break;
            }
        }
        if claimed_v4.is_none() {
            eprintln!("fyrtal-supervisor: no IPv4 address is free for the pod; it will reach the outside over IPv6 only");
        }

        // 4. Pod netns side: lo UP, eth0 IPv6 + UP + default via fe80::1, optional IPv4 + default via 100.64.0.1.
        let pod_addr = *address;
        let ns_path = n.netns_path();
        std::thread::spawn(move || -> Result<()> {
            let f = File::open(&ns_path)?;
            // SAFETY: entering pod netns affects only this short-lived thread.
            if unsafe { libc::setns(f.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                return Err(std::io::Error::last_os_error()).context("setns(CLONE_NEWNET)");
            }
            let mut nl = NlSocket::open()?;
            let lo_idx = if_index("lo")?;
            let eth0_idx = if_index("eth0")?;

            let seq = nl.next_seq();
            nl.send_ack(&msg_link_up(seq, lo_idx)).context("bringing lo up")?;
            let seq = nl.next_seq();
            nl.send_ack(&msg_add_addr(seq, eth0_idx, IpAddr::V6(pod_addr), 128, true))
                .context("adding pod IPv6 address")?;
            let seq = nl.next_seq();
            nl.send_ack(&msg_link_up(seq, eth0_idx)).context("bringing eth0 up")?;
            let seq = nl.next_seq();
            nl.send_ack(&msg_add_route(seq, true, None, Some(IpAddr::V6(gw6)), eth0_idx, false, false))
                .context("adding pod default IPv6 route")?;

            if let Some(v4) = claimed_v4 {
                let seq = nl.next_seq();
                nl.send_ack(&msg_add_addr(seq, eth0_idx, IpAddr::V4(v4), 32, false))
                    .context("adding pod IPv4 address")?;
                let seq = nl.next_seq();
                nl.send_ack(&msg_add_route(seq, false, Some((IpAddr::V4(gw4), 32)), None, eth0_idx, true, false))
                    .context("adding pod IPv4 gateway link route")?;
                let seq = nl.next_seq();
                nl.send_ack(&msg_add_route(seq, false, None, Some(IpAddr::V4(gw4)), eth0_idx, false, false))
                    .context("adding pod default IPv4 route")?;
            }
            Ok(())
        })
        .join()
        .map_err(|_| anyhow!("pod netns configuration thread panicked"))??;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn encodes_aligned_netlink_messages_with_expected_headers_and_flags() {
        let veth = msg_create_veth(1, "fy0123456789", "eth0", 7);
        assert_eq!(u32::from_ne_bytes(veth[0..4].try_into().unwrap()) as usize, veth.len());
        assert_eq!(u16::from_ne_bytes([veth[4], veth[5]]), RTM_NEWLINK);
        assert_eq!(veth.len() % 4, 0);

        let del = msg_delete_link(2, "fy0123456789");
        assert_eq!(u16::from_ne_bytes([del[4], del[5]]), RTM_DELLINK);
        assert_eq!(del.len() % 4, 0);

        let up = msg_link_up(2, 42);
        assert_eq!(up.len(), 32);
        assert_eq!(u16::from_ne_bytes([up[4], up[5]]), RTM_NEWLINK);

        let addr = msg_add_addr(3, 42, IpAddr::V6("fd00:f::10".parse().unwrap()), 128, true);
        assert_eq!(u16::from_ne_bytes([addr[4], addr[5]]), RTM_NEWADDR);
        assert_eq!(addr[16], AF_INET6);
        assert_eq!(addr[17], 128);
        assert_eq!(addr[18], IFA_F_NODAD as u8);

        let excl_route = msg_add_route(4, false, Some((IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)), 32)), None, 42, false, false);
        let flags = u16::from_ne_bytes([excl_route[6], excl_route[7]]);
        assert_ne!(flags & NLM_F_EXCL, 0, "IPv4 claim must be atomic with NLM_F_EXCL");
        assert_eq!(flags & NLM_F_REPLACE, 0);

        let repl_route = msg_add_route(5, true, Some((IpAddr::V6("fd00:f::10".parse().unwrap()), 128)), None, 42, false, true);
        let flags = u16::from_ne_bytes([repl_route[6], repl_route[7]]);
        assert_ne!(flags & NLM_F_REPLACE, 0);
    }

    #[test]
    fn parses_netlink_ack_and_errno() {
        let mut ok = vec![0u8; 20];
        ok[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        ok[16..20].copy_from_slice(&0i32.to_ne_bytes());
        assert_eq!(parse_ack(&ok), Some(0));

        let mut exists = vec![0u8; 20];
        exists[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        exists[16..20].copy_from_slice(&(-17i32).to_ne_bytes()); // -EEXIST
        assert_eq!(parse_ack(&exists), Some(17));
    }
}
