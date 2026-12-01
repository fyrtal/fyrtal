//! Requests the control plane makes to addresses its customers chose: alert
//! hooks, their organizations' sign-in providers.
//!
//! Such an address must not be a way into the network the control plane sits
//! in: its database, the hosts' own services, a provider's metadata service. So
//! it must be HTTPS, and every address its name resolves to must be on the
//! public internet. The request then goes to the address that was checked, not
//! to whatever the name resolves to a moment later, and redirects are not
//! followed.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// For development only: private addresses and plain HTTP are let through, so
/// stand-ins for Slack or a sign-in provider can run next to the control plane.
static ALLOW_PRIVATE: AtomicBool = AtomicBool::new(false);

pub fn allow_private_for_development() {
    ALLOW_PRIVATE.store(true, Ordering::Relaxed);
}

fn private_allowed() -> bool {
    ALLOW_PRIVATE.load(Ordering::Relaxed)
}

/// Whether an address is anything but the public internet.
pub fn private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast()
                || a == 0 || (a == 100 && (64..128).contains(&b)) || a >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return private(IpAddr::V4(v4));
            }
            let first = v6.segments()[0];
            v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
    }
}

/// The host and port of a URL, if it is one the control plane may be sent to.
pub fn check_url(url: &str) -> Result<(String, u16), String> {
    let parsed = reqwest::Url::parse(url).map_err(|_| format!("{url:?} is not a URL"))?;
    if private_allowed() && matches!(parsed.scheme(), "http" | "https") {
        let host = parsed.host_str().ok_or("the address has no host")?.trim_start_matches('[').trim_end_matches(']').to_string();
        return Ok((host, parsed.port_or_known_default().unwrap_or(80)));
    }
    if parsed.scheme() != "https" {
        return Err(format!("{url} must be an https:// address"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("put no user name or password in the address".into());
    }
    let host = parsed.host_str().ok_or("the address has no host")?.trim_start_matches('[').trim_end_matches(']').to_string();
    let inside = || Err(format!("{host} is in a private network; the address must lead to the internet"));
    if let Ok(ip) = host.parse::<IpAddr>() {
        if private(ip) {
            return inside();
        }
    }
    if host == "localhost" || host.ends_with(".localhost") || host.ends_with(".internal") || host.ends_with(".local") {
        return inside();
    }
    Ok((host, parsed.port_or_known_default().unwrap_or(443)))
}

/// A client that sends requests for `url` to an address checked just now.
pub async fn client_for(url: &str, timeout: Duration) -> Result<reqwest::Client, String> {
    let (host, port) = check_url(url)?;
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), port)).await.map_err(|e| format!("cannot find {host}: {e}"))?.collect();
    let addr = *addrs.first().ok_or_else(|| format!("{host} has no address"))?;
    if !private_allowed() && addrs.iter().any(|a| private(a.ip())) {
        return Err(format!("{host} leads into a private network"));
    }
    reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .resolve(&host, addr)
        .user_agent(concat!("fyrtal-control/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_internet_over_https() {
        assert_eq!(check_url("https://hooks.slack.com/services/T/B/x").unwrap(), ("hooks.slack.com".to_string(), 443));
        assert!(check_url("https://example.com:8443/in").is_ok());
        for bad in [
            "http://hooks.slack.com/x",
            "https://user:pw@example.com/",
            "https://127.0.0.1/",
            "https://10.1.2.3/",
            "https://169.254.169.254/latest/meta-data",
            "https://100.64.0.1/",
            "https://[::1]/",
            "https://[fd00::1]/",
            "https://[::ffff:192.168.1.1]/",
            "https://localhost/",
            "https://db.fyrtal.internal/",
            "not a url",
        ] {
            assert!(check_url(bad).is_err(), "{bad}");
        }
    }
}
