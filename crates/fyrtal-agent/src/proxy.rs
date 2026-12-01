//! One connection from a person's machine to a port of a pod, `fyrtal proxy`.
//!
//! The control plane asks for it on behalf of the person. The agent connects
//! back to the control plane, switches that connection to raw bytes, opens a
//! connection to the pod's port from the host, and copies between the two
//! until either side is done. The host reaches a pod's address the way the
//! pod's supervisor does; nothing new listens anywhere.

use std::net::{Ipv6Addr, SocketAddr};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

const PROTOCOL: &str = "fyrtal-proxy";
const CONNECT_PATIENCE: Duration = Duration::from_secs(10);

/// Where to connect for a request: the pod's own address, which the agent knows
/// from what it runs, and the port asked for.
pub fn target(request: &Value, address_of: impl Fn(&str) -> Option<Ipv6Addr>) -> Option<(String, SocketAddr)> {
    let id = request["proxy"].as_str()?;
    let pod = request["pod"].as_str()?;
    let port = u16::try_from(request["port"].as_u64()?).ok().filter(|p| *p > 0)?;
    // Both come from the control plane; they still must not be able to mean anything else in a URL.
    let plain = |s: &str| !s.is_empty() && s.len() <= 80 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !plain(id) || !plain(pod) {
        return None;
    }
    Some((id.to_string(), SocketAddr::new(address_of(pod)?.into(), port)))
}

/// Serves one connection from the control plane's request to its end.
pub async fn run(client: reqwest::Client, control_url: String, id: String, to: SocketAddr) {
    // The pod first: if it does not answer, the person is told so by the control
    // plane's wait running out, and no connection is switched for nothing.
    let pod = match tokio::time::timeout(CONNECT_PATIENCE, TcpStream::connect(to)).await {
        Ok(Ok(pod)) => pod,
        _ => {
            eprintln!("fyrtal-agent: proxy {id}: nothing answers on {to}");
            return;
        }
    };
    let _ = pod.set_nodelay(true);
    let asked = client
        .get(format!("{}/v1/agent/proxies/{id}", control_url.trim_end_matches('/')))
        .header(reqwest::header::CONNECTION, "upgrade")
        .header(reqwest::header::UPGRADE, PROTOCOL)
        .send();
    let response = match tokio::time::timeout(CONNECT_PATIENCE, asked).await {
        Ok(Ok(r)) if r.status() == reqwest::StatusCode::SWITCHING_PROTOCOLS => r,
        _ => return, // the person gave up, or the control plane is away
    };
    let Ok(control) = response.upgrade().await else {
        return;
    };
    pump(control, pod).await;
}

/// Copies both ways until both directions have ended. One side finishing its
/// writing is passed on as such, so a protocol that half-closes works.
async fn pump<A, B>(a: A, b: B)
where
    A: AsyncRead + AsyncWrite + Send + 'static,
    B: AsyncRead + AsyncWrite + Send + 'static,
{
    let (ar, aw) = tokio::io::split(a);
    let (br, bw) = tokio::io::split(b);
    let one = tokio::spawn(copy(ar, bw));
    let two = tokio::spawn(copy(br, aw));
    let _ = tokio::join!(one, two);
}

async fn copy<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(mut from: R, mut to: W) {
    let mut buffer = vec![0u8; 32 * 1024];
    loop {
        match from.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if to.write_all(&buffer[..n]).await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = to.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_request_names_a_pod_this_host_runs_and_a_port() {
        let address = "fd00::7".parse::<Ipv6Addr>().unwrap();
        let known = |pod: &str| (pod == "main-1a2b").then_some(address);
        let request = json!({ "proxy": "5f0c6d2e-0000-4000-8000-000000000001", "pod": "main-1a2b", "port": 5432 });
        assert_eq!(target(&request, known).unwrap().1, SocketAddr::new(address.into(), 5432));
        assert!(target(&json!({ "proxy": "x", "pod": "other-pod", "port": 5432 }), known).is_none(), "not a pod of this host");
        assert!(target(&json!({ "proxy": "x", "pod": "main-1a2b", "port": 0 }), known).is_none());
        assert!(target(&json!({ "proxy": "x", "pod": "main-1a2b", "port": 70000 }), known).is_none());
        assert!(target(&json!({ "proxy": "../x", "pod": "main-1a2b", "port": 1 }), known).is_none());
    }

    #[tokio::test]
    async fn bytes_cross_both_ways() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut got = Vec::new();
            s.read_to_end(&mut got).await.unwrap();
            s.write_all(&got.to_ascii_uppercase()).await.unwrap();
        });
        let pod = TcpStream::connect(addr).await.unwrap();
        let (person, far) = tokio::io::duplex(1024);
        tokio::spawn(pump(far, pod));
        let (mut r, mut w) = tokio::io::split(person);
        w.write_all(b"ping").await.unwrap();
        w.shutdown().await.unwrap();
        let mut answer = Vec::new();
        r.read_to_end(&mut answer).await.unwrap();
        assert_eq!(answer, b"PING");
    }
}
