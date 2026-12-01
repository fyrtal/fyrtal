//! The project's metrics, for a pod whose spec says `scrapes: true`.
//!
//! A collector such as Prometheus wants to scrape every pod by itself, and
//! pods cannot be reached from outside their own. So the collector's supervisor
//! opens one port on the collector's own `localhost` and serves two things there:
//!
//! ```text
//!  GET /targets                 the pods to scrape, as Prometheus reads them
//!                               for HTTP service discovery
//!  GET /pods/<pod>/metrics      that pod's metrics, fetched at this moment
//! ```
//!
//! A request for a pod's metrics travels through a mutual TLS tunnel to that
//! pod's supervisor, which passes it on to the application's metrics port and
//! lets in nobody but the project's scrapers. The control plane is not part
//! of the path: scraping goes on while it is away.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{HeaderValue, ACCEPT, ACCEPT_ENCODING, CONTENT_TYPE, HOST, USER_AGENT};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::timeout;

use fyrtal_spec::pod::SCRAPE_PORT;

use crate::mesh::{current, Live, ScrapeTarget, Shared, Tunnels};

/// How long a pod has to answer with its complete metrics body.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);
/// The most one scrape may return. A pod that sends more is cut off, so one
/// application cannot fill the supervisor's or collector's memory.
const MOST_BYTES: usize = 16 << 20;
const MAX_SCRAPE_CONNECTIONS: usize = 8;

type Body = BoxBody<Bytes, Box<dyn std::error::Error + Send + Sync>>;

fn full(status: StatusCode, kind: &'static str, body: Vec<u8>) -> Response<Body> {
    let mut response = Response::new(Full::new(Bytes::from(body)).map_err(|never| match never {}).boxed());
    *response.status_mut() = status;
    response.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static(kind));
    response
}

fn text(status: StatusCode, message: String) -> Response<Body> {
    full(status, "text/plain; charset=utf-8", format!("{message}\n").into_bytes())
}

/// What Prometheus reads for HTTP service discovery. Every pod is a target of
/// its own on the same local port, told apart by its path.
pub(crate) fn targets_json(targets: &[ScrapeTarget]) -> serde_json::Value {
    targets
        .iter()
        .map(|t| {
            serde_json::json!({
                "targets": [format!("localhost:{SCRAPE_PORT}")],
                "labels": {
                    "__metrics_path__": format!("/pods/{}/metrics", t.pod),
                    // Without it every pod would be the instance `localhost:9900`.
                    "instance": t.pod,
                    "service": t.service,
                    "pod": t.pod,
                },
            })
        })
        .collect()
}

/// Serves the collector's requests until the task is aborted.
pub async fn serve(listener: TcpListener, shared: Shared, tunnels: Arc<Tunnels>) {
    let slots = Arc::new(Semaphore::new(MAX_SCRAPE_CONNECTIONS));
    let mut connections = JoinSet::new();
    loop {
        let tcp = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((tcp, _)) => tcp,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            Some(_) = connections.join_next(), if !connections.is_empty() => continue,
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let _ = tcp.set_nodelay(true);
        let (shared, tunnels) = (shared.clone(), tunnels.clone());
        connections.spawn(async move {
            let _permit = permit;
            let service = hyper::service::service_fn(move |request| handle(request, shared.clone(), tunnels.clone()));
            let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(tcp), service).await;
        });
    }
}

async fn handle(request: Request<Incoming>, shared: Shared, tunnels: Arc<Tunnels>) -> Result<Response<Body>, Infallible> {
    if request.method() != Method::GET && request.method() != Method::HEAD {
        return Ok(text(StatusCode::METHOD_NOT_ALLOWED, "metrics are read with GET".to_string()));
    }
    let Some(live) = current(&shared) else {
        return Ok(text(StatusCode::SERVICE_UNAVAILABLE, "this pod has no certificate yet".to_string()));
    };
    let path = request.uri().path();
    if path == "/targets" {
        let body = serde_json::to_vec(&targets_json(&live.scrape().targets)).unwrap_or_default();
        return Ok(full(StatusCode::OK, "application/json", body));
    }
    let pod = path.strip_prefix("/pods/").and_then(|rest| rest.strip_suffix("/metrics"));
    let Some(target) = pod.and_then(|pod| live.scrape().targets.iter().find(|t| t.pod == pod)) else {
        return Ok(text(StatusCode::NOT_FOUND, format!("no such pod serves metrics; the pods that do are listed at /targets (asked for {path})")));
    };
    Ok(match fetch(&request, target, &live, &tunnels).await {
        Ok(response) => response,
        Err(why) => text(StatusCode::BAD_GATEWAY, format!("cannot read the metrics of pod {}: {why}", target.pod)),
    })
}

/// Asks one pod for its metrics and hands the answer through as it arrives.
async fn fetch(request: &Request<Incoming>, target: &ScrapeTarget, live: &Arc<Live>, tunnels: &Tunnels) -> Result<Response<Body>, String> {
    let server_name = ServerName::try_from(target.identity.clone()).map_err(|_| "its identity is not a valid name".to_string())?;
    let (stream, counted) = tunnels.open(target.address, live, &server_name).await.map_err(|e| format!("{e:#}"))?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(TokioIo::new(stream)).await.map_err(|e| format!("its supervisor did not answer: {e}"))?;
    let conn_task = tokio::spawn(async move {
        let _ = connection.await;
        drop(counted);
    });

    let mut asked = Request::builder().method(request.method()).uri(target.path.as_str());
    // What a collector says about the formats it reads decides what the application sends.
    for name in [ACCEPT, ACCEPT_ENCODING, USER_AGENT] {
        if let Some(value) = request.headers().get(&name) {
            asked = asked.header(name, value);
        }
    }
    if let Some(value) = request.headers().get("x-prometheus-scrape-timeout-seconds") {
        asked = asked.header("x-prometheus-scrape-timeout-seconds", value);
    }
    let asked = asked.header(HOST, target.service.as_str()).body(Empty::<Bytes>::new()).map_err(|e| format!("its metrics path cannot be asked for: {e}"))?;

    let result = timeout(ANSWER_TIMEOUT, async {
        let answer = sender
            .send_request(asked)
            .await
            .map_err(|e| format!("the application did not answer on its metrics port: {e}"))?;
        let (parts, body) = answer.into_parts();
        let bytes = Limited::new(body, MOST_BYTES)
            .collect()
            .await
            .map_err(|e| format!("reading metrics failed or exceeded {} MB: {e}", MOST_BYTES >> 20))?
            .to_bytes();
        Ok::<_, String>(Response::from_parts(parts, Full::new(bytes).map_err(|never| match never {}).boxed()))
    })
    .await;
    match result {
        Ok(Ok(resp)) => Ok(resp),
        Ok(Err(e)) => {
            conn_task.abort();
            Err(e)
        }
        Err(_) => {
            conn_task.abort();
            Err(format!("no complete answer within {} seconds", ANSWER_TIMEOUT.as_secs()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_pod_is_a_target_of_its_own() {
        let targets: Vec<ScrapeTarget> = serde_json::from_value(serde_json::json!([
            { "pod": "web-1a2b", "service": "web", "address": "[fd00::1]:7444", "identity": "web.production.p1.fyrtal.internal", "path": "/metrics" },
            { "pod": "api-3c4d", "service": "api", "address": "[fd00::2]:7444", "identity": "api.production.p1.fyrtal.internal", "path": "/internal/prom" },
        ]))
        .unwrap();
        let json = targets_json(&targets);
        assert_eq!(json[0]["targets"], serde_json::json!(["localhost:9900"]));
        assert_eq!(json[0]["labels"]["__metrics_path__"], "/pods/web-1a2b/metrics");
        assert_eq!(json[1]["labels"], serde_json::json!({ "__metrics_path__": "/pods/api-3c4d/metrics", "instance": "api-3c4d", "service": "api", "pod": "api-3c4d" }));
        assert_eq!(targets_json(&[]), serde_json::json!([]));
    }
}
