//! A project's platform metrics in the Prometheus text format.
//!
//! What supervisors measure without anything in the image, the way a service
//! mesh or a cloud's load balancer reports it: public HTTP requests by status
//! class and their duration as a histogram, connections and bytes per kind of
//! traffic, and CPU and memory per pod. A Prometheus elsewhere scrapes
//! `GET /v1/projects/{name}/metrics` with a token limited to the project:
//!
//! ```yaml
//! scrape_configs:
//!   - job_name: fyrtal-shop
//!     scheme: https
//!     metrics_path: /v1/projects/shop/metrics
//!     authorization: { credentials: fyp_... }
//!     static_configs: [{ targets: [console.example.com] }]
//! ```
//!
//! Counters are those of each pod's supervisor since it started, so they fall
//! back to zero when a pod is replaced; Prometheus's `rate()` handles that.

use std::fmt::Write;

use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::Value;
use sqlx::Row;
use uuid::Uuid;

use crate::api::{user, ApiError, ApiResult, AppState, READ};

/// Upper bounds of the supervisors' latency buckets, in milliseconds. The same
/// list as theirs; an older supervisor reports no HTTP at all.
const LATENCY_BUCKETS_MS: [u64; 12] = [5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000];

pub async fn project_metrics(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> ApiResult<Response> {
    let (_, org) = user(&state, &headers, READ).await?;
    let project: Uuid = sqlx::query("SELECT id FROM projects WHERE org_id = $1 AND name = $2")
        .bind(org)
        .bind(&name)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no project named {name:?}")))?
        .get(0);
    let rows = sqlx::query(
        "SELECT id, service, kind, status FROM pods
         WHERE project_id = $1 AND state IN ('starting', 'active', 'draining') ORDER BY service, id",
    )
    .bind(project)
    .fetch_all(&state.pool)
    .await?;
    let pods: Vec<Pod> = rows
        .iter()
        .map(|r| {
            let id: String = r.get("id");
            // The newest report is in memory; the database has the last one that changed something.
            let status = state.live.pod(&id).map(|(s, _)| s).or_else(|| r.get::<Option<Value>, _>("status")).unwrap_or(Value::Null);
            Pod { id, service: r.get("service"), kind: r.get("kind"), status }
        })
        .collect();
    Ok(([(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")], exposition(&name, &pods)).into_response())
}

pub struct Pod {
    pub id: String,
    pub service: String,
    pub kind: String,
    pub status: Value,
}

/// A label value as the text format wants it.
fn quoted(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

struct Family<'a> {
    out: &'a mut String,
}

impl Family<'_> {
    fn head(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.out, "# HELP {name} {help}\n# TYPE {name} {kind}");
    }

    fn sample(&mut self, name: &str, labels: &[(&str, &str)], value: f64) {
        let labels: Vec<String> = labels.iter().map(|(k, v)| format!("{k}=\"{}\"", quoted(v))).collect();
        let _ = writeln!(self.out, "{name}{{{}}} {value}", labels.join(","));
    }
}

/// The whole exposition for the pods given.
pub fn exposition(project: &str, pods: &[Pod]) -> String {
    let mut out = String::new();
    let mut f = Family { out: &mut out };
    let number = |v: &Value, key: &str| v.get(key).and_then(Value::as_f64);

    // HTTP: rate, errors, duration.
    let with_http: Vec<(&Pod, &Value)> = pods.iter().filter_map(|p| p.status.pointer("/traffic/http").filter(|h| h.is_object()).map(|h| (p, h))).collect();
    f.head("fyrtal_http_requests_total", "counter", "Public HTTP requests answered, by status class.");
    for (pod, http) in &with_http {
        for (class, count) in http.get("by_class").and_then(Value::as_object).into_iter().flatten() {
            let labels = [("project", project), ("service", pod.service.as_str()), ("pod", pod.id.as_str()), ("code", class.as_str())];
            f.sample("fyrtal_http_requests_total", &labels, count.as_f64().unwrap_or(0.0));
        }
    }
    f.head("fyrtal_http_request_duration_seconds", "histogram", "Time from a public request to the head of its answer.");
    for (pod, http) in &with_http {
        let base = [("project", project), ("service", pod.service.as_str()), ("pod", pod.id.as_str())];
        let buckets: Vec<u64> = http.get("latency_buckets").and_then(Value::as_array).into_iter().flatten().map(|c| c.as_u64().unwrap_or(0)).collect();
        let mut cumulative = 0u64;
        for (i, bound) in LATENCY_BUCKETS_MS.iter().enumerate() {
            cumulative += buckets.get(i).copied().unwrap_or(0);
            let le = format!("{}", *bound as f64 / 1000.0);
            let labels = [base[0], base[1], base[2], ("le", le.as_str())];
            f.sample("fyrtal_http_request_duration_seconds_bucket", &labels, cumulative as f64);
        }
        let total: u64 = buckets.iter().sum();
        f.sample("fyrtal_http_request_duration_seconds_bucket", &[base[0], base[1], base[2], ("le", "+Inf")], total as f64);
        f.sample("fyrtal_http_request_duration_seconds_sum", &base, number(http, "latency_sum_ms").unwrap_or(0.0) / 1000.0);
        f.sample("fyrtal_http_request_duration_seconds_count", &base, total as f64);
    }

    // Connections and bytes, per kind of traffic.
    let flows = |pod: &Pod| -> Vec<(String, String, Value)> {
        let t = &pod.status["traffic"];
        let mut all = Vec::new();
        for kind in ["inbound", "public"] {
            if t[kind].is_object() {
                all.push((kind.to_string(), String::new(), t[kind].clone()));
            }
        }
        for (to, flow) in t.get("uses").and_then(Value::as_object).into_iter().flatten() {
            all.push(("uses".to_string(), to.clone(), flow.clone()));
        }
        all
    };
    let series: [(&str, &str, &str, &str); 5] = [
        ("fyrtal_connections_open", "gauge", "open", "Connections open now."),
        ("fyrtal_connections_total", "counter", "opened", "Connections opened since the pod's supervisor started."),
        ("fyrtal_connections_failed_total", "counter", "failed", "Connections that could not be carried."),
        ("fyrtal_bytes_received_total", "counter", "bytes_to_app", "Bytes delivered to the application."),
        ("fyrtal_bytes_sent_total", "counter", "bytes_from_app", "Bytes the application sent."),
    ];
    for (metric, kind, key, help) in series {
        f.head(metric, kind, help);
        for pod in pods {
            for (direction, peer, flow) in flows(pod) {
                let labels = [("project", project), ("service", pod.service.as_str()), ("pod", pod.id.as_str()), ("direction", direction.as_str()), ("peer", peer.as_str())];
                f.sample(metric, &labels, number(&flow, key).unwrap_or(0.0));
            }
        }
    }

    // What the kernel accounts to each container.
    let usage: [(&str, &str, &str, f64); 2] = [
        ("fyrtal_pod_cpu_cores", "cpu", "vCPU in use over the supervisor's last interval.", 1.0),
        ("fyrtal_pod_memory_bytes", "memory_mb", "Memory in use.", 1024.0 * 1024.0),
    ];
    for (metric, key, help, scale) in usage {
        f.head(metric, "gauge", help);
        for pod in pods {
            if let Some(v) = pod.status.get("usage").and_then(|u| number(u, key)) {
                f.sample(metric, &[("project", project), ("service", pod.service.as_str()), ("pod", pod.id.as_str())], v * scale);
            }
        }
    }
    f.head("fyrtal_pod_restarts_total", "counter", "Times the pod's container was started again.");
    f.head("fyrtal_pod_healthy", "gauge", "1 when the pod's health check passes.");
    for pod in pods {
        let labels = [("project", project), ("service", pod.service.as_str()), ("pod", pod.id.as_str()), ("kind", pod.kind.as_str())];
        f.sample("fyrtal_pod_restarts_total", &labels, number(&pod.status, "restarts").unwrap_or(0.0));
        let healthy = pod.status.get("health").and_then(Value::as_str) == Some("healthy");
        f.sample("fyrtal_pod_healthy", &labels, if healthy { 1.0 } else { 0.0 });
    }
    out
}

/// Public HTTP figures of one service, over the supervisors' last interval, summed over its pods.
pub fn http_summary(pods: &[Value], service: &str) -> Option<Value> {
    let mut rps = 0.0;
    let mut errors = 0.0;
    let mut p95: Option<f64> = None;
    let mut any = false;
    for pod in pods.iter().filter(|p| p["service"] == service) {
        let Some(http) = pod.pointer("/traffic/http").filter(|h| h.is_object()) else { continue };
        any = true;
        let r = http["requests_per_sec"].as_f64().unwrap_or(0.0);
        rps += r;
        errors += r * http["error_ratio"].as_f64().unwrap_or(0.0);
        // The slowest pod's: a percentile cannot be summed, and the worst one is what a caller meets.
        if let Some(p) = http["p95_ms"].as_f64() {
            p95 = Some(p95.map_or(p, |q: f64| q.max(p)));
        }
    }
    any.then(|| serde_json::json!({ "requests_per_sec": rps, "error_ratio": if rps > 0.0 { errors / rps } else { 0.0 }, "p95_ms": p95 }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn pod(id: &str, status: Value) -> Pod {
        Pod { id: id.into(), service: "web".into(), kind: "service".into(), status }
    }

    #[test]
    fn requests_become_counters_and_a_cumulative_histogram() {
        let mut buckets = vec![0; 13];
        buckets[0] = 3;
        buckets[3] = 1;
        buckets[12] = 1;
        let status = json!({
            "health": "healthy", "restarts": 2,
            "usage": { "cpu": 0.25, "memory_mb": 64.0 },
            "traffic": {
                "inbound": { "open": 1, "opened": 5, "failed": 0, "bytes_to_app": 10, "bytes_from_app": 20 },
                "public": { "open": 0, "opened": 9, "failed": 1, "bytes_to_app": 100, "bytes_from_app": 200 },
                "uses": { "main": { "open": 2, "opened": 2, "failed": 0, "bytes_to_app": 7, "bytes_from_app": 8 } },
                "http": { "requests": 5, "by_class": { "2xx": 4, "5xx": 1 }, "latency_buckets": buckets, "latency_sum_ms": 31000.0 }
            }
        });
        let text = exposition("shop", &[pod("web-1", status)]);
        assert!(text.contains(r#"fyrtal_http_requests_total{project="shop",service="web",pod="web-1",code="5xx"} 1"#), "{text}");
        assert!(text.contains(r#"fyrtal_http_request_duration_seconds_bucket{project="shop",service="web",pod="web-1",le="0.005"} 3"#), "{text}");
        assert!(text.contains(r#"le="0.05"} 4"#), "cumulative: {text}");
        assert!(text.contains(r#"le="30"} 4"#), "the slowest answer is above every bound: {text}");
        assert!(text.contains(r#"le="+Inf"} 5"#), "{text}");
        assert!(text.contains(r#"fyrtal_http_request_duration_seconds_sum{project="shop",service="web",pod="web-1"} 31"#), "{text}");
        assert!(text.contains(r#"fyrtal_connections_open{project="shop",service="web",pod="web-1",direction="uses",peer="main"} 2"#), "{text}");
        assert!(text.contains(r#"fyrtal_pod_memory_bytes{project="shop",service="web",pod="web-1"} 67108864"#), "{text}");
        assert!(text.contains(r#"fyrtal_pod_healthy{project="shop",service="web",pod="web-1",kind="service"} 1"#), "{text}");
        assert_eq!(text.matches("# TYPE fyrtal_http_requests_total counter").count(), 1);
    }

    #[test]
    fn a_pod_without_a_report_is_listed_without_traffic() {
        let text = exposition("shop", &[pod("web-2", Value::Null)]);
        assert!(text.contains(r#"fyrtal_pod_healthy{project="shop",service="web",pod="web-2",kind="service"} 0"#));
        assert!(!text.contains("fyrtal_http_requests_total{"));
    }

    #[test]
    fn label_values_are_escaped() {
        assert_eq!(quoted("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }

    #[test]
    fn a_services_figures_are_summed_over_its_pods() {
        let pods = vec![
            json!({ "service": "web", "traffic": { "http": { "requests_per_sec": 10.0, "error_ratio": 0.1, "p95_ms": 50.0 } } }),
            json!({ "service": "web", "traffic": { "http": { "requests_per_sec": 30.0, "error_ratio": 0.0, "p95_ms": 250.0 } } }),
            json!({ "service": "api", "traffic": {} }),
        ];
        let web = http_summary(&pods, "web").unwrap();
        assert_eq!(web["requests_per_sec"], 40.0);
        assert!((web["error_ratio"].as_f64().unwrap() - 0.025).abs() < 1e-9);
        assert_eq!(web["p95_ms"], 250.0);
        assert!(http_summary(&pods, "api").is_none());
    }
}
