//! The latest report from every pod and volume, held in memory.
//!
//! Hosts report every few seconds, and almost every report says "as before,
//! with new usage numbers". Writing each of them to the database would cost a
//! row update per pod every three seconds for nothing. So a report goes to
//! the database only when it changes something a decision depends on (the
//! pod's phase, health, restarts, the way it ended) or when the stored copy is
//! due for a refresh. The numbers that change all the time are served from here.
//!
//! This is a cache of what hosts said, not a source of truth: after a restart
//! it is empty and fills again within one round of reports.

use std::collections::{HashMap, VecDeque};
use std::sync::RwLock;
use std::time::{Duration, Instant};

use serde_json::Value;
use uuid::Uuid;

/// A pod's stored status is refreshed at least this often, so "when was it
/// last heard from" in the database is never far behind.
pub const REFRESH_EVERY: Duration = Duration::from_secs(15);
/// One usage sample per pod is kept this often.
pub const SAMPLE_EVERY: Duration = Duration::from_secs(10);
const VOLUME_REFRESH_EVERY: Duration = Duration::from_secs(60);
/// A pod or volume not heard from for this long is forgotten here.
const FORGET_AFTER: Duration = Duration::from_secs(300);

struct Pod {
    host: Uuid,
    project: Uuid,
    status: Value,
    /// The parts of the status that decisions depend on, as last written.
    decisive: String,
    written: Instant,
    sampled: Option<Instant>,
    heard: Instant,
}

struct Volume {
    status: Value,
    written: Instant,
}

/// What one host's edge last said, and a little of what it said before.
struct Edge {
    report: Value,
    heard: Instant,
    /// `(when, open connections, new connections a second)`, oldest first.
    history: VecDeque<(u64, u64, f64)>,
}

/// An edge not heard from for this long is not counted as running.
const EDGE_SILENT_AFTER: Duration = Duration::from_secs(30);
/// Ten minutes of an edge's reports, which come every five seconds.
const EDGE_HISTORY: usize = 120;
/// A report is a few hundred bytes; one far larger is not a report.
const EDGE_REPORT_MAX: usize = 8 * 1024;

/// A filesystem of a host is spoken of when it is this full, and again, louder, at the second figure.
pub const DISK_WARN_PCT: f64 = 85.0;
pub const DISK_CRITICAL_PCT: f64 = 95.0;
/// An edge is spoken of when this share of its connections on a port is in use.
pub const EDGE_FULL_PCT: f64 = 80.0;
/// A host says at most this many filesystems.
const DISKS_MAX: usize = 8;

#[derive(Default)]
pub struct Live {
    pods: RwLock<HashMap<String, Pod>>,
    volumes: RwLock<HashMap<(Uuid, String), Volume>>,
    edges: RwLock<HashMap<Uuid, Edge>>,
    /// The filesystems each host last said it has, with how full they are.
    disks: RwLock<HashMap<Uuid, Vec<Value>>>,
    /// When each thing worth telling was last looked at, so a report every
    /// three seconds does not ask the database every three seconds.
    raised: RwLock<HashMap<String, Instant>>,
}

/// How full a filesystem is, in percent, if the report says.
pub fn disk_pct(disk: &Value) -> Option<f64> {
    let (size, used) = (disk["size_mb"].as_f64()?, disk["used_mb"].as_f64()?);
    (size > 0.0).then(|| (used / size * 100.0).clamp(0.0, 100.0))
}

/// The fuller of an edge's two ports, in percent of the connections it may hold.
pub fn edge_full_pct(report: &Value) -> Option<f64> {
    let max = report["max_connections"].as_f64().filter(|m| *m > 0.0)?;
    let open = report["tls"]["open"].as_f64().unwrap_or(0.0).max(report["http"]["open"].as_f64().unwrap_or(0.0));
    Some(open / max * 100.0)
}

/// Connections open now on both of an edge's ports.
fn edge_open(report: &Value) -> u64 {
    report["tls"]["open"].as_u64().unwrap_or(0) + report["http"]["open"].as_u64().unwrap_or(0)
}

/// What a deploy, the address lists or a person's first question depend on.
fn decisive(status: &Value) -> String {
    ["phase", "health", "restarts", "last_exit_code", "last_exit_reason", "error"]
        .iter()
        .map(|key| status.get(key).map(Value::to_string).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("|")
}

impl Live {
    /// Takes in what a host's edge counted, as its agent passed it on. A host
    /// that says nothing of an edge has none running.
    ///
    /// Returns whether an edge that was heard from here has just gone quiet
    /// while its host still reports: the process stopped, not the machine.
    pub fn edge_reported(&self, host: Uuid, report: Option<&Value>) -> bool {
        let Ok(mut edges) = self.edges.write() else {
            return false;
        };
        let Some(report) = report.filter(|r| r.is_object() && r.to_string().len() <= EDGE_REPORT_MAX) else {
            return edges.remove(&host).is_some();
        };
        let edge = edges.entry(host).or_insert_with(|| Edge { report: Value::Null, heard: Instant::now(), history: VecDeque::new() });
        // The agent reports more often than the edge writes: the same report twice is one point.
        // A report without a positive timestamp is not added to history, so it cannot pull
        // `whole_until` down to zero and hide other edges' history.
        if let Some(at) = report["at"].as_u64().filter(|&t| t > 0) {
            if edge.history.back().is_none_or(|(last, _, _)| *last != at) {
                edge.history.push_back((at, edge_open(report), report["per_second"]["connections"].as_f64().unwrap_or(0.0)));
                while edge.history.len() > EDGE_HISTORY {
                    edge.history.pop_front();
                }
            }
        }
        edge.report = report.clone();
        edge.heard = Instant::now();
        false
    }

    /// Takes in the filesystems a host says it has. Only the fields that are
    /// shown are kept, and only a handful of entries.
    pub fn disks_reported(&self, host: Uuid, disks: &[Value]) {
        let kept: Vec<Value> = disks
            .iter()
            .filter(|d| d["what"].is_string() && disk_pct(d).is_some())
            .take(DISKS_MAX)
            .map(|d| {
                serde_json::json!({
                    "what": d["what"].as_str().unwrap_or_default().chars().take(40).collect::<String>(),
                    "size_mb": d["size_mb"].as_u64().unwrap_or(0),
                    "used_mb": d["used_mb"].as_u64().unwrap_or(0),
                })
            })
            .collect();
        if let Ok(mut all) = self.disks.write() {
            all.insert(host, kept);
        }
    }

    /// The filesystems a host last said it has.
    pub fn disks(&self, host: Uuid) -> Vec<Value> {
        self.disks.read().ok().and_then(|all| all.get(&host).cloned()).unwrap_or_default()
    }

    /// Whether `key` is due to be looked at again: true at most once per `every`.
    pub fn due(&self, key: &str, every: Duration) -> bool {
        let Ok(mut raised) = self.raised.write() else {
            return false;
        };
        if raised.get(key).is_some_and(|at| at.elapsed() < every) {
            return false;
        }
        // Keys are few (a handful per host); what is long past is dropped so they stay few.
        raised.retain(|_, at| at.elapsed() < Duration::from_secs(24 * 3600));
        raised.insert(key.to_string(), Instant::now());
        true
    }

    /// What a host's edge last said, with its recent history, if it is still heard from.
    pub fn edge(&self, host: Uuid) -> Option<Value> {
        let edges = self.edges.read().ok()?;
        let edge = edges.get(&host).filter(|e| e.heard.elapsed() < EDGE_SILENT_AFTER)?;
        let mut report = edge.report.clone();
        report["history"] = edge.history.iter().map(|(at, open, rate)| serde_json::json!([at, open, rate])).collect();
        Some(report)
    }

    /// Every edge still heard from, taken together: how many there are, how
    /// full they are, how busy, and what they turned away since each started.
    pub fn edges_total(&self) -> Value {
        let Ok(edges) = self.edges.read() else {
            return Value::Null;
        };
        let alive: Vec<&Edge> = edges.values().filter(|e| e.heard.elapsed() < EDGE_SILENT_AFTER).collect();
        let sum_u = |path: &[&str]| -> u64 { alive.iter().map(|e| path.iter().fold(&e.report, |v, k| &v[*k]).as_u64().unwrap_or(0)).sum() };
        let sum_f = |key: &str| -> f64 { (alive.iter().map(|e| e.report["per_second"][key].as_f64().unwrap_or(0.0)).sum::<f64>() * 10.0).round() / 10.0 };
        // Reports of different edges do not fall on the same second: points are
        // put together by the five seconds they fall in. Each edge contributes
        // at most once per five-second bucket (its latest point), so clock jitter
        // or a restart cannot double-count one edge.
        let mut together: std::collections::BTreeMap<u64, (u64, f64)> = std::collections::BTreeMap::new();
        for edge in &alive {
            let mut per_edge: std::collections::BTreeMap<u64, (u64, f64)> = std::collections::BTreeMap::new();
            for &(at, open, rate) in &edge.history {
                per_edge.insert(at / 5 * 5, (open, rate));
            }
            for (bucket, (open, rate)) in per_edge {
                let slot = together.entry(bucket).or_default();
                slot.0 += open;
                slot.1 += rate;
            }
        }
        // The newest five seconds are whole only once every edge has reported in
        // them: until then the sum would dip for the edges still to come.
        let whole_until = alive.iter().filter_map(|e| e.history.back().map(|(at, _, _)| at / 5 * 5)).min().unwrap_or(0);
        together.retain(|at, _| *at <= whole_until);
        let keep = together.len().saturating_sub(EDGE_HISTORY);
        serde_json::json!({
            "edges": alive.len(),
            "open": alive.iter().map(|e| edge_open(&e.report)).sum::<u64>(),
            // Each port has this many slots; the TLS port is the one that fills.
            "max_connections": sum_u(&["max_connections"]),
            "tls_open": sum_u(&["tls", "open"]),
            "per_second": {
                "connections": sum_f("connections"), "bytes_in": sum_f("bytes_in"),
                "bytes_out": sum_f("bytes_out"), "datagrams": sum_f("datagrams"),
            },
            "accepted": sum_u(&["tls", "accepted"]) + sum_u(&["http", "accepted"]),
            "turned_away": {
                "at_limit": sum_u(&["tls", "limit_waits"]) + sum_u(&["http", "limit_waits"]),
                "per_address": sum_u(&["tls", "refused_per_ip"]) + sum_u(&["http", "refused_per_ip"]),
                "unknown_host": sum_u(&["tls", "unknown_host"]) + sum_u(&["tls", "no_name"]),
                "no_pod_answered": sum_u(&["tls", "backend_failed"]),
                "quic_rate_limited": sum_u(&["quic", "rate_limited"]),
            },
            "history": together.iter().skip(keep).map(|(at, (open, rate))| serde_json::json!([at, open, (rate * 10.0).round() / 10.0])).collect::<Vec<_>>(),
        })
    }

    /// Takes in one host's report. Returns the statuses that must be written
    /// to the database now; the rest are only remembered here.
    ///
    /// A pod is remembered only once the database has confirmed it belongs to
    /// the reporting host (see [`Live::written`]), so a host cannot plant a
    /// status for another host's pod.
    pub fn take_report(&self, host: Uuid, statuses: &[Value]) -> Vec<Value> {
        let now = Instant::now();
        let mut pods = match self.pods.write() {
            Ok(pods) => pods,
            Err(_) => return statuses.to_vec(),
        };
        let mut due = Vec::new();
        for status in statuses {
            let Some(id) = status.get("id").and_then(Value::as_str) else {
                continue;
            };
            match pods.get_mut(id).filter(|known| known.host == host) {
                Some(known) if known.decisive == decisive(status) && now.duration_since(known.written) < REFRESH_EVERY => {
                    known.status = status.clone();
                    known.heard = now;
                }
                _ => due.push(status.clone()),
            }
        }
        // What this host no longer reports, and what nobody has reported for long.
        let reported: std::collections::HashSet<&str> =
            statuses.iter().filter_map(|s| s.get("id").and_then(Value::as_str)).collect();
        pods.retain(|id, pod| {
            (pod.host != host || reported.contains(id.as_str())) && now.duration_since(pod.heard) < FORGET_AFTER
        });
        due
    }

    /// Records that a status was written to the database for a pod of `host`.
    pub fn written(&self, host: Uuid, project: Uuid, status: &Value) {
        let Some(id) = status.get("id").and_then(Value::as_str) else {
            return;
        };
        let now = Instant::now();
        if let Ok(mut pods) = self.pods.write() {
            let sampled = pods.get(id).and_then(|p| p.sampled);
            pods.insert(
                id.to_string(),
                Pod {
                    host,
                    project,
                    status: status.clone(),
                    decisive: decisive(status),
                    written: now,
                    sampled,
                    heard: now,
                },
            );
        }
    }

    /// The pods of `host` that are due for a usage sample, with their project
    /// and latest status. They count as sampled from now on.
    pub fn due_for_sample(&self, host: Uuid) -> Vec<(String, Uuid, Value)> {
        let now = Instant::now();
        let Ok(mut pods) = self.pods.write() else {
            return Vec::new();
        };
        pods.iter_mut()
            .filter(|(_, pod)| pod.host == host && pod.sampled.is_none_or(|at| now.duration_since(at) >= SAMPLE_EVERY - Duration::from_secs(1)))
            .map(|(id, pod)| {
                pod.sampled = Some(now);
                (id.clone(), pod.project, pod.status.clone())
            })
            .collect()
    }

    /// The latest status of a pod and how many seconds ago it arrived.
    pub fn pod(&self, id: &str) -> Option<(Value, f64)> {
        let pods = self.pods.read().ok()?;
        let pod = pods.get(id)?;
        Some((pod.status.clone(), pod.heard.elapsed().as_secs_f64()))
    }

    /// Whether a volume's status must be written: it changed, or its stored copy is old.
    /// Does not remember the status until [`Live::volume_written`] confirms the database row belonged to `host`.
    pub fn volume_changed(&self, host: Uuid, id: &str, status: &Value) -> bool {
        let now = Instant::now();
        let Ok(volumes) = self.volumes.read() else {
            return true;
        };
        !matches!(
            volumes.get(&(host, id.to_string())),
            Some(known) if &known.status == status && now.duration_since(known.written) < VOLUME_REFRESH_EVERY
        )
    }

    /// Records that a volume's status was written to the database for `host`.
    pub fn volume_written(&self, host: Uuid, id: &str, status: &Value) {
        let now = Instant::now();
        if let Ok(mut volumes) = self.volumes.write() {
            volumes.retain(|_, v| now.duration_since(v.written) < FORGET_AFTER);
            volumes.insert((host, id.to_string()), Volume { status: status.clone(), written: now });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn status(id: &str, health: &str, cpu: f64) -> Value {
        json!({ "id": id, "phase": "running", "health": health, "restarts": 0, "usage": { "cpu": cpu } })
    }

    #[test]
    fn only_reports_that_change_a_decision_are_written() {
        let live = Live::default();
        let (host, project) = (Uuid::new_v4(), Uuid::new_v4());

        // Never seen: it must be written, and is not remembered until the database confirms it.
        let first = [status("web-1", "healthy", 0.1)];
        assert_eq!(live.take_report(host, &first).len(), 1);
        assert!(live.pod("web-1").is_none());
        live.written(host, project, &first[0]);

        // The same state with new numbers is only remembered.
        let busier = [status("web-1", "healthy", 0.7)];
        assert!(live.take_report(host, &busier).is_empty());
        assert_eq!(live.pod("web-1").unwrap().0["usage"]["cpu"], 0.7, "the numbers are served from memory");

        // A change of health is a decision: it is written.
        assert_eq!(live.take_report(host, &[status("web-1", "unhealthy", 0.7)]).len(), 1);
    }

    #[test]
    fn a_host_cannot_speak_for_another_hosts_pod() {
        let live = Live::default();
        let (owner, stranger, project) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let real = status("web-1", "healthy", 0.1);
        live.written(owner, project, &real);

        // The stranger's report is handed to the database, which will not match it; memory is untouched.
        let forged = [status("web-1", "healthy", 9.9)];
        assert_eq!(live.take_report(stranger, &forged).len(), 1);
        assert_eq!(live.pod("web-1").unwrap().0["usage"]["cpu"], 0.1);
    }

    #[test]
    fn pods_a_host_stops_reporting_are_forgotten_and_samples_are_spaced() {
        let live = Live::default();
        let (host, project) = (Uuid::new_v4(), Uuid::new_v4());
        for id in ["a", "b"] {
            live.written(host, project, &status(id, "healthy", 0.1));
        }
        assert_eq!(live.due_for_sample(host).len(), 2);
        assert!(live.due_for_sample(host).is_empty(), "not again within the interval");
        assert!(live.due_for_sample(Uuid::new_v4()).is_empty(), "another host has none");

        live.take_report(host, &[status("a", "healthy", 0.1)]);
        assert!(live.pod("a").is_some());
        assert!(live.pod("b").is_none(), "no longer on the host");
    }

    #[test]
    fn a_volume_is_written_when_it_changes() {
        let live = Live::default();
        let host = Uuid::new_v4();
        let other = Uuid::new_v4();
        let v = json!({ "id": "main-1", "snapshots": 3 });
        assert!(live.volume_changed(host, "main-1", &v));
        live.volume_written(host, "main-1", &v);
        assert!(!live.volume_changed(host, "main-1", &v));
        assert!(live.volume_changed(other, "main-1", &v), "another host is tracked separately");
        assert!(live.volume_changed(host, "main-1", &json!({ "id": "main-1", "snapshots": 4 })));
    }
}

#[cfg(test)]
mod watch_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_edge_that_goes_quiet_on_a_reporting_host_is_noticed_once() {
        let live = Live::default();
        let host = Uuid::new_v4();
        assert!(!live.edge_reported(host, None), "a host that never had an edge has not lost one");
        assert!(!live.edge_reported(host, Some(&json!({ "at": 1, "max_connections": 100 }))));
        assert!(live.edge_reported(host, None));
        assert!(!live.edge_reported(host, None));
    }

    #[test]
    fn how_full_an_edge_is_goes_by_its_fuller_port() {
        let report = json!({ "max_connections": 200, "tls": { "open": 170 }, "http": { "open": 20 } });
        assert_eq!(edge_full_pct(&report), Some(85.0));
        assert_eq!(edge_full_pct(&json!({ "tls": { "open": 1 } })), None);
    }

    #[test]
    fn disks_are_kept_trimmed_and_measured() {
        let live = Live::default();
        let host = Uuid::new_v4();
        live.disks_reported(host, &[
            json!({ "what": "volumes", "size_mb": 1000, "used_mb": 900, "path": "/secret" }),
            json!({ "what": "broken" }),
            json!({ "size_mb": 10, "used_mb": 1 }),
        ]);
        let disks = live.disks(host);
        assert_eq!(disks, vec![json!({ "what": "volumes", "size_mb": 1000, "used_mb": 900 })]);
        assert_eq!(disk_pct(&disks[0]), Some(90.0));
        assert_eq!(disk_pct(&json!({ "size_mb": 0, "used_mb": 0 })), None);
    }

    #[test]
    fn a_thing_is_due_once_per_period() {
        let live = Live::default();
        assert!(live.due("disk:h1:volumes", Duration::from_secs(60)));
        assert!(!live.due("disk:h1:volumes", Duration::from_secs(60)));
        assert!(live.due("disk:h2:volumes", Duration::from_secs(60)));
        assert!(live.due("disk:h1:volumes", Duration::ZERO));
    }
}

#[cfg(test)]
mod edge_tests {
    use super::*;
    use serde_json::json;

    fn report(at: u64, open: u64, rate: f64, refused: u64) -> Value {
        json!({
            "at": at, "max_connections": 20000,
            "tls": { "open": open, "accepted": 100, "refused_per_ip": refused, "unknown_host": 2, "no_name": 1 },
            "http": { "open": 1, "accepted": 10 },
            "per_second": { "connections": rate, "bytes_in": 10.0, "bytes_out": 30.0, "datagrams": 0.0 },
        })
    }

    #[test]
    fn edges_are_counted_together_and_one_that_goes_quiet_is_left_out() {
        let live = Live::default();
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        live.edge_reported(a, Some(&report(100, 5, 2.0, 3)));
        live.edge_reported(b, Some(&report(102, 7, 4.5, 0)));
        // The agent repeats what the edge wrote until the edge writes again: one point, not two.
        live.edge_reported(a, Some(&report(100, 5, 2.0, 3)));
        // A second distinct timestamp from the same edge in the same 5s bucket replaces the
        // earlier one in the combined history rather than double-counting that edge.
        live.edge_reported(a, Some(&report(104, 5, 2.0, 3)));
        live.edge_reported(a, Some(&report(105, 6, 1.0, 3)));
        assert_eq!(live.edge(a).unwrap()["history"].as_array().unwrap().len(), 3);

        let total = live.edges_total();
        assert_eq!(total["edges"], 2);
        assert_eq!(total["open"], 6 + 1 + 7 + 1);
        assert_eq!(total["max_connections"], 40000);
        assert_eq!(total["per_second"]["connections"], 5.5);
        assert_eq!(total["accepted"], 220);
        assert_eq!(total["turned_away"]["per_address"], 3);
        assert_eq!(total["turned_away"]["unknown_host"], 6);
        // 100 and 102 fall in the same five seconds, and open counts both ports. The
        // next five seconds have only one edge's report so far, and are held back.
        assert_eq!(total["history"], json!([[100, 14, 6.5]]));
        live.edge_reported(b, Some(&report(107, 7, 4.5, 0)));
        assert_eq!(live.edges_total()["history"], json!([[100, 14, 6.5], [105, 15, 5.5]]));

        // A host that stops saying anything of an edge has none.
        live.edge_reported(b, None);
        assert!(live.edge(b).is_none());
        assert_eq!(live.edges_total()["edges"], 1);
        // Something far too large to be a report is not kept either.
        live.edge_reported(a, Some(&json!({ "at": 1, "junk": "x".repeat(10_000) })));
        assert_eq!(live.edges_total()["edges"], 0);
    }

    #[test]
    fn an_edge_report_without_a_timestamp_does_not_clear_history() {
        let live = Live::default();
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        live.edge_reported(a, Some(&report(100, 5, 2.0, 0)));
        live.edge_reported(b, Some(&json!({ "at": 0, "max_connections": 20000, "tls": { "open": 1 } })));
        assert_eq!(live.edges_total()["history"], json!([[100, 6, 2.0]]));
        live.edge_reported(b, Some(&json!({ "max_connections": 20000, "tls": { "open": 1 } })));
        assert_eq!(live.edges_total()["history"], json!([[100, 6, 2.0]]));
    }
}
