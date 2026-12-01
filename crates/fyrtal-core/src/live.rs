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

use std::collections::HashMap;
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

#[derive(Default)]
pub struct Live {
    pods: RwLock<HashMap<String, Pod>>,
    volumes: RwLock<HashMap<(Uuid, String), Volume>>,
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
