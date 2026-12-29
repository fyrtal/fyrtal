//! Fyrtal Doctor: real-time operational intelligence, reliability checks,
//! security hygiene, and live telemetry cost right-sizing for a project.
//!
//! Combines the project's declarative spec with live pod reports, volume stats,
//! TLS certificate states, secrets inventory, and recent job runs to compute a
//! 0–100 health score (A–F) and concrete, prioritized remediations.

use std::collections::{BTreeMap, BTreeSet};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use fyrtal_spec::app::{parse_size_mb, Application, Engine};
use serde::Serialize;
use serde_json::Value;
use sqlx::Row;
use uuid::Uuid;

use crate::api::{project_id, user, ApiError, ApiResult, AppState, READ};
use crate::cost::{Prices, CURRENCY};

pub fn routes() -> Router<AppState> {
    Router::new().route("/v1/projects/{name}/doctor", get(project_doctor))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    Warning,
    Info,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Reliability,
    Performance,
    Cost,
    DataSafety,
    Security,
    Topology,
}

#[derive(Debug, Clone, Serialize)]
pub struct FieldEdit {
    pub resource: String,
    pub field: String,
    pub value: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct SpecFix {
    pub label: String,
    pub edits: Vec<FieldEdit>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub id: String,
    pub severity: Severity,
    pub category: Category,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    pub title: String,
    pub detail: String,
    pub remediation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_monthly_savings: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<SpecFix>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub critical: usize,
    pub warning: usize,
    pub info: usize,
    pub total_monthly_savings: f64,
    pub currency: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub project: String,
    pub revision: i32,
    pub score: u8,
    pub grade: &'static str,
    pub summary: Summary,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone)]
pub struct PodObservation {
    pub id: String,
    pub service: String,
    pub phase: String,
    pub health: String,
    pub restarts: i64,
    pub last_exit_reason: Option<String>,
    pub cpu_used: Option<f64>,
    pub memory_bytes: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct VolumeObservation {
    pub name: String,
    pub state: String,
    pub size_mb: i64,
    pub used_mb: Option<f64>,
}

#[derive(Debug, Clone)]
pub struct HostnameObservation {
    pub hostname: String,
    pub service: String,
    pub state: String,
    pub error: Option<String>,
    pub days_until_expiry: Option<f64>,
}

#[derive(Debug, Clone)]
pub struct JobObservation {
    pub job: String,
    pub state: String,
    pub message: Option<String>,
}

pub struct DoctorInput<'a> {
    pub project: &'a str,
    pub revision: i32,
    pub app: &'a Application,
    pub prices: Prices,
    pub pods: &'a [PodObservation],
    pub volumes: &'a [VolumeObservation],
    pub hostnames: &'a [HostnameObservation],
    pub stored_secrets: &'a BTreeSet<String>,
    pub latest_jobs: &'a [JobObservation],
}

fn grade_for(score: u8) -> &'static str {
    match score {
        90..=100 => "A",
        80..=89 => "B",
        70..=79 => "C",
        55..=69 => "D",
        _ => "F",
    }
}

fn format_mem_size(mb: u64) -> String {
    let rounded = mb.max(128).div_ceil(64) * 64;
    if rounded >= 1024 && rounded.is_multiple_of(1024) {
        format!("{}Gi", rounded / 1024)
    } else {
        format!("{rounded}Mi")
    }
}

fn round_cpu(v: f64) -> f64 {
    ((v.max(0.1) * 10.0).ceil()) / 10.0
}

fn round_cents(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// Pure diagnostic analyzer. Deterministic and independent of database I/O.
pub fn diagnose(input: &DoctorInput<'_>) -> DoctorReport {
    let mut findings: Vec<Finding> = Vec::new();
    let app = input.app;

    // Collect every service referenced by routes, uses, or logs.loki.
    let mut routed_services: BTreeSet<&str> = BTreeSet::new();
    for paths in app.spec.routes.values() {
        for svc in paths.values() {
            routed_services.insert(svc.as_str());
        }
    }
    let mut used_targets: BTreeSet<&str> = BTreeSet::new();
    for svc in app.spec.services.values() {
        for u in &svc.uses.0 {
            used_targets.insert(u.name.as_str());
        }
    }
    for job in app.spec.jobs.values() {
        for u in &job.uses.0 {
            used_targets.insert(u.name.as_str());
        }
    }
    for func in app.spec.functions.values() {
        for u in &func.uses.0 {
            used_targets.insert(u.name.as_str());
        }
    }
    if let Some(logs) = &app.spec.logs {
        if let Some(loki) = &logs.loki {
            used_targets.insert(loki.as_str());
        }
        if let Some(vlogs) = &logs.victoria_logs {
            used_targets.insert(vlogs.as_str());
        }
    }

    // Group pod observations by service.
    let mut pods_by_service: BTreeMap<&str, Vec<&PodObservation>> = BTreeMap::new();
    for pod in input.pods {
        pods_by_service.entry(pod.service.as_str()).or_default().push(pod);
    }

    // 1. Live pod health, OOMKills, and crash loops.
    for pod in input.pods {
        if pod.last_exit_reason.as_deref() == Some("oom") {
            let fix = app.spec.services.get(&pod.service).map(|svc| {
                let cur_mb = parse_size_mb(&svc.resources.memory).unwrap_or(256);
                let next_mem = format_mem_size((cur_mb as f64 * 1.5).ceil() as u64);
                SpecFix {
                    label: format!("Raise memory to {next_mem}"),
                    edits: vec![FieldEdit {
                        resource: pod.service.clone(),
                        field: "resources.memory".into(),
                        value: Value::String(next_mem),
                    }],
                }
            });
            findings.push(Finding {
                id: format!("pod-oom:{}", pod.id),
                severity: Severity::Critical,
                category: Category::Reliability,
                resource: Some(pod.service.clone()),
                title: format!("Pod {} was killed for exceeding its memory limit", pod.id),
                detail: format!("Service {:?} hit its hard cgroup memory ceiling and was OOM-killed.", pod.service),
                remediation: format!("Raise services.{}.resources.memory or investigate memory leaks.", pod.service),
                estimated_monthly_savings: None,
                fix,
            });
        } else if pod.restarts >= 3 {
            findings.push(Finding {
                id: format!("pod-restarts:{}", pod.id),
                severity: Severity::Critical,
                category: Category::Reliability,
                resource: Some(pod.service.clone()),
                title: format!("Pod {} is crash-looping ({} restarts)", pod.id, pod.restarts),
                detail: format!("Service {:?} has restarted {} times.", pod.service, pod.restarts),
                remediation: format!("Inspect logs with `fyrtal logs {} {}` to diagnose startup failures.", input.project, pod.service),
                estimated_monthly_savings: None,
                fix: None,
            });
        } else if pod.phase == "running" && pod.health == "unhealthy" {
            findings.push(Finding {
                id: format!("pod-unhealthy:{}", pod.id),
                severity: Severity::Critical,
                category: Category::Reliability,
                resource: Some(pod.service.clone()),
                title: format!("Pod {} is reporting unhealthy", pod.id),
                detail: format!("Service {:?} is running but failing its health check.", pod.service),
                remediation: format!("Check logs and health endpoint for services.{}.", pod.service),
                estimated_monthly_savings: None,
                fix: None,
            });
        }
    }

    // 2. Service-level reliability, telemetry pressure, right-sizing, and topology.
    for (name, svc) in &app.spec.services {
        let is_public = svc.public || svc.host.is_some() || routed_services.contains(name.as_str());

        if is_public && svc.replicas == 1 && svc.volume.is_none() {
            findings.push(Finding {
                id: format!("spof:{name}"),
                severity: Severity::Warning,
                category: Category::Reliability,
                resource: Some(name.clone()),
                title: format!("Public service {name:?} has only 1 replica"),
                detail: "A single replica is a single point of failure if its host restarts or the process crashes.".into(),
                remediation: format!("Set services.{name}.replicas: 2 for zero-downtime resilience."),
                estimated_monthly_savings: None,
                fix: Some(SpecFix {
                    label: "Set replicas: 2".into(),
                    edits: vec![FieldEdit {
                        resource: name.clone(),
                        field: "replicas".into(),
                        value: Value::from(2),
                    }],
                }),
            });
        }

        if svc.port.is_some() && svc.health.is_none() {
            findings.push(Finding {
                id: format!("no-health:{name}"),
                severity: Severity::Info,
                category: Category::Reliability,
                resource: Some(name.clone()),
                title: format!("Service {name:?} uses TCP-only health checks"),
                detail: "Without health.path or health.command, Fyrtal only checks if the TCP port accepts connections.".into(),
                remediation: format!("Add services.{name}.health.path (e.g. /healthz) for application-level readiness."),
                estimated_monthly_savings: None,
                fix: Some(SpecFix {
                    label: "Add health.path: /healthz".into(),
                    edits: vec![FieldEdit {
                        resource: name.clone(),
                        field: "health.path".into(),
                        value: Value::String("/healthz".into()),
                    }],
                }),
            });
        }

        if !is_public && svc.port.is_some() && !used_targets.contains(name.as_str()) && !svc.scrapes {
            findings.push(Finding {
                id: format!("orphan:{name}"),
                severity: Severity::Info,
                category: Category::Topology,
                resource: Some(name.clone()),
                title: format!("Service {name:?} is unreachable from outside and other services"),
                detail: "This service exposes a port but is neither public nor listed in any service/job `uses`.".into(),
                remediation: format!("Reference {name:?} in `uses`, expose it via `public: true` / `routes`, or remove its unused port."),
                estimated_monthly_savings: None,
                fix: None,
            });
        }

        // Live CPU & memory telemetry analysis.
        if let Some(svc_pods) = pods_by_service.get(name.as_str()) {
            let mem_limit_mb = parse_size_mb(&svc.resources.memory).unwrap_or(128) as f64;
            let cpu_vals: Vec<f64> = svc_pods.iter().filter_map(|p| p.cpu_used).collect();
            let mem_vals_mb: Vec<f64> = svc_pods
                .iter()
                .filter_map(|p| p.memory_bytes.map(|b| b as f64 / (1024.0 * 1024.0)))
                .collect();

            if !mem_vals_mb.is_empty() && mem_limit_mb > 0.0 {
                let peak_mem = mem_vals_mb.iter().copied().fold(0.0_f64, f64::max);
                let peak_pct = (peak_mem / mem_limit_mb) * 100.0;
                if peak_pct >= 85.0 {
                    let next_mem = format_mem_size((mem_limit_mb * 1.5).ceil() as u64);
                    findings.push(Finding {
                        id: format!("mem-pressure:{name}"),
                        severity: Severity::Warning,
                        category: Category::Performance,
                        resource: Some(name.clone()),
                        title: format!("Service {name:?} is at {peak_pct:.0}% of its memory limit"),
                        detail: format!("Peak pod memory is {peak_mem:.0}Mi out of {mem_limit_mb:.0}Mi reserved."),
                        remediation: format!("Increase services.{name}.resources.memory before an OOMKill occurs."),
                        estimated_monthly_savings: None,
                        fix: Some(SpecFix {
                            label: format!("Raise memory to {next_mem}"),
                            edits: vec![FieldEdit {
                                resource: name.clone(),
                                field: "resources.memory".into(),
                                value: Value::String(next_mem),
                            }],
                        }),
                    });
                }
            }

            if !cpu_vals.is_empty() && svc.resources.cpu > 0.0 {
                let avg_cpu = cpu_vals.iter().sum::<f64>() / cpu_vals.len() as f64;
                let cpu_pct = (avg_cpu / svc.resources.cpu) * 100.0;
                if cpu_pct >= 90.0 {
                    let next_cpu = round_cpu(svc.resources.cpu * 1.5);
                    findings.push(Finding {
                        id: format!("cpu-saturated:{name}"),
                        severity: Severity::Warning,
                        category: Category::Performance,
                        resource: Some(name.clone()),
                        title: format!("Service {name:?} is running at {cpu_pct:.0}% of reserved CPU"),
                        detail: format!("Average usage is {avg_cpu:.2} vCPU vs {:.2} vCPU reserved.", svc.resources.cpu),
                        remediation: format!("Raise services.{name}.resources.cpu to {next_cpu} or add replicas."),
                        estimated_monthly_savings: None,
                        fix: Some(SpecFix {
                            label: format!("Raise CPU to {next_cpu} vCPU"),
                            edits: vec![FieldEdit {
                                resource: name.clone(),
                                field: "resources.cpu".into(),
                                value: Value::from(next_cpu),
                            }],
                        }),
                    });
                }

                // Right-sizing opportunity: significantly over-provisioned CPU or memory.
                let avg_mem_mb = if !mem_vals_mb.is_empty() {
                    mem_vals_mb.iter().sum::<f64>() / mem_vals_mb.len() as f64
                } else {
                    mem_limit_mb
                };
                let mem_pct = if mem_limit_mb > 0.0 { (avg_mem_mb / mem_limit_mb) * 100.0 } else { 100.0 };
                if svc.replicas > 0 && svc.resources.cpu >= 0.5 && cpu_pct < 15.0 && mem_pct < 40.0 {
                    let suggested_cpu = round_cpu(svc.resources.cpu * 0.5);
                    let suggested_mem_mb = (mem_limit_mb * 0.5).max(128.0);
                    let suggested_mem_str = format_mem_size(suggested_mem_mb.ceil() as u64);
                    let current_cost = input.prices.monthly(
                        svc.resources.cpu * f64::from(svc.replicas),
                        mem_limit_mb * f64::from(svc.replicas),
                        0.0,
                    );
                    let right_cost = input.prices.monthly(
                        suggested_cpu * f64::from(svc.replicas),
                        suggested_mem_mb * f64::from(svc.replicas),
                        0.0,
                    );
                    let savings = round_cents((current_cost - right_cost).max(0.0));
                    if savings >= 1.0 {
                        findings.push(Finding {
                            id: format!("rightsize:{name}"),
                            severity: Severity::Info,
                            category: Category::Cost,
                            resource: Some(name.clone()),
                            title: format!("Service {name:?} is over-provisioned ({cpu_pct:.0}% CPU, {mem_pct:.0}% mem)"),
                            detail: format!(
                                "Reserved {:.2} vCPU / {:.0}Mi x{} but using {:.2} vCPU / {:.0}Mi on average.",
                                svc.resources.cpu, mem_limit_mb, svc.replicas, avg_cpu, avg_mem_mb
                            ),
                            remediation: format!(
                                "Right-size to {suggested_cpu} vCPU / {suggested_mem_str} to save ~{savings:.2} {CURRENCY}/month."
                            ),
                            estimated_monthly_savings: Some(savings),
                            fix: Some(SpecFix {
                                label: format!("Right-size to {suggested_cpu} vCPU / {suggested_mem_str}"),
                                edits: vec![
                                    FieldEdit {
                                        resource: name.clone(),
                                        field: "resources.cpu".into(),
                                        value: Value::from(suggested_cpu),
                                    },
                                    FieldEdit {
                                        resource: name.clone(),
                                        field: "resources.memory".into(),
                                        value: Value::String(suggested_mem_str),
                                    },
                                ],
                            }),
                        });
                    }
                }
            }
        }
    }

    // 3. Databases: durability, backups, PITR.
    for (name, db) in &app.spec.databases {
        if db.backup.is_none() {
            findings.push(Finding {
                id: format!("db-no-backup:{name}"),
                severity: Severity::Warning,
                category: Category::DataSafety,
                resource: Some(name.clone()),
                title: format!("Database {name:?} has no off-host S3 backup"),
                detail: "Local btrfs snapshots stay on the same host and will not survive a host disk failure.".into(),
                remediation: format!("Configure databases.{name}.backup pointing to an S3 bucket."),
                estimated_monthly_savings: None,
                fix: None,
            });
        } else if db.engine == Engine::Postgres
            && !db.backup.as_ref().is_some_and(|b| b.point_in_time)
        {
            findings.push(Finding {
                id: format!("db-no-pitr:{name}"),
                severity: Severity::Info,
                category: Category::DataSafety,
                resource: Some(name.clone()),
                title: format!("PostgreSQL database {name:?} does not have point-in-time recovery enabled"),
                detail: "Scheduled dumps leave a recovery gap between backup runs.".into(),
                remediation: format!("Set databases.{name}.backup.pointInTime: true for continuous WAL archiving."),
                estimated_monthly_savings: None,
                fix: Some(SpecFix {
                    label: "Enable pointInTime: true".into(),
                    edits: vec![FieldEdit {
                        resource: name.clone(),
                        field: "backup.pointInTime".into(),
                        value: Value::Bool(true),
                    }],
                }),
            });
        }
    }

    // 4. Volumes: disk saturation and detached volumes.
    for vol in input.volumes {
        if vol.state == "detached" {
            let savings = round_cents(input.prices.monthly(0.0, 0.0, vol.size_mb as f64));
            findings.push(Finding {
                id: format!("vol-detached:{}", vol.name),
                severity: Severity::Info,
                category: Category::Cost,
                resource: Some(vol.name.clone()),
                title: format!("Detached volume {:?} ({} MiB) is still reserved", vol.name, vol.size_mb),
                detail: "Detached volumes are preserved after removal from the spec and continue consuming disk quota.".into(),
                remediation: "Archive any needed data and remove the detached volume if no longer required.".into(),
                estimated_monthly_savings: if savings > 0.0 { Some(savings) } else { None },
                fix: None,
            });
        } else if let Some(used_mb) = vol.used_mb {
            if vol.size_mb > 0 {
                let pct = (used_mb / vol.size_mb as f64) * 100.0;
                if pct >= 92.0 {
                    findings.push(Finding {
                        id: format!("vol-full:{}", vol.name),
                        severity: Severity::Critical,
                        category: Category::DataSafety,
                        resource: Some(vol.name.clone()),
                        title: format!("Volume {:?} is {pct:.0}% full", vol.name),
                        detail: format!("{used_mb:.0} MiB used out of {} MiB.", vol.size_mb),
                        remediation: format!("Increase storage size for {:?} immediately to prevent write failures.", vol.name),
                        estimated_monthly_savings: None,
                        fix: None,
                    });
                } else if pct >= 80.0 {
                    findings.push(Finding {
                        id: format!("vol-high:{}", vol.name),
                        severity: Severity::Warning,
                        category: Category::DataSafety,
                        resource: Some(vol.name.clone()),
                        title: format!("Volume {:?} is {pct:.0}% full", vol.name),
                        detail: format!("{used_mb:.0} MiB used out of {} MiB.", vol.size_mb),
                        remediation: format!("Plan a storage expansion for {:?} soon.", vol.name),
                        estimated_monthly_savings: None,
                        fix: None,
                    });
                }
            }
        }
    }

    // 5. Secrets hygiene: missing required secrets & unused stored secrets.
    let declared_secrets: BTreeSet<&str> = app.spec.secrets.iter().map(String::as_str).collect();
    for secret in &declared_secrets {
        if !input.stored_secrets.contains(*secret) {
            findings.push(Finding {
                id: format!("secret-missing:{secret}"),
                severity: Severity::Critical,
                category: Category::Security,
                resource: None,
                title: format!("Declared secret {secret:?} has no value stored"),
                detail: "spec.secrets lists this secret, but it has not been set for the project.".into(),
                remediation: format!("Set {secret} in the Secrets tab or via `fyrtal secrets {}`.", input.project),
                estimated_monthly_savings: None,
                fix: None,
            });
        }
    }
    for stored in input.stored_secrets {
        if !declared_secrets.contains(stored.as_str()) {
            findings.push(Finding {
                id: format!("secret-unused:{stored}"),
                severity: Severity::Info,
                category: Category::Security,
                resource: None,
                title: format!("Stored secret {stored:?} is not referenced in spec.secrets"),
                detail: "Unreferenced secrets linger in storage without being injected into any pod.".into(),
                remediation: format!("Remove {stored:?} if obsolete, or list it in spec.secrets."),
                estimated_monthly_savings: None,
                fix: None,
            });
        }
    }

    // 6. TLS certificates & public hostnames.
    for h in input.hostnames {
        if h.state == "failed" {
            findings.push(Finding {
                id: format!("tls-failed:{}", h.hostname),
                severity: Severity::Critical,
                category: Category::Security,
                resource: Some(h.service.clone()),
                title: format!("TLS certificate failed for {}", h.hostname),
                detail: h.error.clone().unwrap_or_else(|| "ACME issuance failed.".into()),
                remediation: "Verify DNS A/AAAA/CNAME records in the hostname panel.".into(),
                estimated_monthly_savings: None,
                fix: None,
            });
        } else if let Some(days) = h.days_until_expiry {
            if days < 14.0 {
                findings.push(Finding {
                    id: format!("tls-expiring:{}", h.hostname),
                    severity: if days < 5.0 { Severity::Critical } else { Severity::Warning },
                    category: Category::Security,
                    resource: Some(h.service.clone()),
                    title: format!("TLS certificate for {} expires in {:.0} days", h.hostname, days.max(0.0)),
                    detail: "Automatic renewal normally runs 30 days before expiry.".into(),
                    remediation: "Inspect ACME renewal errors and verify DNS delegation.".into(),
                    estimated_monthly_savings: None,
                    fix: None,
                });
            }
        }
    }

    // 7. Recent job failures.
    for job in input.latest_jobs {
        if job.state == "failed" {
            findings.push(Finding {
                id: format!("job-failed:{}", job.job),
                severity: Severity::Warning,
                category: Category::Reliability,
                resource: Some(job.job.clone()),
                title: format!("Last run of job {:?} failed", job.job),
                detail: job.message.clone().unwrap_or_else(|| "Job exited with a non-zero status.".into()),
                remediation: format!("Open the job run log in the console for {:?}.", job.job),
                estimated_monthly_savings: None,
                fix: None,
            });
        }
    }

    // Sort critical -> warning -> info, then by id for deterministic output.
    findings.sort_by(|a, b| a.severity.cmp(&b.severity).then_with(|| a.id.cmp(&b.id)));

    let critical = findings.iter().filter(|f| f.severity == Severity::Critical).count();
    let warning = findings.iter().filter(|f| f.severity == Severity::Warning).count();
    let info = findings.iter().filter(|f| f.severity == Severity::Info).count();
    let total_monthly_savings = round_cents(
        findings.iter().filter_map(|f| f.estimated_monthly_savings).sum(),
    );
    let penalty = (critical * 20 + warning * 8 + info * 2).min(100);
    let score = (100 - penalty) as u8;

    DoctorReport {
        project: input.project.to_string(),
        revision: input.revision,
        score,
        grade: grade_for(score),
        summary: Summary {
            critical,
            warning,
            info,
            total_monthly_savings,
            currency: CURRENCY,
        },
        findings,
    }
}

fn pod_observation_from_status(id: String, service: String, st: &Value) -> PodObservation {
    let usage = st.get("usage");
    let memory_bytes = usage
        .and_then(|u| u.get("memory_mb"))
        .and_then(Value::as_f64)
        .filter(|mb| mb.is_finite() && *mb >= 0.0)
        .map(|mb| (mb * 1024.0 * 1024.0).round() as u64)
        .or_else(|| usage.and_then(|u| u.get("memory_bytes")).and_then(Value::as_u64));
    PodObservation {
        id,
        service,
        phase: st.get("phase").and_then(Value::as_str).unwrap_or("unknown").to_string(),
        health: st.get("health").and_then(Value::as_str).unwrap_or("unknown").to_string(),
        restarts: st.get("restarts").and_then(Value::as_i64).unwrap_or(0),
        last_exit_reason: st.get("last_exit_reason").and_then(Value::as_str).map(String::from),
        cpu_used: usage.and_then(|u| u.get("cpu")).and_then(Value::as_f64),
        memory_bytes,
    }
}

fn volume_observation_from_status(name: String, state: String, size_mb: i64, st: Option<&Value>) -> VolumeObservation {
    let used_mb = st
        .and_then(|v| v.get("used_mb"))
        .and_then(Value::as_f64)
        .or_else(|| {
            st.and_then(|v| v.get("used_bytes"))
                .and_then(Value::as_f64)
                .map(|b| b / (1024.0 * 1024.0))
        });
    VolumeObservation {
        name,
        state,
        size_mb,
        used_mb,
    }
}

/// Runs Fyrtal Doctor against a live project in Postgres + `Live` memory.
pub async fn diagnose_project(state: &AppState, org: Uuid, name: &str) -> ApiResult<DoctorReport> {
    let pid = project_id(state, org, name).await?;
    let row = sqlx::query(
        "SELECT p.revision, r.spec
         FROM projects p
         LEFT JOIN revisions r ON r.project_id = p.id AND r.number = p.revision
         WHERE p.id = $1",
    )
    .bind(pid)
    .fetch_one(&state.pool)
    .await?;
    let revision: i32 = row.get("revision");
    let Some(spec_text) = row.get::<Option<String>, _>("spec") else {
        return Err(ApiError::new(StatusCode::CONFLICT, "project has no running spec yet"));
    };
    let app = Application::parse(&spec_text)
        .map_err(|e| ApiError::with_problems(StatusCode::UNPROCESSABLE_ENTITY, "running spec cannot be parsed", e.0))?;

    // Pods (preferring live in-memory telemetry).
    let pod_rows = sqlx::query("SELECT id, service, status FROM pods WHERE project_id = $1 AND state = 'active'")
        .bind(pid)
        .fetch_all(&state.pool)
        .await?;
    let mut pods = Vec::with_capacity(pod_rows.len());
    for r in pod_rows {
        let id: String = r.get("id");
        let service: String = r.get("service");
        let st = state
            .live
            .pod(&id)
            .map(|(v, _)| v)
            .or_else(|| r.get::<Option<Value>, _>("status"))
            .unwrap_or(Value::Null);
        pods.push(pod_observation_from_status(id, service, &st));
    }

    // Volumes.
    let vol_rows = sqlx::query("SELECT name, state, size_mb, status FROM volumes WHERE project_id = $1")
        .bind(pid)
        .fetch_all(&state.pool)
        .await?;
    let volumes: Vec<VolumeObservation> = vol_rows
        .into_iter()
        .map(|r| {
            let st: Option<Value> = r.get("status");
            volume_observation_from_status(r.get("name"), r.get("state"), r.get("size_mb"), st.as_ref())
        })
        .collect();

    // Hostnames / TLS certs.
    let host_rows = sqlx::query(
        "SELECT hostname, service, state, error,
                extract(epoch FROM not_after - now())::double precision / 86400.0 AS days_left
         FROM hostnames WHERE project_id = $1",
    )
    .bind(pid)
    .fetch_all(&state.pool)
    .await?;
    let hostnames: Vec<HostnameObservation> = host_rows
        .into_iter()
        .map(|r| HostnameObservation {
            hostname: r.get("hostname"),
            service: r.get("service"),
            state: r.get("state"),
            error: r.get("error"),
            days_until_expiry: r.get("days_left"),
        })
        .collect();

    // Stored secrets.
    let stored_secrets: BTreeSet<String> = sqlx::query("SELECT name FROM secrets WHERE project_id = $1")
        .bind(pid)
        .fetch_all(&state.pool)
        .await?
        .into_iter()
        .map(|r| r.get("name"))
        .collect();

    // Latest run per job.
    let job_rows = sqlx::query(
        "SELECT DISTINCT ON (job) job, state, message
         FROM job_runs WHERE project_id = $1
         ORDER BY job, id DESC",
    )
    .bind(pid)
    .fetch_all(&state.pool)
    .await?;
    let latest_jobs: Vec<JobObservation> = job_rows
        .into_iter()
        .map(|r| JobObservation {
            job: r.get("job"),
            state: r.get("state"),
            message: r.get("message"),
        })
        .collect();

    Ok(diagnose(&DoctorInput {
        project: name,
        revision,
        app: &app,
        prices: state.prices,
        pods: &pods,
        volumes: &volumes,
        hostnames: &hostnames,
        stored_secrets: &stored_secrets,
        latest_jobs: &latest_jobs,
    }))
}

async fn project_doctor(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult<Json<DoctorReport>> {
    let (_actor, org) = user(&state, &headers, READ).await?;
    let report = diagnose_project(&state, org, &name).await?;
    Ok(Json(report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cost::PROPOSED;

    #[test]
    fn scores_perfect_production_spec_as_a() {
        let yaml = "
apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: shop
spec:
  zone: fsn1
  secrets: [APP_KEY]
  services:
    web:
      image: ghcr.io/acme/web:1
      port: 8080
      replicas: 2
      public: true
      health: { path: /healthz }
      resources: { cpu: 0.5, memory: 512Mi }
";
        let app = Application::parse(yaml).unwrap();
        let pods = vec![
            PodObservation {
                id: "web-0".into(),
                service: "web".into(),
                phase: "running".into(),
                health: "healthy".into(),
                restarts: 0,
                last_exit_reason: None,
                cpu_used: Some(0.25),
                memory_bytes: Some(256 * 1024 * 1024),
            },
            PodObservation {
                id: "web-1".into(),
                service: "web".into(),
                phase: "running".into(),
                health: "healthy".into(),
                restarts: 0,
                last_exit_reason: None,
                cpu_used: Some(0.25),
                memory_bytes: Some(256 * 1024 * 1024),
            },
        ];
        let secrets: BTreeSet<String> = ["APP_KEY".into()].into_iter().collect();
        let report = diagnose(&DoctorInput {
            project: "shop",
            revision: 3,
            app: &app,
            prices: PROPOSED,
            pods: &pods,
            volumes: &[],
            hostnames: &[],
            stored_secrets: &secrets,
            latest_jobs: &[],
        });
        assert_eq!(report.score, 100);
        assert_eq!(report.grade, "A");
        assert!(report.findings.is_empty());
    }

    #[test]
    fn detects_oom_spof_missing_secret_overprovisioning_and_no_backup() {
        let yaml = "
apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: shop
spec:
  zone: fsn1
  secrets: [MISSING_KEY]
  services:
    web:
      image: ghcr.io/acme/web:1
      port: 8080
      replicas: 1
      public: true
      uses: [main]
      resources: { cpu: 2.0, memory: 2Gi }
  databases:
    main:
      engine: postgres
      storage: 20Gi
";
        let app = Application::parse(yaml).unwrap();
        let pods = vec![PodObservation {
            id: "web-0".into(),
            service: "web".into(),
            phase: "running".into(),
            health: "healthy".into(),
            restarts: 1,
            last_exit_reason: Some("oom".into()),
            cpu_used: Some(0.05),
            memory_bytes: Some(128 * 1024 * 1024),
        }];
        let secrets = BTreeSet::new();
        let report = diagnose(&DoctorInput {
            project: "shop",
            revision: 1,
            app: &app,
            prices: PROPOSED,
            pods: &pods,
            volumes: &[],
            hostnames: &[],
            stored_secrets: &secrets,
            latest_jobs: &[],
        });
        assert!(report.score < 60);
        assert!(report.findings.iter().any(|f| f.id == "pod-oom:web-0" && f.fix.is_some()));
        assert!(report.findings.iter().any(|f| f.id == "secret-missing:MISSING_KEY"));
        assert!(report.findings.iter().any(|f| f.id == "spof:web" && f.fix.is_some()));
        assert!(report.findings.iter().any(|f| f.id == "db-no-backup:main"));
        assert!(report.findings.iter().any(|f| f.id == "rightsize:web" && f.fix.is_some()));
        assert!(report.summary.total_monthly_savings > 10.0);
    }

    #[test]
    fn service_used_only_by_function_is_not_flagged_as_orphan() {
        let yaml = "
apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: hooks
spec:
  zone: fsn1
  services:
    internal-api:
      image: ghcr.io/acme/api:1
      port: 8080
      health: { path: /healthz }
  functions:
    webhook:
      image: ghcr.io/acme/webhook:1
      public: true
      uses: [internal-api]
";
        let app = Application::parse(yaml).unwrap();
        let report = diagnose(&DoctorInput {
            project: "hooks",
            revision: 1,
            app: &app,
            prices: PROPOSED,
            pods: &[],
            volumes: &[],
            hostnames: &[],
            stored_secrets: &BTreeSet::new(),
            latest_jobs: &[],
        });
        assert!(!report.findings.iter().any(|f| f.id == "orphan:internal-api"));
    }

    #[test]
    fn parses_live_supervisor_memory_mb_and_agent_used_mb_telemetry() {
        let yaml = "
apiVersion: fyrtal/v1alpha1
kind: Application
metadata:
  name: shop
spec:
  zone: fsn1
  services:
    hot:
      image: ghcr.io/acme/hot:1
      port: 8080
      replicas: 2
      public: true
      health: { path: /healthz }
      resources: { cpu: 0.5, memory: 256Mi }
    idle:
      image: ghcr.io/acme/idle:1
      port: 8080
      replicas: 2
      public: true
      health: { path: /healthz }
      resources: { cpu: 2.0, memory: 2Gi }
";
        let app = Application::parse(yaml).unwrap();
        // Exact JSON shape emitted by fyrtal-supervisor/src/stats.rs (`usage.memory_mb`).
        let pods = vec![
            pod_observation_from_status(
                "hot-0".into(),
                "hot".into(),
                &serde_json::json!({
                    "phase": "running",
                    "health": "healthy",
                    "restarts": 0,
                    "usage": { "cpu": 0.2, "memory_mb": 230.0 }
                }),
            ),
            pod_observation_from_status(
                "idle-0".into(),
                "idle".into(),
                &serde_json::json!({
                    "phase": "running",
                    "health": "healthy",
                    "restarts": 0,
                    "usage": { "cpu": 0.05, "memory_mb": 128.0 }
                }),
            ),
        ];
        // Exact JSON shape emitted by fyrtal-agent/src/volumes.rs (`used_mb`).
        let volumes = vec![
            volume_observation_from_status("main".into(), "attached".into(), 1000, Some(&serde_json::json!({ "used_mb": 950 }))),
            volume_observation_from_status("cache".into(), "attached".into(), 1000, Some(&serde_json::json!({ "used_mb": 840 }))),
        ];
        let report = diagnose(&DoctorInput {
            project: "shop",
            revision: 1,
            app: &app,
            prices: PROPOSED,
            pods: &pods,
            volumes: &volumes,
            hostnames: &[],
            stored_secrets: &BTreeSet::new(),
            latest_jobs: &[],
        });
        assert!(report.findings.iter().any(|f| f.id == "mem-pressure:hot"));
        assert!(report.findings.iter().any(|f| f.id == "rightsize:idle"));
        assert!(report.findings.iter().any(|f| f.id == "vol-full:main"));
        assert!(report.findings.iter().any(|f| f.id == "vol-high:cache"));
    }
}
