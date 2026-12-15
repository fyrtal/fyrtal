//! Watching the installation itself: hosts that stop reporting, and public
//! certificates that are running out.
//!
//! **A host is down when it has not reported for half a minute.** That is
//! recorded on the host (`down_since`), and every host is told to take in its
//! address lists again, so the pods of the silent host leave them: an edge on
//! another host stops handing connections to them, and so does every caller
//! inside. The same happens the other way when the host reports again. The
//! operators are told both times, and so is every organization with a project
//! there, with which of its services are gone and which still answer from
//! another host.
//!
//! Nothing is moved or restored here. A host that is only cut off still runs
//! its pods, and a second copy of a database must not be started beside it;
//! deciding that is not this loop's to do.
//!
//! One instance of the control plane runs this, the one that leads.

use std::time::{Duration, Instant};

use anyhow::Result;
use serde_json::json;
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::api::AppState;
use crate::{db, notify};

const CHECK_EVERY: Duration = Duration::from_secs(5);
const CERTIFICATES_EVERY: Duration = Duration::from_secs(600);
/// A certificate that could not be renewed is spoken of when it has this long left.
const CERTIFICATE_WARN_DAYS: f64 = 14.0;
/// The same host is not announced as down twice within this many minutes.
const HOST_NOTICE_MINUTES: i32 = 10;

pub async fn run(state: AppState) {
    let mut certificates_at: Option<Instant> = None;
    loop {
        if let Err(e) = hosts(&state).await {
            eprintln!("fyrtal-control: cannot check which hosts report: {e:#}");
        }
        if certificates_at.is_none_or(|at| at.elapsed() >= CERTIFICATES_EVERY) {
            certificates_at = Some(Instant::now());
            if let Err(e) = certificates(&state).await {
                eprintln!("fyrtal-control: cannot check the certificates: {e:#}");
            }
        }
        tokio::time::sleep(CHECK_EVERY).await;
    }
}

/// A period for a sentence: "40 seconds", "3 minutes", "2 hours".
pub fn spell(secs: f64) -> String {
    let secs = secs.max(0.0).round() as u64;
    let (n, unit) = match secs {
        0..=119 => (secs, "second"),
        120..=7199 => (secs / 60, "minute"),
        _ => (secs / 3600, "hour"),
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

/// One organization's project on a host, and what the host's silence does to it.
#[derive(Debug, Default, PartialEq)]
struct Affected {
    org: Uuid,
    project: String,
    /// Services that have no pod in use on a host that reports.
    gone: Vec<String>,
    /// Services that still have one.
    kept: Vec<String>,
}

/// The projects with pods in use on `host`, service by service.
async fn affected(tx: &mut Transaction<'_, Postgres>, host: Uuid) -> Result<Vec<Affected>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT pr.org_id, pr.name AS project, p.service,
                EXISTS (SELECT 1 FROM pods q JOIN hosts h ON h.id = q.host_id
                        WHERE q.project_id = p.project_id AND q.service = p.service AND q.state = 'active'
                          AND q.kind <> 'job' AND q.host_id <> $1 AND h.down_since IS NULL) AS elsewhere
         FROM pods p JOIN projects pr ON pr.id = p.project_id
         WHERE p.host_id = $1 AND p.state = 'active' AND p.kind <> 'job'
         GROUP BY pr.org_id, pr.name, p.project_id, p.service
         ORDER BY pr.name, p.service",
    )
    .bind(host)
    .fetch_all(&mut **tx)
    .await?;
    let mut all: Vec<Affected> = Vec::new();
    for r in &rows {
        let (org, project): (Uuid, String) = (r.get("org_id"), r.get("project"));
        if all.last().is_none_or(|a| a.org != org || a.project != project) {
            all.push(Affected { org, project, ..Default::default() });
        }
        let entry = all.last_mut().expect("pushed above");
        if r.get::<bool, _>("elsewhere") {
            entry.kept.push(r.get("service"));
        } else {
            entry.gone.push(r.get("service"));
        }
    }
    Ok(all)
}

/// What a project's people are told when a host of theirs goes silent.
fn project_notice(a: &Affected, silent: &str, link: &str) -> (String, String) {
    let subject = if a.gone.is_empty() {
        format!("{}: a machine it runs on stopped answering; its services still answer", a.project)
    } else {
        format!("{}: {} not answering, a machine stopped", a.project, a.gone.join(", "))
    };
    let mut body = format!("A machine that runs pods of project {} has not been heard from for {silent}.\n", a.project);
    if !a.gone.is_empty() {
        body.push_str(&format!("\nNot answering until it is back: {}.\n", a.gone.join(", ")));
    }
    if !a.kept.is_empty() {
        body.push_str(&format!("\nStill answering from another machine, with fewer pods: {}.\n", a.kept.join(", ")));
    }
    body.push_str("\nThe people who run the installation have been told. You are told again when the machine is back.\n");
    if !link.is_empty() {
        body.push_str(&format!("\n{link}\n"));
    }
    (subject, body)
}

/// What the operators are told when a host goes silent.
fn operator_notice(host: &str, silent: &str, affected: &[Affected], link: &str) -> (String, String) {
    let gone: Vec<&str> = affected.iter().filter(|a| !a.gone.is_empty()).map(|a| a.project.as_str()).collect();
    let subject = format!("host {host} stopped reporting");
    let mut body = format!(
        "Host {host} has not reported for {silent}. Its pods are out of every address list, so the edges on the other hosts no longer send connections to them.\n\n"
    );
    body.push_str(&match (affected.len(), gone.len()) {
        (0, _) => "No project has a pod in use on it.\n".to_string(),
        (n, 0) => format!("Projects with pods on it: {n}. Each of their services has a pod on another host.\n"),
        (n, _) => format!("Projects with pods on it: {n}. With a service that has no pod anywhere else: {}.\n", gone.join(", ")),
    });
    body.push_str("\nNothing is moved or restored by itself. If the host does not come back, its DNS record for the edge still sends visitors to it until you remove it.\n");
    if !link.is_empty() {
        body.push_str(&format!("\n{link}\n"));
    }
    (subject, body)
}

/// Marks hosts that went silent and hosts that report again, and tells everyone concerned.
async fn hosts(state: &AppState) -> Result<()> {
    let mut tx = state.pool.begin().await?;
    // A host that registered and never reported counts from when it registered.
    let down = sqlx::query(
        "UPDATE hosts SET down_since = now()
         WHERE down_since IS NULL AND COALESCE(last_seen_at, created_at) < now() - make_interval(secs => $1)
         RETURNING id, name, extract(epoch FROM now() - COALESCE(last_seen_at, created_at))::double precision AS silent",
    )
    .bind(db::HOST_SEEN_WITHIN_SECS as f64)
    .fetch_all(&mut *tx)
    .await?;
    let back = sqlx::query(
        "UPDATE hosts h SET down_since = NULL
         FROM (SELECT id, down_since FROM hosts
               WHERE down_since IS NOT NULL AND last_seen_at > now() - make_interval(secs => $1) FOR UPDATE) was
         WHERE h.id = was.id
         RETURNING h.id, h.name, extract(epoch FROM now() - was.down_since)::double precision AS away",
    )
    .bind(db::HOST_SEEN_WITHIN_SECS as f64)
    .fetch_all(&mut *tx)
    .await?;
    if down.is_empty() && back.is_empty() {
        return Ok(());
    }
    // Any host may hold an address of a pod on these: all take in their lists again.
    sqlx::query("UPDATE hosts SET generation = generation + 1").execute(&mut *tx).await?;
    db::bump_edge(&mut tx).await?;

    let link = notify::console_link("/#/hosts");
    for r in &down {
        let (id, name): (Uuid, String) = (r.get("id"), r.get("name"));
        let silent = spell(r.get("silent"));
        let affected = affected(&mut tx, id).await?;
        eprintln!("fyrtal-control: host {name} has not reported for {silent}: marked down");
        db::audit(
            &mut tx,
            None,
            "fyrtal",
            "host.down",
            &name,
            json!({
                "projects": affected.iter().map(|a| json!({ "project": a.project, "gone": a.gone, "kept": a.kept })).collect::<Vec<_>>(),
            }),
        )
        .await?;
        let (subject, body) = operator_notice(&name, &silent, &affected, &link);
        notify::tell_operators(&mut tx, &format!("host-down:{name}"), HOST_NOTICE_MINUTES, subject, body).await?;
        for a in &affected {
            let (subject, body) = project_notice(a, &silent, &notify::project_link(&a.project));
            notify::tell(&mut tx, a.org, &format!("host-down:{}:{name}", a.project), HOST_NOTICE_MINUTES, notify::Audience::Builders, subject, body).await?;
        }
    }
    for r in &back {
        let (id, name): (Uuid, String) = (r.get("id"), r.get("name"));
        let away = spell(r.get("away"));
        eprintln!("fyrtal-control: host {name} reports again after {away}");
        db::audit(&mut tx, None, "fyrtal", "host.back", &name, json!({ "away": away })).await?;
        notify::tell_operators(
            &mut tx,
            &format!("host-back:{name}"),
            0,
            format!("host {name} reports again"),
            format!("Host {name} reports again, {away} after it was marked down. Its pods are back in the address lists as they turn healthy.\n\n{link}\n"),
        )
        .await?;
        for a in affected(&mut tx, id).await? {
            notify::tell(
                &mut tx,
                a.org,
                &format!("host-back:{}:{name}", a.project),
                0,
                notify::Audience::Builders,
                format!("{}: the machine is back", a.project),
                format!(
                    "The machine that runs pods of project {} is heard from again, after {away}.\n\n{}\n",
                    a.project,
                    notify::project_link(&a.project)
                ),
            )
            .await?;
        }
    }
    tx.commit().await?;
    state.changed.notify_waiters();
    state.rollout.notify_one();
    notify::wake();
    Ok(())
}

/// Tells of certificates that could not be renewed and have little time left.
async fn certificates(state: &AppState) -> Result<()> {
    let mut tx = state.pool.begin().await?;
    // `error` is set by a failed attempt and cleared by the next one that works:
    // a short-lived certificate that renews as it should is not spoken of.
    let rows = sqlx::query(
        "SELECT hn.hostname, hn.error, pr.name AS project, pr.org_id,
                extract(epoch FROM hn.not_after - now())::double precision / 86400 AS days
         FROM hostnames hn JOIN projects pr ON pr.id = hn.project_id
         WHERE hn.cert_pem IS NOT NULL AND hn.error IS NOT NULL
           AND hn.not_after < now() + make_interval(secs => $1 * 86400)
         ORDER BY hn.hostname",
    )
    .bind(CERTIFICATE_WARN_DAYS)
    .fetch_all(&mut *tx)
    .await?;
    if rows.is_empty() {
        return Ok(());
    }
    for r in &rows {
        let (hostname, project, org): (String, String, Uuid) = (r.get("hostname"), r.get("project"), r.get("org_id"));
        let (subject, body) = certificate_notice(&hostname, &project, r.get("days"), &r.get::<String, _>("error"), &notify::project_link(&project));
        let key = format!("certificate:{hostname}");
        notify::tell(&mut tx, org, &key, 24 * 60, notify::Audience::Owners, subject.clone(), body.clone()).await?;
        notify::tell_operators(&mut tx, &key, 24 * 60, subject, body).await?;
    }
    tx.commit().await?;
    notify::wake();
    Ok(())
}

fn certificate_notice(hostname: &str, project: &str, days: f64, error: &str, link: &str) -> (String, String) {
    let left = if days <= 0.0 {
        "has run out".to_string()
    } else {
        format!("runs out in {}", spell_days(days))
    };
    let subject = format!("the certificate of {hostname} {left} and cannot be renewed");
    let body = format!(
        "The certificate of {hostname}, of project {project}, {left}. The last attempt to renew it failed:\n\n    {error}\n\nIt is tried again by itself. Most often the name no longer points at this installation.\n\n{link}\n"
    );
    (subject, body)
}

fn spell_days(days: f64) -> String {
    if days < 1.0 {
        return "less than a day".to_string();
    }
    let n = days.floor() as u64;
    format!("{n} day{}", if n == 1 { "" } else { "s" })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn affected(gone: &[&str], kept: &[&str]) -> Affected {
        Affected {
            org: Uuid::nil(),
            project: "shop".to_string(),
            gone: gone.iter().map(|s| s.to_string()).collect(),
            kept: kept.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn a_period_is_spelled_in_the_unit_that_fits() {
        assert_eq!(spell(1.0), "1 second");
        assert_eq!(spell(42.4), "42 seconds");
        assert_eq!(spell(119.0), "119 seconds");
        assert_eq!(spell(120.0), "2 minutes");
        assert_eq!(spell(3600.0), "60 minutes");
        assert_eq!(spell(7200.0), "2 hours");
        assert_eq!(spell(-3.0), "0 seconds");
    }

    #[test]
    fn a_project_is_told_which_services_are_gone_and_which_still_answer() {
        let (subject, body) = project_notice(&affected(&["db"], &["web"]), "35 seconds", "https://c/#/projects/shop");
        assert_eq!(subject, "shop: db not answering, a machine stopped");
        assert!(body.contains("Not answering until it is back: db."));
        assert!(body.contains("Still answering from another machine, with fewer pods: web."));
        assert!(body.contains("https://c/#/projects/shop"));

        let (subject, body) = project_notice(&affected(&[], &["web"]), "35 seconds", "");
        assert!(subject.ends_with("its services still answer"));
        assert!(!body.contains("Not answering"));
    }

    #[test]
    fn the_operators_are_told_which_projects_have_nothing_left() {
        let mut other = affected(&[], &["api"]);
        other.project = "blog".to_string();
        let (subject, body) = operator_notice("h2", "31 seconds", &[affected(&["db"], &["web"]), other], "");
        assert_eq!(subject, "host h2 stopped reporting");
        assert!(body.contains("Projects with pods on it: 2. With a service that has no pod anywhere else: shop."));

        let (_, body) = operator_notice("h2", "31 seconds", &[], "");
        assert!(body.contains("No project has a pod in use on it."));
        let (_, body) = operator_notice("h2", "31 seconds", &[affected(&[], &["web"])], "");
        assert!(body.contains("Projects with pods on it: 1. Each of their services has a pod on another host."));
    }

    #[test]
    fn a_certificate_notice_says_how_long_is_left_and_why() {
        let (subject, body) = certificate_notice("shop.example.com", "shop", 3.7, "the name does not resolve", "");
        assert_eq!(subject, "the certificate of shop.example.com runs out in 3 days and cannot be renewed");
        assert!(body.contains("the name does not resolve"));
        assert!(certificate_notice("a.b", "p", 0.4, "x", "").0.contains("less than a day"));
        assert!(certificate_notice("a.b", "p", -1.0, "x", "").0.contains("has run out"));
    }
}
