//! Support: customers write to the people who run the installation, and are answered.
//!
//! A ticket belongs to an organization and is a subject with a thread of
//! messages under it. Every member of the organization sees its tickets and
//! may write in them, so a question is not stuck with whoever asked it. On the
//! other side is anyone who belongs to the organization that runs the
//! installation.
//!
//! A ticket is always someone's turn: `open` waits for support, `answered`
//! waits for the customer, `closed` waits for nobody. Writing in a ticket
//! hands the turn over, so a closed ticket is reopened by writing in it.
//!
//! The installation sends no email, so nobody is notified: the console shows
//! each side how many tickets wait for it.
//!
//! Operators cannot look into a customer's project. When a ticket names one,
//! the project's state at that moment is kept with it, so the person
//! answering sees what the customer saw.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::api::{user, Actor, ApiError, ApiResult, AppState, READ};
use crate::mail::Message;

const MAX_SUBJECT: usize = 200;
const MAX_BODY: usize = 20_000;
/// Tickets one organization may have open at once.
const MAX_OPEN: i64 = 50;

pub const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS tickets (
        id          bigserial PRIMARY KEY,
        org_id      uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
        subject     text NOT NULL,
        project     text,
        context     jsonb,
        state       text NOT NULL DEFAULT 'open',
        created_by  text NOT NULL,
        created_at  timestamptz NOT NULL DEFAULT now(),
        updated_at  timestamptz NOT NULL DEFAULT now()
    )",
    "CREATE INDEX IF NOT EXISTS tickets_org ON tickets (org_id, updated_at DESC)",
    "CREATE TABLE IF NOT EXISTS ticket_messages (
        id            bigserial PRIMARY KEY,
        ticket_id     bigint NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
        author        text NOT NULL,
        from_support  boolean NOT NULL,
        body          text NOT NULL,
        created_at    timestamptz NOT NULL DEFAULT now()
    )",
];

fn bad(message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, message)
}

/// Text as a person typed it: line breaks kept, other control characters dropped.
fn text(input: &str, most: usize, what: &str) -> ApiResult<String> {
    let cleaned: String = input.trim().chars().filter(|c| !c.is_control() || *c == '\n').collect();
    if cleaned.is_empty() {
        return Err(bad(format!("{what} is empty")));
    }
    if cleaned.chars().count() > most {
        return Err(bad(format!("{what} is longer than {most} characters")));
    }
    Ok(cleaned)
}

/// Owners of the organization that runs the installation answer tickets.
fn is_support(actor: &Actor) -> bool {
    actor.operator && actor.role == "owner"
}

const TICKET: &str = "SELECT t.id, t.org_id, t.subject, t.project, t.context, t.state, t.created_by, o.name AS organization,
           extract(epoch FROM t.created_at)::double precision AS created, extract(epoch FROM t.updated_at)::double precision AS updated,
           (SELECT count(*) FROM ticket_messages m WHERE m.ticket_id = t.id) AS messages
    FROM tickets t JOIN organizations o ON o.id = t.org_id";

fn summary(r: &sqlx::postgres::PgRow) -> Value {
    json!({
        "id": r.get::<i64, _>("id"), "subject": r.get::<String, _>("subject"), "project": r.get::<Option<String>, _>("project"),
        "state": r.get::<String, _>("state"), "organization": r.get::<String, _>("organization"),
        "created_by": r.get::<String, _>("created_by"), "created_at": r.get::<f64, _>("created"), "updated_at": r.get::<f64, _>("updated"),
        "messages": r.get::<i64, _>("messages"),
    })
}

/// How many tickets wait for the caller's side: for support, every open one;
/// for a customer, the answered ones of the organization.
pub async fn waiting(state: &AppState, actor: &Actor, org: Uuid) -> ApiResult<i64> {
    let row = if is_support(actor) {
        sqlx::query("SELECT count(*) FROM tickets WHERE state = 'open'").fetch_one(&state.pool).await?
    } else {
        sqlx::query("SELECT count(*) FROM tickets WHERE org_id = $1 AND state = 'answered'").bind(org).fetch_one(&state.pool).await?
    };
    Ok(row.get(0))
}

/// What the project looked like when the ticket was written, for whoever answers.
async fn snapshot(state: &AppState, org: Uuid, project: &str) -> ApiResult<Option<Value>> {
    let Some(p) = sqlx::query(
        "SELECT p.id, p.revision, p.cpu, p.memory_mb, p.volume_mb, h.name AS host, h.zone
         FROM projects p LEFT JOIN hosts h ON h.id = p.host_id WHERE p.org_id = $1 AND p.name = $2",
    )
    .bind(org)
    .bind(project)
    .fetch_optional(&state.pool)
    .await?
    else {
        return Ok(None);
    };
    let id: Uuid = p.get("id");
    let deploy = sqlx::query("SELECT number, state, phase, reason, message FROM deploys WHERE project_id = $1 ORDER BY id DESC LIMIT 1")
        .bind(id)
        .fetch_optional(&state.pool)
        .await?
        .map(|d| {
            json!({
                "number": d.get::<i32, _>("number"), "state": d.get::<String, _>("state"), "phase": d.get::<String, _>("phase"),
                "reason": d.get::<String, _>("reason"), "message": d.get::<Option<String>, _>("message"),
            })
        });
    let pods: Vec<Value> = sqlx::query("SELECT id, service, state, status FROM pods WHERE project_id = $1 ORDER BY service, id")
        .bind(id)
        .fetch_all(&state.pool)
        .await?
        .iter()
        .map(|r| {
            let status: Option<Value> = r.get("status");
            let field = |k: &str| status.as_ref().and_then(|s| s.get(k)).cloned().unwrap_or(Value::Null);
            json!({
                "id": r.get::<String, _>("id"), "service": r.get::<String, _>("service"), "state": r.get::<String, _>("state"),
                "phase": field("phase"), "health": field("health"), "restarts": field("restarts"),
                "last_exit_reason": field("last_exit_reason"), "error": field("error"),
            })
        })
        .collect();
    Ok(Some(json!({
        "revision": p.get::<i32, _>("revision"), "host": p.get::<Option<String>, _>("host"), "zone": p.get::<Option<String>, _>("zone"),
        "reserved": { "cpu": p.get::<f64, _>("cpu"), "memory_mb": p.get::<i64, _>("memory_mb"), "volume_mb": p.get::<i64, _>("volume_mb") },
        "deploy": deploy, "pods": pods,
    })))
}

#[derive(Deserialize)]
struct ListQuery {
    /// `open`, `answered`, `closed`, or nothing for all.
    #[serde(default)]
    state: Option<String>,
}

/// The tickets of the caller's organization, or for support those of every organization.
async fn list(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<ListQuery>) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, READ).await?;
    let wanted = q.state.filter(|s| matches!(s.as_str(), "open" | "answered" | "closed"));
    // Whoever's turn it is comes first, then the latest.
    let first = if is_support(&actor) { "open" } else { "answered" };
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "{TICKET} WHERE ($1 OR t.org_id = $2) AND ($3::text IS NULL OR t.state = $3)
         ORDER BY (t.state = $4) DESC, (t.state = 'closed'), t.updated_at DESC LIMIT 300"
    )))
    .bind(is_support(&actor))
    .bind(org)
    .bind(wanted)
    .bind(first)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(json!({ "support": is_support(&actor), "tickets": rows.iter().map(summary).collect::<Vec<_>>() })))
}

#[derive(Deserialize)]
struct NewTicket {
    subject: String,
    body: String,
    /// The project it is about, if it is about one.
    #[serde(default)]
    project: Option<String>,
}

async fn create(State(state): State<AppState>, headers: HeaderMap, Json(new): Json<NewTicket>) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, READ).await?;
    let subject = text(&new.subject.replace('\n', " "), MAX_SUBJECT, "the subject")?;
    let body = text(&new.body, MAX_BODY, "the message")?;
    let project = new.project.as_deref().map(str::trim).filter(|p| !p.is_empty());
    let context = match project {
        Some(name) => Some(
            snapshot(&state, org, name)
                .await?
                .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no project named {name:?}")))?,
        ),
        None => None,
    };
    let mut tx = state.pool.begin().await?;
    let open: i64 = sqlx::query("SELECT count(*) FROM tickets WHERE org_id = $1 AND state <> 'closed'").bind(org).fetch_one(&mut *tx).await?.get(0);
    if open >= MAX_OPEN {
        return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS, format!("{MAX_OPEN} tickets are open already; close some, or write in one of them")));
    }
    let id: i64 = sqlx::query("INSERT INTO tickets (org_id, subject, project, context, created_by) VALUES ($1, $2, $3, $4, $5) RETURNING id")
        .bind(org)
        .bind(&subject)
        .bind(project)
        .bind(context)
        .bind(&actor.name)
        .fetch_one(&mut *tx)
        .await?
        .get(0);
    sqlx::query("INSERT INTO ticket_messages (ticket_id, author, from_support, body) VALUES ($1, $2, false, $3)")
        .bind(id)
        .bind(&actor.name)
        .bind(&body)
        .execute(&mut *tx)
        .await?;
    announce(&mut tx, &state, &actor.org_name, &subject, true, id).await?;
    tx.commit().await?;
    state.mail.wake();
    Ok(Json(json!({ "id": id, "subject": subject, "state": "open" })))
}

/// The ticket, if the caller may see it: one of the caller's organization, or any for support.
async fn find(state: &AppState, actor: &Actor, org: Uuid, id: i64) -> ApiResult<sqlx::postgres::PgRow> {
    sqlx::query(sqlx::AssertSqlSafe(format!("{TICKET} WHERE t.id = $1 AND ($2 OR t.org_id = $3)")))
        .bind(id)
        .bind(is_support(actor))
        .bind(org)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no ticket {id}")))
}

async fn show(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, READ).await?;
    let row = find(&state, &actor, org, id).await?;
    let messages: Vec<Value> = sqlx::query(
        "SELECT author, from_support, body, extract(epoch FROM created_at)::double precision AS at FROM ticket_messages WHERE ticket_id = $1 ORDER BY id",
    )
    .bind(id)
    .fetch_all(&state.pool)
    .await?
    .iter()
    .map(|m| {
        json!({
            // A customer sees that support answered, not which of its people did.
            "author": if m.get::<bool, _>("from_support") && !is_support(&actor) { "Support".to_string() } else { m.get::<String, _>("author") },
            "from_support": m.get::<bool, _>("from_support"), "body": m.get::<String, _>("body"), "at": m.get::<f64, _>("at"),
        })
    })
    .collect();
    let mut ticket = summary(&row);
    ticket["messages"] = json!(messages);
    // The state of the project when the ticket was written is for whoever answers.
    if is_support(&actor) {
        ticket["context"] = row.get::<Option<Value>, _>("context").unwrap_or(Value::Null);
    }
    ticket["support"] = json!(is_support(&actor) && row.get::<Uuid, _>("org_id") != org);
    Ok(Json(ticket))
}

#[derive(Deserialize)]
struct Reply {
    body: String,
}

/// Writes in a ticket and hands the turn to the other side.
async fn reply(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<i64>, Json(new): Json<Reply>) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, READ).await?;
    let row = find(&state, &actor, org, id).await?;
    let body = text(&new.body, MAX_BODY, "the message")?;
    // Support answering its own organization's ticket is a customer like any other.
    let from_support = is_support(&actor) && row.get::<Uuid, _>("org_id") != org;
    let next = if from_support { "answered" } else { "open" };
    let mut tx = state.pool.begin().await?;
    sqlx::query("INSERT INTO ticket_messages (ticket_id, author, from_support, body) VALUES ($1, $2, $3, $4)")
        .bind(id)
        .bind(&actor.name)
        .bind(from_support)
        .bind(&body)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE tickets SET state = $2, updated_at = now() WHERE id = $1").bind(id).bind(next).execute(&mut *tx).await?;
    let subject: String = row.get("subject");
    if from_support {
        // To whoever opened it if they still belong to the organization, otherwise to its owners.
        let opened_by: String = row.get("created_by");
        let ticket_org: Uuid = row.get("org_id");
        let person: Option<String> = sqlx::query(
            "SELECT u.email FROM users u JOIN memberships m ON m.user_id = u.id WHERE u.email = $1 AND m.org_id = $2",
        )
        .bind(&opened_by)
        .bind(ticket_org)
        .fetch_optional(&mut *tx)
        .await?
        .map(|r| r.get(0));
        let to = match person {
            Some(email) => vec![email],
            None => crate::accounts::owner_emails(&mut tx, ticket_org).await?,
        };
        let link = state.mail.link(&format!("/#/support/{id}"));
        for address in to {
            state.mail.queue(&mut tx, &address, Message::ticket_answered(&subject, &link)).await?;
        }
    } else {
        announce(&mut tx, &state, &row.get::<String, _>("organization"), &subject, false, id).await?;
    }
    tx.commit().await?;
    state.mail.wake();
    Ok(Json(json!({ "id": id, "state": next })))
}

/// Tells support that a customer wrote.
async fn announce(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, state: &AppState, organization: &str, subject: &str, new: bool, id: i64) -> ApiResult<()> {
    if !state.mail.enabled() {
        return Ok(());
    }
    let to = match &state.support_email {
        Some(address) => vec![address.to_string()],
        None => {
            sqlx::query("SELECT u.email FROM memberships m JOIN users u ON u.id = m.user_id JOIN organizations o ON o.id = m.org_id WHERE o.operator AND m.role = 'owner'")
                .fetch_all(&mut **tx)
                .await?
                .iter()
                .map(|r| r.get(0))
                .collect()
        }
    };
    let link = state.mail.link(&format!("/#/support/{id}"));
    for address in to {
        state.mail.queue(tx, &address, Message::ticket_from_customer(organization, subject, new, &link)).await?;
    }
    Ok(())
}

/// Either side may say a ticket is done.
async fn close(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, READ).await?;
    find(&state, &actor, org, id).await?;
    sqlx::query("UPDATE tickets SET state = 'closed', updated_at = now() WHERE id = $1").bind(id).execute(&state.pool).await?;
    Ok(Json(json!({ "id": id, "state": "closed" })))
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/tickets", get(list).post(create))
        .route("/v1/tickets/{id}", get(show))
        .route("/v1/tickets/{id}/messages", post(reply))
        .route("/v1/tickets/{id}/close", post(close))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_keeps_line_breaks_and_drops_what_does_not_belong() {
        assert_eq!(text("  the deploy\nfails \u{7}here  ", 100, "x").ok().as_deref(), Some("the deploy\nfails here"));
        assert!(text("   \n ", 100, "the message").err().is_some_and(|e| e.message().contains("the message is empty")));
        assert!(text(&"a".repeat(101), 100, "the subject").err().is_some_and(|e| e.message().contains("longer than 100")));
        assert!(text(&"é".repeat(100), 100, "x").is_ok(), "characters are counted, not bytes");
    }
}
