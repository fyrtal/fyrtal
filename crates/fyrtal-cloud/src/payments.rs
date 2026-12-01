//! Paying by card, through Mollie.
//!
//! Fyrtal works out what is owed and writes the invoice; Mollie takes the
//! money. Card numbers never come here: a customer types them on Mollie's own
//! page and comes back.
//!
//! - **Adding a card** is a payment of nothing that leaves a *mandate* behind:
//!   the customer's consent to be charged again. What is kept of the card is
//!   what an invoice may print: its brand, last four digits and expiry.
//! - **An invoice** is charged against that mandate when it is issued, without
//!   the customer present. Without a card, an owner pays it on Mollie's page.
//! - **What became of a payment** is asked of Mollie, never taken from what a
//!   caller says. Mollie's notice that something changed carries only the
//!   payment's id, and so does a customer coming back from its page; both lead
//!   to the same question to Mollie.
//!
//! Money that is received settles an invoice. It is never recorded as credit:
//! credit lowers the taxable amount, and money paid in advance is taxed
//! differently (see `BILLING.md`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Form, Json, Router};
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::api::{user, ApiError, ApiResult, AppState, OWNER};
use crate::cost::CURRENCY;
use crate::mail::Message;

const MOLLIE: &str = "https://api.mollie.com";
const REFRESH_COOLDOWN: Duration = Duration::from_secs(3);

/// The installation's account at Mollie.
pub struct Mollie {
    key: String,
    /// Where its API is; another address only for tests.
    url: String,
    http: reqwest::Client,
    /// Serializes concurrent payment attempts for the same invoice.
    invoice_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Rate-limits Mollie polling on GET /v1/billing per organization.
    refresh_at: Mutex<HashMap<Uuid, Instant>>,
}

impl Mollie {
    pub fn new(key: &str, url: Option<&str>) -> Result<Self, String> {
        let key = key.trim();
        if !(key.starts_with("test_") || key.starts_with("live_")) {
            return Err("a Mollie API key starts with test_ or live_".to_string());
        }
        let http = reqwest::Client::builder().timeout(std::time::Duration::from_secs(20)).build().map_err(|e| e.to_string())?;
        Ok(Mollie {
            key: key.to_string(),
            url: url.unwrap_or(MOLLIE).trim_end_matches('/').to_string(),
            http,
            invoice_locks: Mutex::default(),
            refresh_at: Mutex::default(),
        })
    }

    fn invoice_lock(&self, number: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self.invoice_locks.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() > 1000 {
            map.retain(|_, lock| Arc::strong_count(lock) > 1);
        }
        map.entry(number.to_string()).or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))).clone()
    }

    fn clear_refresh_cooldown(&self, org: Uuid) {
        self.refresh_at.lock().unwrap_or_else(|e| e.into_inner()).remove(&org);
    }

    /// Whether this is the real Mollie, which will not call an address on this machine back.
    fn is_real(&self) -> bool {
        self.url == MOLLIE
    }

    /// Whether payments made with this key move no money.
    pub fn test_mode(&self) -> bool {
        self.key.starts_with("test_")
    }

    /// One call. An error is Mollie's own sentence about what is wrong.
    async fn call(&self, method: reqwest::Method, path: &str, body: Option<&Value>) -> Result<Value, String> {
        self.call_with_key(method, path, body, None).await
    }

    async fn call_with_key(&self, method: reqwest::Method, path: &str, body: Option<&Value>, idempotency_key: Option<&str>) -> Result<Value, String> {
        let mut request = self.http.request(method, format!("{}{path}", self.url)).bearer_auth(&self.key);
        if let Some(key) = idempotency_key {
            request = request.header("Idempotency-Key", key);
        }
        if let Some(body) = body {
            request = request.json(body);
        }
        let answer = request.send().await.map_err(|e| format!("Mollie cannot be reached: {e}"))?;
        let status = answer.status();
        let text = answer.text().await.unwrap_or_default();
        let json: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        if status.is_success() {
            return Ok(json);
        }
        let detail = json["detail"].as_str().or(json["title"].as_str()).unwrap_or("no reason given");
        Err(format!("Mollie refused ({}): {detail}", status.as_u16()))
    }
}

fn gateway(why: String) -> ApiError {
    ApiError::new(StatusCode::BAD_GATEWAY, why)
}

fn mollie(state: &AppState) -> ApiResult<&Mollie> {
    state.billing.mollie.as_ref().ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "this installation takes no card payments; an invoice says how to pay it"))
}

/// An amount the way Mollie takes it: `12.50`.
fn amount(cents: i64) -> Value {
    json!({ "currency": CURRENCY, "value": format!("{}.{:02}", cents / 100, cents % 100) })
}

/// A payment that will not change any more.
fn is_final(status: &str) -> bool {
    matches!(status, "paid" | "failed" | "canceled" | "expired")
}

/// Where Mollie sends word that a payment changed. The real Mollie refuses an
/// address it cannot reach, so on a developer's machine none is given and the
/// state is asked for when the customer comes back.
fn webhook(state: &AppState, mollie: &Mollie) -> Option<String> {
    let url = state.mail.link("/v1/billing/mollie");
    let local = ["://localhost", "://127.", "://[::1]"].iter().any(|host| url.contains(host));
    (url.starts_with("http") && !(local && mollie.is_real())).then_some(url)
}

/// Where the customer lands after Mollie's page.
fn back(state: &AppState) -> ApiResult<String> {
    let url = state.mail.link("/#/organization/billing");
    if !url.starts_with("http") {
        return Err(ApiError::new(StatusCode::CONFLICT, "the installation does not know its own address; set FYRTAL_CONSOLE_URL"));
    }
    Ok(url)
}

/// Resolves a valid email address for Mollie customer creation, even when called with an API token.
async fn customer_email(state: &AppState, org: Uuid, actor_name: &str) -> ApiResult<String> {
    if let Some(email) = crate::accounts::valid_email(actor_name) {
        return Ok(email);
    }
    let billing: Value = sqlx::query("SELECT billing FROM organizations WHERE id = $1").bind(org).fetch_one(&state.pool).await?.get(0);
    if let Some(email) = billing["email"].as_str().and_then(crate::accounts::valid_email) {
        return Ok(email);
    }
    let owner: Option<String> = sqlx::query(
        "SELECT u.email FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.org_id = $1 AND m.role = 'owner' ORDER BY u.email LIMIT 1",
    )
    .bind(org)
    .fetch_optional(&state.pool)
    .await?
    .map(|r| r.get(0));
    if let Some(email) = owner.as_deref().and_then(crate::accounts::valid_email) {
        return Ok(email);
    }
    Err(ApiError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "set a billing email address on the organization's Billing tab before paying with an API token",
    ))
}

/// The organization as Mollie knows it, made on first use.
async fn customer(state: &AppState, mollie: &Mollie, org: Uuid, email: &str) -> ApiResult<String> {
    let row = sqlx::query("SELECT name, mollie_customer FROM organizations WHERE id = $1").bind(org).fetch_one(&state.pool).await?;
    if let Some(known) = row.get::<Option<String>, _>("mollie_customer") {
        return Ok(known);
    }
    let resolved = customer_email(state, org, email).await?;
    let made = mollie
        .call(reqwest::Method::POST, "/v2/customers", Some(&json!({ "name": row.get::<String, _>("name"), "email": resolved, "metadata": { "organization": org } })))
        .await
        .map_err(gateway)?;
    let id = made["id"].as_str().ok_or_else(|| gateway("Mollie made a customer without an id".to_string()))?.to_string();
    // Two owners at once: the first one stored wins and the other is left unused at Mollie.
    let kept: String = sqlx::query("UPDATE organizations SET mollie_customer = COALESCE(mollie_customer, $2) WHERE id = $1 RETURNING mollie_customer")
        .bind(org)
        .bind(&id)
        .fetch_one(&state.pool)
        .await?
        .get(0);
    Ok(kept)
}

async fn remember(state: &AppState, payment: &Value, org: Uuid, purpose: &str, invoice: Option<&str>, cents: i64, by: &str) -> ApiResult<String> {
    let id = payment["id"].as_str().ok_or_else(|| gateway("Mollie made a payment without an id".to_string()))?.to_string();
    sqlx::query("INSERT INTO payments (id, org_id, purpose, invoice, amount_cents, status, checkout, created_by) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)")
        .bind(&id)
        .bind(org)
        .bind(purpose)
        .bind(invoice)
        .bind(cents)
        .bind(payment["status"].as_str().unwrap_or("open"))
        .bind(payment["_links"]["checkout"]["href"].as_str())
        .bind(by)
        .execute(&state.pool)
        .await?;
    Ok(id)
}

/// Starts adding a card: answers with the page at Mollie where the card is typed in.
async fn add_card(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, OWNER).await?;
    let mollie = mollie(&state)?;
    let customer = customer(&state, mollie, org, &actor.name).await?;
    let mut body = json!({
        // Nothing is taken: this payment exists for the consent it leaves behind.
        "amount": amount(0),
        "description": format!("Card for {}", actor.org_name),
        "customerId": customer,
        "sequenceType": "first",
        "method": "creditcard",
        "redirectUrl": back(&state)?,
        "metadata": { "organization": org, "purpose": "card" },
    });
    if let Some(url) = webhook(&state, mollie) {
        body["webhookUrl"] = json!(url);
    }
    let payment = mollie.call(reqwest::Method::POST, "/v2/payments", Some(&body)).await.map_err(gateway)?;
    let checkout = payment["_links"]["checkout"]["href"].as_str().map(str::to_string);
    remember(&state, &payment, org, "card", None, 0, &actor.name).await?;
    mollie.clear_refresh_cooldown(org);
    let checkout = checkout.ok_or_else(|| gateway("Mollie gave no page to enter the card on".to_string()))?;
    Ok(Json(json!({ "checkout": checkout })))
}

/// Forgets the card here and withdraws the consent at Mollie.
async fn remove_card(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, OWNER).await?;
    let mollie = mollie(&state)?;
    let row = sqlx::query("SELECT mollie_customer, card FROM organizations WHERE id = $1").bind(org).fetch_one(&state.pool).await?;
    let card: Option<Value> = row.get("card");
    let Some(card) = card else {
        return Err(ApiError::new(StatusCode::CONFLICT, "there is no card to remove"));
    };
    if let (Some(customer), Some(mandate)) = (row.get::<Option<String>, _>("mollie_customer"), card["mandate"].as_str()) {
        // A mandate Mollie no longer knows is as good as withdrawn.
        match mollie.call(reqwest::Method::DELETE, &format!("/v2/customers/{customer}/mandates/{mandate}"), None).await {
            Ok(_) => {}
            Err(why) if why.contains("(404)") || why.contains("(410)") => {}
            Err(why) => return Err(gateway(why)),
        }
    }
    let mut tx = state.pool.begin().await?;
    sqlx::query("UPDATE organizations SET card = NULL WHERE id = $1").bind(org).execute(&mut *tx).await?;
    crate::db::audit(&mut tx, Some(actor.token_id), &actor.name, "billing.card-removed", &actor.org_name, json!({ "card": card["label"], "last4": card["last4"] })).await?;
    tx.commit().await?;
    Ok(Json(json!({ "card": null })))
}

/// Has an open invoice paid: against the card if there is one, otherwise on Mollie's page.
/// `by` is who asked; the installation itself when an invoice is charged as it is issued.
pub async fn charge_invoice(state: &AppState, org: Uuid, number: &str, by: &str, email: Option<&str>) -> ApiResult<Value> {
    let mollie = mollie(state)?;
    let lock = mollie.invoice_lock(number);
    let _guard = lock.lock().await;
    let invoice = sqlx::query("SELECT total_cents, state FROM invoices WHERE number = $1 AND org_id = $2")
        .bind(number)
        .bind(org)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no invoice {number:?}")))?;
    let cents: i64 = invoice.get("total_cents");
    if invoice.get::<String, _>("state") != "open" || cents <= 0 {
        return Err(ApiError::new(StatusCode::CONFLICT, format!("invoice {number} has nothing left to pay")));
    }
    // A payment under way is finished first: an invoice is not charged twice.
    let under_way = sqlx::query("SELECT id FROM payments WHERE invoice = $1 AND status NOT IN ('paid', 'failed', 'canceled', 'expired') ORDER BY created_at DESC LIMIT 1")
        .bind(number)
        .fetch_optional(&state.pool)
        .await?;
    if let Some(row) = under_way {
        let id: String = row.get(0);
        apply(state, &id).await?;
        let now = sqlx::query("SELECT status, checkout FROM payments WHERE id = $1").bind(&id).fetch_one(&state.pool).await?;
        let status: String = now.get("status");
        if status == "paid" {
            return Ok(json!({ "status": "paid" }));
        }
        if !is_final(&status) {
            return Ok(json!({ "status": status, "checkout": now.get::<Option<String>, _>("checkout") }));
        }
    }

    let prior: i64 = sqlx::query("SELECT count(*) FROM payments WHERE invoice = $1").bind(number).fetch_one(&state.pool).await?.get(0);
    let idempotency_key = format!("fyrtal-invoice-{number}-{prior}");

    let row = sqlx::query("SELECT mollie_customer, card FROM organizations WHERE id = $1").bind(org).fetch_one(&state.pool).await?;
    let card: Option<Value> = row.get("card");
    let mandate = card.as_ref().and_then(|c| c["mandate"].as_str()).zip(row.get::<Option<String>, _>("mollie_customer"));
    let mut body = json!({
        "amount": amount(cents),
        "description": format!("Invoice {number}"),
        "metadata": { "organization": org, "invoice": number },
    });
    if let Some(url) = webhook(state, mollie) {
        body["webhookUrl"] = json!(url);
    }
    match (&mandate, email) {
        (Some((mandate, customer)), _) => {
            body["customerId"] = json!(customer);
            body["mandateId"] = json!(mandate);
            body["sequenceType"] = json!("recurring");
        }
        (None, Some(email)) => {
            body["customerId"] = json!(customer(state, mollie, org, email).await?);
            body["redirectUrl"] = json!(back(state)?);
        }
        // Nobody is there to type a card in.
        (None, None) => return Err(ApiError::new(StatusCode::CONFLICT, "the organization has no card to charge")),
    }
    let payment = mollie.call_with_key(reqwest::Method::POST, "/v2/payments", Some(&body), Some(&idempotency_key)).await.map_err(gateway)?;
    let id = remember(state, &payment, org, "invoice", Some(number), cents, by).await?;
    mollie.clear_refresh_cooldown(org);
    // A charge against a card may be settled by the time Mollie answers.
    if payment["status"].as_str().is_some_and(is_final) {
        settle(state, &id, &payment).await?;
    }
    let now = sqlx::query("SELECT status, checkout FROM payments WHERE id = $1").bind(&id).fetch_one(&state.pool).await?;
    Ok(json!({ "status": now.get::<String, _>("status"), "checkout": now.get::<Option<String>, _>("checkout").filter(|_| mandate.is_none()) }))
}

async fn pay_invoice(State(state): State<AppState>, headers: HeaderMap, Path(number): Path<String>) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, OWNER).await?;
    Ok(Json(charge_invoice(&state, org, &number, &actor.name, Some(&actor.name)).await?))
}

/// Asks Mollie what became of a payment and acts on the answer. Safe to repeat.
pub async fn apply(state: &AppState, id: &str) -> ApiResult<()> {
    let Some(mollie) = &state.billing.mollie else { return Ok(()) };
    let known = sqlx::query("SELECT status FROM payments WHERE id = $1").bind(id).fetch_optional(&state.pool).await?;
    // Mollie may tell of payments this installation never made; they are none of its business.
    let Some(known) = known else { return Ok(()) };
    if is_final(&known.get::<String, _>("status")) {
        return Ok(());
    }
    let payment = mollie.call(reqwest::Method::GET, &format!("/v2/payments/{id}"), None).await.map_err(gateway)?;
    settle(state, id, &payment).await
}

/// Records a payment's state as Mollie gave it, and what follows from it.
async fn settle(state: &AppState, id: &str, payment: &Value) -> ApiResult<()> {
    let Some(mollie) = &state.billing.mollie else { return Ok(()) };
    let status = payment["status"].as_str().unwrap_or("open").to_string();

    // Fetch mandates from Mollie BEFORE opening the database transaction so we never
    // hold a database connection or row locks across an external HTTP call.
    let pre = sqlx::query("SELECT p.org_id, p.purpose, p.status, o.mollie_customer FROM payments p JOIN organizations o ON o.id = p.org_id WHERE p.id = $1")
        .bind(id)
        .fetch_optional(&state.pool)
        .await?;
    let Some(pre) = pre else { return Ok(()) };
    let prev_status: String = pre.get("status");
    if prev_status == status || is_final(&prev_status) {
        return Ok(());
    }
    let card_mandate: Option<Value> = if pre.get::<String, _>("purpose") == "card" && status == "paid" {
        let customer: Option<String> = pre.get("mollie_customer");
        let mandates = match &customer {
            Some(customer) => mollie.call(reqwest::Method::GET, &format!("/v2/customers/{customer}/mandates"), None).await.map_err(gateway)?,
            None => Value::Null,
        };
        let wanted = payment["mandateId"].as_str();
        let usable = |m: &&Value| m["status"] == "valid" && m["method"] == "creditcard";
        let list = mandates["_embedded"]["mandates"].as_array().cloned().unwrap_or_default();
        list.iter()
            .filter(usable)
            .find(|m| wanted.is_none() || m["id"].as_str() == wanted)
            .or_else(|| list.iter().find(usable))
            .map(|mandate| {
                json!({
                    "mandate": mandate["id"],
                    "label": mandate["details"]["cardLabel"],
                    "last4": mandate["details"]["cardNumber"],
                    "expires": mandate["details"]["cardExpiryDate"],
                    "holder": mandate["details"]["cardHolder"],
                })
            })
    } else {
        None
    };

    let mut tx = state.pool.begin().await?;
    // Only a change is acted on, so two notices of the same thing do it once.
    let changed = sqlx::query(
        "UPDATE payments SET status = $2, updated_at = now() WHERE id = $1 AND status <> $2 AND status NOT IN ('paid', 'failed', 'canceled', 'expired')
         RETURNING org_id, purpose, invoice, amount_cents",
    )
    .bind(id)
    .bind(&status)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = changed else { return Ok(()) };
    let (org, purpose, invoice, cents): (Uuid, String, Option<String>, i64) = (row.get(0), row.get(1), row.get(2), row.get(3));
    let organization: String = sqlx::query("SELECT name FROM organizations WHERE id = $1").bind(org).fetch_one(&mut *tx).await?.get(0);
    let record = "INSERT INTO audit_log (actor_name, action, target, detail, org_id) VALUES ('Mollie', $1, $2, $3, $4)";
    let link = state.mail.link("/#/organization/billing");

    if let Some(card) = &card_mandate {
        sqlx::query("UPDATE organizations SET card = $2 WHERE id = $1").bind(org).bind(card).execute(&mut *tx).await?;
        sqlx::query(record).bind("billing.card-added").bind(&organization).bind(json!({ "card": card["label"], "last4": card["last4"] })).bind(org).execute(&mut *tx).await?;
    }

    if let (true, Some(number)) = (purpose == "invoice", &invoice) {
        let total = format!("{}.{:02} {CURRENCY}", cents / 100, cents % 100);
        if status == "paid" {
            let paid = sqlx::query("UPDATE invoices SET state = 'paid', settled_at = now(), settled_note = $2 WHERE number = $1 AND state = 'open'")
                .bind(number)
                .bind(format!("paid by card ({id})"))
                .execute(&mut *tx)
                .await?
                .rows_affected();
            if paid > 0 {
                // Lift billing hold automatically once no unpaid invoices remain.
                let still_open: i64 = sqlx::query("SELECT count(*) FROM invoices WHERE org_id = $1 AND state = 'open'")
                    .bind(org)
                    .fetch_one(&mut *tx)
                    .await?
                    .get(0);
                if still_open == 0 {
                    sqlx::query("UPDATE organizations SET suspended = false WHERE id = $1 AND suspended")
                        .bind(org)
                        .execute(&mut *tx)
                        .await?;
                }
                sqlx::query(record).bind("invoice.paid").bind(number).bind(json!({ "payment": id, "by": "card" })).bind(org).execute(&mut *tx).await?;
                for owner in crate::accounts::owner_emails(&mut tx, org).await? {
                    state.mail.queue(&mut tx, &owner, Message::payment_received(&organization, number, &total, &link)).await?;
                }
            }
        } else if is_final(&status) {
            sqlx::query(record).bind("invoice.payment-failed").bind(number).bind(json!({ "payment": id, "status": status })).bind(org).execute(&mut *tx).await?;
            for owner in crate::accounts::owner_emails(&mut tx, org).await? {
                state.mail.queue(&mut tx, &owner, Message::payment_failed(&organization, number, &total, &link)).await?;
            }
        }
    }
    tx.commit().await?;
    state.mail.wake();
    Ok(())
}

/// Finishes the organization's payments that are still under way. Called when its
/// billing is looked at: that is where a customer lands after Mollie's page, and it
/// makes the state right even where Mollie's notices cannot arrive.
pub async fn refresh(state: &AppState, org: Uuid) {
    let Some(mollie) = &state.billing.mollie else {
        return;
    };
    {
        let mut recent = mollie.refresh_at.lock().unwrap_or_else(|e| e.into_inner());
        if recent.get(&org).is_some_and(|at| at.elapsed() < REFRESH_COOLDOWN) {
            return;
        }
        if recent.len() > 10_000 {
            recent.retain(|_, at| at.elapsed() < REFRESH_COOLDOWN);
        }
        recent.insert(org, Instant::now());
    }
    let pending = sqlx::query(
        "SELECT id FROM payments WHERE org_id = $1 AND status NOT IN ('paid', 'failed', 'canceled', 'expired') AND created_at > now() - interval '2 days'
         ORDER BY created_at DESC LIMIT 5",
    )
    .bind(org)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();
    for row in pending {
        if let Err(e) = apply(state, &row.get::<String, _>(0)).await {
            eprintln!("fyrtal-control: cannot ask Mollie about a payment: {}", e.message());
        }
    }
}

/// Mollie's notice that a payment changed. It names the payment and nothing
/// else, and anyone can send one, so the state is asked of Mollie. Always
/// answered with success: a failure would only make Mollie repeat the notice.
async fn notice(State(state): State<AppState>, Form(body): Form<HashMap<String, String>>) -> StatusCode {
    let id = body.get("id").map(String::as_str).unwrap_or_default();
    if id.starts_with("tr_") && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        if let Err(e) = apply(&state, id).await {
            eprintln!("fyrtal-control: cannot ask Mollie about payment {id}: {}", e.message());
        }
    }
    StatusCode::OK
}

/// Charges an invoice that was just issued, if the organization has a card.
/// Failing is not an error of issuing: the invoice stays open and an owner is told.
pub async fn charge_issued(state: &AppState, org: Uuid, number: &str) {
    if state.billing.mollie.is_none() {
        return;
    }
    let has_card: bool = sqlx::query("SELECT card IS NOT NULL FROM organizations WHERE id = $1").bind(org).fetch_one(&state.pool).await.map(|r| r.get(0)).unwrap_or(false);
    if !has_card {
        return;
    }
    match charge_invoice(state, org, number, "the installation", None).await {
        Ok(_) => {}
        // Nothing was charged, so nothing has to be taken back; the invoice says what is owed.
        Err(e) if e.status() == StatusCode::CONFLICT => {}
        Err(e) => eprintln!("fyrtal-control: cannot charge invoice {number}: {}", e.message()),
    }
}

/// What the billing page shows about paying by card.
pub async fn summary(state: &AppState, org: Uuid) -> Value {
    let Some(mollie) = &state.billing.mollie else {
        return json!({ "enabled": false });
    };
    let card: Option<Value> = sqlx::query("SELECT card FROM organizations WHERE id = $1").bind(org).fetch_one(&state.pool).await.ok().and_then(|r| r.get(0));
    let latest: HashMap<String, String> = sqlx::query("SELECT DISTINCT ON (invoice) invoice, status FROM payments WHERE org_id = $1 AND invoice IS NOT NULL ORDER BY invoice, created_at DESC")
        .bind(org)
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default()
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    json!({
        "enabled": true,
        "test": mollie.test_mode(),
        "card": card.map(|c| json!({ "label": c["label"], "last4": c["last4"], "expires": c["expires"] })),
        // The state of the latest attempt to pay each invoice.
        "invoices": latest,
    })
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/billing/card", post(add_card).delete(remove_card))
        .route("/v1/billing/invoices/{number}/pay", post(pay_invoice))
        .route("/v1/billing/mollie", post(notice))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amounts_are_written_the_way_mollie_reads_them() {
        assert_eq!(amount(0), json!({ "currency": "EUR", "value": "0.00" }));
        assert_eq!(amount(5), json!({ "currency": "EUR", "value": "0.05" }));
        assert_eq!(amount(1250), json!({ "currency": "EUR", "value": "12.50" }));
        assert_eq!(amount(123456), json!({ "currency": "EUR", "value": "1234.56" }));
    }

    #[test]
    fn only_a_real_looking_key_is_taken() {
        assert!(Mollie::new("test_abc", None).is_ok_and(|m| m.test_mode() && m.is_real()));
        assert!(Mollie::new(" live_abc ", Some("http://stub:1/")).is_ok_and(|m| !m.test_mode() && !m.is_real() && m.url == "http://stub:1"));
        assert!(Mollie::new("sk_live_abc", None).is_err());
        assert!(["paid", "failed", "canceled", "expired"].into_iter().all(is_final));
        assert!(!["open", "pending", "authorized"].into_iter().any(is_final));
    }
}
