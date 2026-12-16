//! Billing: what an organization owes for what its projects reserved.
//!
//! Nothing is metered. Every change to a project's reservation is recorded
//! with its time (`usage_periods`, written by a trigger), and an amount is
//! those periods multiplied by prices. A whole calendar month at an unchanged
//! reservation costs exactly the monthly price, whether the month has 28 days
//! or 31; part of a month costs that part.
//!
//! An invoice covers one calendar month and is issued after it has ended.
//! Once written it is never recomputed: it keeps its lines, the prices behind
//! them, and who it is from and to. Credit an organization holds is taken off
//! first. How the rest is paid is outside this module: an operator records
//! that it was, by bank transfer or otherwise, or a card is charged for it
//! (see `payments.rs`).
//!
//! All amounts are in cents. When the installation names the country its
//! seller is registered in, an invoice carries value added tax by the rules
//! in `tax.rs`; otherwise every amount is net and tax is not mentioned.

use std::collections::BTreeMap;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use fyrtal_spec::cron::{civil_from_days, days_from_civil};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::api::{operator, user, ApiError, ApiResult, AppState, OWNER, READ};
use crate::cost::{Prices, CURRENCY};
use crate::db;

/// What the installation's billing is set to.
pub struct Billing {
    /// Whether invoices are issued and deploys depend on billing being in order.
    /// Reservations are recorded either way, so switching this on later has a history to start from.
    pub enabled: bool,
    /// Who invoices are from, as printed on them: name, address, tax number, how to pay.
    pub seller_text: String,
    /// The member state the seller is registered in and its standard VAT rate in percent.
    pub seller: Option<(String, f64)>,
    /// Where VAT numbers are checked.
    pub vies_url: String,
    pub http: reqwest::Client,
    /// Credit a new organization starts with, in cents.
    pub starting_credit_cents: i64,
    /// The payment provider, where the installation takes cards.
    pub mollie: Option<crate::payments::Mollie>,
}

/// One stretch of time over which a project, or one run of a job, reserved something.
#[derive(Debug, Clone)]
pub struct Period {
    pub project: String,
    pub job: Option<String>,
    pub cpu: f64,
    pub memory_mb: f64,
    pub volume_mb: f64,
    /// Seconds since 1970.
    pub from: f64,
    /// `None` while it still holds.
    pub to: Option<f64>,
}

/// A calendar month, in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Month {
    pub year: i64,
    pub month: u32,
}

impl Month {
    pub fn parse(text: &str) -> Option<Self> {
        let (year, month) = text.split_once('-')?;
        let (year, month): (i64, u32) = (year.parse().ok()?, month.parse().ok()?);
        ((2000..=2200).contains(&year) && (1..=12).contains(&month) && text.len() == 7).then_some(Month { year, month })
    }

    pub fn containing(epoch: f64) -> Self {
        let (year, month, _) = civil_from_days((epoch / 86400.0).floor() as i64);
        Month { year, month }
    }

    pub fn previous(self) -> Self {
        if self.month == 1 {
            Month { year: self.year - 1, month: 12 }
        } else {
            Month { year: self.year, month: self.month - 1 }
        }
    }

    fn next(self) -> Self {
        if self.month == 12 {
            Month { year: self.year + 1, month: 1 }
        } else {
            Month { year: self.year, month: self.month + 1 }
        }
    }

    pub fn start(self) -> f64 {
        (days_from_civil(self.year, self.month, 1) * 86400) as f64
    }

    pub fn end(self) -> f64 {
        self.next().start()
    }

    pub fn label(self) -> String {
        format!("{:04}-{:02}", self.year, self.month)
    }
}

fn cents(amount: f64) -> i64 {
    (amount * 100.0).round() as i64
}

fn euros(cents: i64) -> f64 {
    cents as f64 / 100.0
}

/// One line of an invoice: a project's standing reservation, or its jobs' runs, over the month.
#[derive(Debug, Clone, PartialEq)]
pub struct Line {
    pub project: String,
    pub jobs: bool,
    /// Reserved amounts multiplied by the share of the month they were held:
    /// 1 vCPU for half the month is 0.5.
    pub cpu_months: f64,
    pub memory_gb_months: f64,
    pub volume_gb_months: f64,
    pub cpu_cents: i64,
    pub memory_cents: i64,
    pub volume_cents: i64,
}

impl Line {
    pub fn cents(&self) -> i64 {
        self.cpu_cents + self.memory_cents + self.volume_cents
    }

    fn json(&self) -> Value {
        json!({
            "project": self.project, "kind": if self.jobs { "jobs" } else { "project" },
            "cpu_months": round4(self.cpu_months), "memory_gb_months": round4(self.memory_gb_months), "volume_gb_months": round4(self.volume_gb_months),
            "cost": { "cpu": euros(self.cpu_cents), "memory": euros(self.memory_cents), "volume": euros(self.volume_cents) },
            "amount": euros(self.cents()),
        })
    }
}

fn round4(n: f64) -> f64 {
    (n * 10_000.0).round() / 10_000.0
}

/// What the periods come to within `month`, counted up to `until` (the
/// month's end for an invoice, now for a month still going on). Each amount
/// is rounded to cents once, per line and resource, so the lines add up to
/// the total a person sees.
pub fn lines(periods: &[Period], month: Month, until: f64, prices: &Prices) -> Vec<Line> {
    let (start, end) = (month.start(), month.end());
    let until = until.clamp(start, end);
    let length = end - start;
    let mut sums: BTreeMap<(String, bool), (f64, f64, f64)> = BTreeMap::new();
    for p in periods {
        let held = (p.to.unwrap_or(until).min(until) - p.from.max(start)).max(0.0);
        if held <= 0.0 {
            continue;
        }
        let share = held / length;
        let sum = sums.entry((p.project.clone(), p.job.is_some())).or_default();
        sum.0 += p.cpu * share;
        sum.1 += p.memory_mb / 1024.0 * share;
        sum.2 += p.volume_mb / 1024.0 * share;
    }
    sums.into_iter()
        .map(|((project, jobs), (cpu, memory, volume))| Line {
            project,
            jobs,
            cpu_months: cpu,
            memory_gb_months: memory,
            volume_gb_months: volume,
            cpu_cents: cents(cpu * prices.cpu),
            memory_cents: cents(memory * prices.memory_gb),
            volume_cents: cents(volume * prices.volume_gb),
        })
        // A reservation held for seconds rounds to nothing and is not worth a line.
        .filter(|line| line.cents() > 0)
        .collect()
}

/// Asks VIES whether a VAT number exists. `None` when it could not be asked:
/// the register of a member state is often away for a while, and that must
/// neither confirm a number nor reject it.
async fn check_vat(billing: &Billing, country: &str, number: &str) -> (Option<bool>, Option<String>) {
    let asked = billing
        .http
        .post(&billing.vies_url)
        .json(&json!({ "countryCode": crate::tax::vat_prefix(country), "vatNumber": number }))
        .send()
        .await;
    let Ok(answer) = asked else {
        return (None, None);
    };
    if !answer.status().is_success() {
        return (None, None);
    }
    let Ok(body) = answer.json::<Value>().await else {
        return (None, None);
    };
    // An answer without a verdict is an error from the member state's side.
    let Some(valid) = body["valid"].as_bool() else {
        return (None, None);
    };
    let name = body["name"].as_str().filter(|n| !n.trim().is_empty() && *n != "---").map(str::to_string);
    (Some(valid), name)
}

/// The VAT number in an organization's details with what is known about it,
/// asking VIES when it was never confirmed either way.
async fn settled_vat(billing: &Billing, details: &Value) -> Value {
    let mut vat = details["vat"].clone();
    let (Some(country), Some(number)) = (details["country"].as_str(), vat["number"].as_str()) else {
        return Value::Null;
    };
    if vat["valid"].is_null() && crate::tax::EU.contains(&country) {
        let (valid, name) = check_vat(billing, country, number).await;
        vat["valid"] = json!(valid);
        if name.is_some() {
            vat["name"] = json!(name);
        }
    }
    vat
}

fn now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

async fn periods(tx: &mut Transaction<'_, Postgres>, org: Uuid, month: Month) -> Result<Vec<Period>, sqlx::Error> {
    Ok(sqlx::query(
        "SELECT project, job, cpu, memory_mb, volume_mb, extract(epoch FROM from_at)::double precision AS from_at,
                extract(epoch FROM to_at)::double precision AS to_at
         FROM usage_periods WHERE org_id = $1 AND from_at < to_timestamp($3) AND (to_at IS NULL OR to_at > to_timestamp($2))",
    )
    .bind(org)
    .bind(month.start())
    .bind(month.end())
    .fetch_all(&mut **tx)
    .await?
    .iter()
    .map(|r| Period {
        project: r.get("project"),
        job: r.get("job"),
        cpu: r.get("cpu"),
        memory_mb: r.get::<i64, _>("memory_mb") as f64,
        volume_mb: r.get::<i64, _>("volume_mb") as f64,
        from: r.get("from_at"),
        to: r.get("to_at"),
    })
    .collect())
}

async fn credit(tx: &mut Transaction<'_, Postgres>, org: Uuid) -> Result<i64, sqlx::Error> {
    Ok(sqlx::query("SELECT COALESCE(sum(cents), 0)::bigint FROM credits WHERE org_id = $1").bind(org).fetch_one(&mut **tx).await?.get(0))
}

/// Gives a new organization its starting credit, if the installation gives one.
pub async fn welcome(tx: &mut Transaction<'_, Postgres>, state: &AppState, org: Uuid) -> Result<(), sqlx::Error> {
    if state.billing.starting_credit_cents > 0 {
        sqlx::query("INSERT INTO credits (org_id, cents, note, created_by) VALUES ($1, $2, 'starting credit', 'the installation')")
            .bind(org)
            .bind(state.billing.starting_credit_cents)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

/// Whether the organization may deploy. With billing on, an organization
/// other than the operators' needs to have said who its invoices go to, and
/// must not be held for unpaid ones. What already runs is never stopped by this.
pub async fn may_deploy(tx: &mut Transaction<'_, Postgres>, state: &AppState, org: Uuid) -> ApiResult<()> {
    if !state.billing.enabled {
        return Ok(());
    }
    let row = sqlx::query("SELECT operator, suspended, billing FROM organizations WHERE id = $1").bind(org).fetch_one(&mut **tx).await?;
    if row.get::<bool, _>("operator") {
        return Ok(());
    }
    if row.get::<bool, _>("suspended") {
        return Err(ApiError::new(
            StatusCode::PAYMENT_REQUIRED,
            "deploys are on hold for this organization because an invoice is unpaid; what runs keeps running. See the Billing tab",
        ));
    }
    let details: Value = row.get("billing");
    let filled = |key: &str| details[key].as_str().is_some_and(|v| !v.trim().is_empty());
    // With tax on, the country decides what an invoice has to charge.
    if !(filled("name") && filled("address") && (state.billing.seller.is_none() || filled("country"))) {
        return Err(ApiError::new(
            StatusCode::PAYMENT_REQUIRED,
            "before the first deploy, say who the invoices go to: an owner fills that in on the organization's Billing tab",
        ));
    }
    Ok(())
}

fn invoice_summary(r: &sqlx::postgres::PgRow) -> Value {
    json!({
        "number": r.get::<String, _>("number"), "period": r.get::<String, _>("period"), "state": r.get::<String, _>("state"),
        "currency": r.get::<String, _>("currency"),
        "subtotal": euros(r.get("subtotal_cents")), "credit": euros(r.get("credit_cents")), "total": euros(r.get("total_cents")),
        // What is left after credit, the tax on it, and its rate in percent.
        "net": euros(r.get::<i64, _>("subtotal_cents") - r.get::<i64, _>("credit_cents")),
        "vat": euros(r.get("vat_cents")), "vat_rate": r.get::<f64, _>("vat_rate"),
        "issued_at": r.get::<f64, _>("issued"), "settled_at": r.get::<Option<f64>, _>("settled"),
        "settled_note": r.get::<Option<String>, _>("settled_note"),
    })
}

const INVOICE: &str = "SELECT i.number, i.period, i.state, i.currency, i.subtotal_cents, i.credit_cents, i.total_cents, i.vat_cents, i.vat_rate, i.content, i.settled_note,
           extract(epoch FROM i.issued_at)::double precision AS issued, extract(epoch FROM i.settled_at)::double precision AS settled,
           o.name AS organization
    FROM invoices i JOIN organizations o ON o.id = i.org_id";

/// Writes the invoice of one organization for one month, unless there is one
/// already or nothing was reserved. Returns its number.
async fn issue_for(state: &AppState, org: Uuid, month: Month) -> ApiResult<Option<String>> {
    // Asked before the invoice is written, not while rows are held: a VAT number that
    // could not be checked when it was entered gets one more chance to be confirmed.
    let known: Value = sqlx::query("SELECT billing FROM organizations WHERE id = $1").bind(org).fetch_one(&state.pool).await?.get(0);
    let vat = settled_vat(&state.billing, &known).await;
    let mut tx = state.pool.begin().await?;
    // Held while the invoice is written, so two passes cannot both take the same credit.
    let o = sqlx::query("SELECT name, billing FROM organizations WHERE id = $1 FOR UPDATE").bind(org).fetch_one(&mut *tx).await?;
    let mut details: Value = o.get("billing");
    // Persist the VIES verdict so future invoices do not re-query indefinitely.
    if !vat.is_null() && vat["number"] == details["vat"]["number"] && vat["valid"] != details["vat"]["valid"] {
        details["vat"] = vat.clone();
        sqlx::query("UPDATE organizations SET billing = $2 WHERE id = $1").bind(org).bind(&details).execute(&mut *tx).await?;
    }
    let exists = sqlx::query("SELECT 1 FROM invoices WHERE org_id = $1 AND period = $2 AND state <> 'void'")
        .bind(org)
        .bind(month.label())
        .fetch_optional(&mut *tx)
        .await?
        .is_some();
    if exists {
        return Ok(None);
    }
    let lines = lines(&periods(&mut tx, org, month).await?, month, month.end(), &state.prices);
    let subtotal: i64 = lines.iter().map(Line::cents).sum();
    if subtotal == 0 {
        return Ok(None);
    }
    // Credit is a reduction of the price, so tax is charged on what is left.
    let applied = credit(&mut tx, org).await?.clamp(0, subtotal);
    let net = subtotal - applied;
    let tax = state.billing.seller.as_ref().map(|(seller, rate)| {
        let buyer = details["country"].as_str().unwrap_or(seller);
        // Only a number that is still the one checked counts as confirmed.
        let confirmed = vat["valid"] == json!(true) && vat["number"] == details["vat"]["number"];
        (seller, crate::tax::treatment(seller, *rate, buyer, confirmed))
    });
    let (vat_rate, vat_cents) = tax.as_ref().map(|(_, t)| (t.rate, crate::tax::vat_cents(net, t.rate))).unwrap_or((0.0, 0));
    let total = net + vat_cents;
    // Ten digits, counted up one by one with none left out.
    let count: String = sqlx::query("UPDATE platform SET value = (value::bigint + 1)::text WHERE key = 'invoice_counter' RETURNING value")
        .fetch_one(&mut *tx)
        .await?
        .get(0);
    let number = format!("{:0>10}", count);
    let content = json!({
        "from": state.billing.seller_text,
        "to": { "organization": o.get::<String, _>("name"), "details": details, "vat": vat },
        "tax": tax.as_ref().map(|(seller, t)| json!({ "kind": t.kind.as_str(), "rate": t.rate, "note": t.note, "seller_country": seller })),
        "lines": lines.iter().map(Line::json).collect::<Vec<_>>(),
        "prices": { "cpu": state.prices.cpu, "memory_gb": state.prices.memory_gb, "volume_gb": state.prices.volume_gb },
    });
    sqlx::query(
        "INSERT INTO invoices (number, org_id, period, state, currency, subtotal_cents, credit_cents, total_cents, content, settled_at, settled_note, vat_cents, vat_rate)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, CASE WHEN $8 = 0 THEN now() END, CASE WHEN $8 = 0 THEN 'covered by credit' END, $10, $11)",
    )
    .bind(&number)
    .bind(org)
    .bind(month.label())
    // Nothing left to pay is paid.
    .bind(if total == 0 { "paid" } else { "open" })
    .bind(CURRENCY)
    .bind(subtotal)
    .bind(applied)
    .bind(total)
    .bind(content)
    .bind(vat_cents)
    .bind(vat_rate)
    .execute(&mut *tx)
    .await?;
    if applied > 0 {
        sqlx::query("INSERT INTO credits (org_id, cents, note, invoice, created_by) VALUES ($1, $2, $3, $4, 'the installation')")
            .bind(org)
            .bind(-applied)
            .bind(format!("applied to invoice {number}"))
            .bind(&number)
            .execute(&mut *tx)
            .await?;
    }
    let organization: String = o.get("name");
    let link = state.mail.link("/#/organization/invoices");
    let mut recipients = crate::accounts::owner_emails(&mut tx, org).await?;
    if let Some(extra) = details["email"].as_str().and_then(crate::accounts::valid_email) {
        if !recipients.contains(&extra) {
            recipients.push(extra);
        }
    }
    let total_text = format!("{:.2} {CURRENCY}", euros(total));
    for to in recipients {
        state.mail.queue(&mut tx, &to, crate::mail::Message::invoice(&organization, &number, &month.label(), &total_text, &link)).await?;
    }
    tx.commit().await?;
    state.mail.wake();
    Ok(Some(number))
}

/// Issues the invoices of a month for every customer organization that has none yet.
pub async fn issue(state: &AppState, month: Month) -> ApiResult<Vec<String>> {
    if month.end() > now() {
        return Err(ApiError::new(StatusCode::CONFLICT, format!("{} has not ended yet; an invoice covers a whole month", month.label())));
    }
    let orgs: Vec<Uuid> = sqlx::query("SELECT id FROM organizations WHERE NOT operator ORDER BY created_at")
        .fetch_all(&state.pool)
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    let mut issued = Vec::new();
    for org in orgs {
        if let Some(number) = issue_for(state, org, month).await? {
            // With a card on file the invoice is charged as it is issued.
            crate::payments::charge_issued(state, org, &number).await;
            issued.push(number);
        }
    }
    Ok(issued)
}

/// Issues last month's invoices once the month has turned. Safe to repeat: an invoice is written once.
pub async fn run(state: AppState) {
    if !state.billing.enabled {
        return;
    }
    loop {
        match issue(&state, Month::containing(now()).previous()).await {
            Ok(issued) if !issued.is_empty() => eprintln!("fyrtal-control: issued {} invoices: {}", issued.len(), issued.join(", ")),
            Ok(_) => {}
            Err(e) => eprintln!("fyrtal-control: cannot issue invoices: {}", e.message()),
        }
        if let Err(e) = over_budget(&state).await {
            eprintln!("fyrtal-control: cannot look at budgets: {e}");
        }
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
}

/// Tells the owners of every organization whose month has passed the budget they set. Once a month each.
pub async fn over_budget(state: &AppState) -> Result<(), sqlx::Error> {
    let month = Month::containing(now());
    let orgs = sqlx::query("SELECT id, name, budget_cents FROM organizations WHERE budget_cents IS NOT NULL AND NOT operator").fetch_all(&state.pool).await?;
    for o in orgs {
        let (org, name, budget): (Uuid, String, i64) = (o.get(0), o.get(1), o.get(2));
        let mut tx = state.pool.begin().await?;
        let so_far: i64 = lines(&periods(&mut tx, org, month).await?, month, now(), &state.prices).iter().map(Line::cents).sum();
        let sent = if so_far > budget {
            crate::notify::tell(
                &mut tx,
                org,
                &format!("budget:{}", month.label()),
                // Longer than any month: the next notice belongs to the next month's key.
                60 * 24 * 62,
                crate::notify::Audience::Owners,
                format!("{name} has passed its budget for {}", month.label()),
                format!(
                    "What {name} reserved in {} has come to {:.2} {CURRENCY} so far, above the {:.2} {CURRENCY} set as the month's budget. Nothing is stopped by that.\n\nThe month so far, line by line:\n\n{}",
                    month.label(),
                    euros(so_far),
                    euros(budget),
                    state.mail.link("/#/organization/billing")
                ),
            )
            .await?
        } else {
            false
        };
        tx.commit().await?;
        if sent {
            state.mail.wake();
        }
    }
    Ok(())
}

/// The organization's own billing: the month so far, credit, invoices.
async fn overview(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, READ).await?;
    // Whoever comes back from the payment page lands here: what is under way is finished first.
    crate::payments::refresh(&state, org).await;
    let payments = crate::payments::summary(&state, org).await;
    let mut tx = state.pool.begin().await?;
    let o = sqlx::query(
        "SELECT o.billing, o.suspended, o.budget_cents,
                COALESCE((SELECT sum(cpu) FROM projects WHERE org_id = o.id), 0)::double precision AS cpu,
                COALESCE((SELECT sum(memory_mb) FROM projects WHERE org_id = o.id), 0)::double precision AS memory_mb,
                COALESCE((SELECT sum(volume_mb) FROM projects WHERE org_id = o.id), 0)::double precision AS volume_mb
         FROM organizations o WHERE o.id = $1",
    )
    .bind(org)
    .fetch_one(&mut *tx)
    .await?;
    let month = Month::containing(now());
    let so_far = lines(&periods(&mut tx, org, month).await?, month, now(), &state.prices);
    let so_far_cents: i64 = so_far.iter().map(Line::cents).sum();
    let invoices: Vec<Value> = sqlx::query(sqlx::AssertSqlSafe(format!("{INVOICE} WHERE i.org_id = $1 ORDER BY i.issued_at DESC LIMIT 36")))
        .bind(org)
        .fetch_all(&mut *tx)
        .await?
        .iter()
        .map(invoice_summary)
        .collect();
    let unpaid: i64 = sqlx::query("SELECT COALESCE(sum(total_cents), 0)::bigint FROM invoices WHERE org_id = $1 AND state = 'open'")
        .bind(org)
        .fetch_one(&mut *tx)
        .await?
        .get(0);
    let budget: Option<i64> = o.get("budget_cents");
    Ok(Json(json!({
        "enabled": state.billing.enabled && !actor.operator,
        // Whether invoices carry value added tax, and for a seller where.
        "tax": state.billing.seller.as_ref().map(|(country, rate)| json!({ "seller_country": country, "rate": rate })),
        "currency": CURRENCY,
        "prices": { "cpu": state.prices.cpu, "memory_gb": state.prices.memory_gb, "volume_gb": state.prices.volume_gb },
        "details": o.get::<Value, _>("billing"),
        "suspended": o.get::<bool, _>("suspended"),
        "credit": euros(credit(&mut tx, org).await?),
        "unpaid": euros(unpaid),
        "budget": budget.map(euros),
        "over_budget": budget.is_some_and(|b| so_far_cents > b),
        "month": {
            "period": month.label(),
            "so_far": euros(so_far_cents),
            "lines": so_far.iter().map(Line::json).collect::<Vec<_>>(),
            // What a whole month costs at what is reserved right now.
            "at_this_rate": state.prices.monthly(o.get("cpu"), o.get("memory_mb"), o.get("volume_mb")),
        },
        "invoices": invoices,
        "payments": payments,
    })))
}

#[derive(Deserialize)]
struct Details {
    name: String,
    address: String,
    /// Two letters, such as DE. Decides the tax on invoices.
    #[serde(default)]
    country: String,
    #[serde(default)]
    vat_id: String,
    #[serde(default)]
    email: String,
    /// An amount a month should stay under; the console warns above it. Nothing is stopped.
    #[serde(default)]
    budget: Option<f64>,
}

async fn set_details(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<Details>) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, OWNER).await?;
    let clean = |text: &str, most: usize| text.trim().chars().filter(|c| !c.is_control() || *c == '\n').take(most).collect::<String>();
    let (name, address) = (clean(&body.name, 200), clean(&body.address, 600));
    if name.is_empty() || address.is_empty() {
        return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "an invoice needs a name and an address to be made out to"));
    }
    if body.budget.is_some_and(|b| !(0.0..=10_000_000.0).contains(&b)) {
        return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "a budget is an amount that is not negative, or nothing"));
    }
    let country = body.country.trim().to_ascii_uppercase();
    if state.billing.seller.is_some() && !crate::tax::is_country(&country) {
        return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "the country decides the tax on an invoice; give it as two letters, such as DE"));
    }
    // A VAT number is checked with the EU's register at once. One that could
    // not be checked is kept and checked again when the next invoice is written.
    let given = clean(&body.vat_id, 40);
    let vat = if given.is_empty() {
        Value::Null
    } else {
        let number = crate::tax::vat_number(&country, &given)
            .ok_or_else(|| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "that does not look like a VAT number; write it as on your own invoices, such as DE123456789"))?;
        let (valid, registered) = if crate::tax::EU.contains(&country.as_str()) && state.billing.seller.is_some() {
            check_vat(&state.billing, &country, &number).await
        } else {
            (None, None)
        };
        json!({ "number": number, "valid": valid, "name": registered })
    };
    let shown = if vat.is_null() { String::new() } else { format!("{}{}", crate::tax::vat_prefix(&country), vat["number"].as_str().unwrap_or_default()) };
    let details = json!({ "name": name, "address": address, "country": country, "vat_id": shown, "vat": vat, "email": clean(&body.email, 254) });
    let mut tx = state.pool.begin().await?;
    sqlx::query("UPDATE organizations SET billing = $2, budget_cents = $3 WHERE id = $1")
        .bind(org)
        .bind(&details)
        .bind(body.budget.map(cents))
        .execute(&mut *tx)
        .await?;
    db::audit(&mut tx, Some(actor.token_id), &actor.name, "billing.details", &actor.org_name, json!({ "name": name })).await?;
    tx.commit().await?;
    Ok(Json(details))
}

/// One invoice in full. An organization reads its own; operators read any.
async fn invoice(State(state): State<AppState>, headers: HeaderMap, Path(number): Path<String>) -> ApiResult<Json<Value>> {
    let (actor, org) = user(&state, &headers, READ).await?;
    let row = sqlx::query(sqlx::AssertSqlSafe(format!("{INVOICE} WHERE i.number = $1 AND (i.org_id = $2 OR $3)")))
        .bind(&number)
        .bind(org)
        .bind(actor.operator && actor.role == "owner")
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no invoice {number:?}")))?;
    let mut answer = invoice_summary(&row);
    answer["organization"] = json!(row.get::<String, _>("organization"));
    answer["content"] = row.get("content");
    Ok(Json(answer))
}

// ---------- for operators ----------

async fn all_invoices(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    operator(&state, &headers).await?;
    let invoices: Vec<Value> = sqlx::query(sqlx::AssertSqlSafe(format!("{INVOICE} ORDER BY i.issued_at DESC LIMIT 500")))
        .fetch_all(&state.pool)
        .await?
        .iter()
        .map(|r| {
            let mut one = invoice_summary(r);
            one["organization"] = json!(r.get::<String, _>("organization"));
            one
        })
        .collect();
    Ok(Json(json!({ "invoices": invoices })))
}

#[derive(Deserialize)]
struct IssueBody {
    /// A month that has ended, as `2026-11`.
    period: String,
}

/// Issues a month's invoices now instead of waiting for the hourly pass.
async fn issue_now(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<IssueBody>) -> ApiResult<Json<Value>> {
    let actor = operator(&state, &headers).await?;
    let month = Month::parse(&body.period).ok_or_else(|| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "a period is a year and a month, such as 2026-11"))?;
    // What the hourly pass does besides issuing, done now as well.
    over_budget(&state).await?;
    let issued = issue(&state, month).await?;
    let mut tx = state.pool.begin().await?;
    db::audit(&mut tx, Some(actor.token_id), &actor.name, "invoice.issue", &month.label(), json!({ "issued": issued })).await?;
    tx.commit().await?;
    Ok(Json(json!({ "period": month.label(), "issued": issued })))
}

#[derive(Deserialize, Default)]
struct NoteBody {
    #[serde(default)]
    note: String,
}

/// Ends an open invoice as paid or as void. Voiding gives back the credit it had taken.
async fn settle(state: &AppState, headers: &HeaderMap, number: &str, how: &str, note: &str) -> ApiResult<Json<Value>> {
    let actor = operator(state, headers).await?;
    let mut tx = state.pool.begin().await?;
    let pending = sqlx::query("SELECT 1 FROM payments WHERE invoice = $1 AND status NOT IN ('paid', 'failed', 'canceled', 'expired') LIMIT 1")
        .bind(number)
        .fetch_optional(&mut *tx)
        .await?
        .is_some();
    if pending {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!("invoice {number} has a card payment in progress; wait for it to finish before settling manually"),
        ));
    }
    let row = sqlx::query("UPDATE invoices SET state = $2, settled_at = now(), settled_note = $3 WHERE number = $1 AND state = 'open' RETURNING org_id, credit_cents")
        .bind(number)
        .bind(how)
        .bind(note.trim())
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, format!("there is no open invoice {number:?}")))?;
    let (org, taken): (Uuid, i64) = (row.get(0), row.get(1));
    if how == "void" && taken > 0 {
        sqlx::query("INSERT INTO credits (org_id, cents, note, invoice, created_by) VALUES ($1, $2, $3, $4, $5)")
            .bind(org)
            .bind(taken)
            .bind(format!("given back: invoice {number} was voided"))
            .bind(number)
            .bind(&actor.name)
            .execute(&mut *tx)
            .await?;
    }
    db::audit(&mut tx, Some(actor.token_id), &actor.name, &format!("invoice.{how}"), number, json!({ "note": note.trim() })).await?;
    tx.commit().await?;
    Ok(Json(json!({ "number": number, "state": how })))
}

async fn mark_paid(State(state): State<AppState>, headers: HeaderMap, Path(number): Path<String>, body: Option<Json<NoteBody>>) -> ApiResult<Json<Value>> {
    settle(&state, &headers, &number, "paid", &body.map(|b| b.0.note).unwrap_or_default()).await
}

async fn mark_void(State(state): State<AppState>, headers: HeaderMap, Path(number): Path<String>, body: Option<Json<NoteBody>>) -> ApiResult<Json<Value>> {
    settle(&state, &headers, &number, "void", &body.map(|b| b.0.note).unwrap_or_default()).await
}

#[derive(Deserialize)]
struct CreditBody {
    /// In the installation's currency; negative takes credit away.
    amount: f64,
    #[serde(default)]
    note: String,
}

async fn give_credit(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>, Json(body): Json<CreditBody>) -> ApiResult<Json<Value>> {
    let actor = operator(&state, &headers).await?;
    if !body.amount.is_finite() || !(-1_000_000.0..=1_000_000.0).contains(&body.amount) {
        return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "an amount of credit is a finite number within ±1,000,000"));
    }
    let amount = cents(body.amount);
    if amount == 0 || amount.abs() > 100_000_000 {
        return Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "an amount of credit is a number that is not zero"));
    }
    let mut tx = state.pool.begin().await?;
    let org: Uuid = sqlx::query("SELECT id FROM organizations WHERE name = $1 FOR UPDATE")
        .bind(&name)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no organization named {name:?}")))?
        .get(0);
    if credit(&mut tx, org).await? + amount < 0 {
        return Err(ApiError::new(StatusCode::CONFLICT, "that would take away more credit than the organization has"));
    }
    sqlx::query("INSERT INTO credits (org_id, cents, note, created_by) VALUES ($1, $2, $3, $4)")
        .bind(org)
        .bind(amount)
        .bind(body.note.trim())
        .bind(&actor.name)
        .execute(&mut *tx)
        .await?;
    let balance = credit(&mut tx, org).await?;
    db::audit(&mut tx, Some(actor.token_id), &actor.name, "billing.credit", &name, json!({ "amount": body.amount, "note": body.note.trim() })).await?;
    tx.commit().await?;
    Ok(Json(json!({ "organization": name, "credit": euros(balance) })))
}

#[derive(Deserialize)]
struct HoldBody {
    suspended: bool,
}

/// Puts an organization's deploys on hold, or lifts the hold. Nothing that runs is stopped.
async fn hold(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>, Json(body): Json<HoldBody>) -> ApiResult<Json<Value>> {
    let actor = operator(&state, &headers).await?;
    let mut tx = state.pool.begin().await?;
    let changed = sqlx::query("UPDATE organizations SET suspended = $2 WHERE name = $1 AND NOT operator")
        .bind(&name)
        .bind(body.suspended)
        .execute(&mut *tx)
        .await?;
    if changed.rows_affected() == 0 {
        return Err(ApiError::new(StatusCode::NOT_FOUND, format!("no customer organization named {name:?}")));
    }
    db::audit(&mut tx, Some(actor.token_id), &actor.name, "billing.hold", &name, json!({ "suspended": body.suspended })).await?;
    tx.commit().await?;
    Ok(Json(json!({ "organization": name, "suspended": body.suspended })))
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/billing", get(overview))
        .route("/v1/billing/details", put(set_details))
        .route("/v1/billing/invoices/{number}", get(invoice))
        .route("/v1/invoices", get(all_invoices))
        .route("/v1/invoices/issue", post(issue_now))
        .route("/v1/invoices/{number}/paid", post(mark_paid))
        .route("/v1/invoices/{number}/void", post(mark_void))
        .route("/v1/organizations/{name}/credit", post(give_credit))
        .route("/v1/organizations/{name}/suspended", put(hold))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cost::PROPOSED;

    const NOVEMBER: Month = Month { year: 2026, month: 11 };

    fn held(project: &str, cpu: f64, memory_mb: f64, volume_mb: f64, from: f64, to: Option<f64>) -> Period {
        Period { project: project.to_string(), job: None, cpu, memory_mb, volume_mb, from, to }
    }

    #[test]
    fn months_know_their_bounds() {
        assert_eq!(Month::parse("2026-11"), Some(NOVEMBER));
        for bad in ["2026-13", "2026-0", "26-11", "2026/11", "2026-1", ""] {
            assert_eq!(Month::parse(bad), None, "{bad:?}");
        }
        assert_eq!(NOVEMBER.end() - NOVEMBER.start(), 30.0 * 86400.0);
        assert_eq!(Month { year: 2026, month: 12 }.end(), Month { year: 2027, month: 1 }.start());
        assert_eq!(Month { year: 2027, month: 1 }.previous(), Month { year: 2026, month: 12 });
        assert_eq!(Month::containing(NOVEMBER.start()), NOVEMBER);
        assert_eq!(Month::containing(NOVEMBER.end() - 1.0), NOVEMBER);
        assert_eq!(Month { year: 2028, month: 2 }.end() - Month { year: 2028, month: 2 }.start(), 29.0 * 86400.0);
        assert_eq!(NOVEMBER.label(), "2026-11");
    }

    #[test]
    fn a_whole_month_costs_the_monthly_price_whatever_its_length() {
        // The worked example of BILLING.md: 2.5 vCPU, 4 GB, 50 GB is 66.50 a month.
        for month in [NOVEMBER, Month { year: 2026, month: 12 }, Month { year: 2027, month: 2 }] {
            let all = lines(&[held("shop", 2.5, 4096.0, 51200.0, 0.0, None)], month, month.end(), &PROPOSED);
            assert_eq!(all.len(), 1);
            assert_eq!((all[0].cpu_cents, all[0].memory_cents, all[0].volume_cents), (3000, 2400, 1250), "{month:?}");
            assert_eq!(all[0].cents(), 6650);
        }
    }

    #[test]
    fn part_of_a_month_costs_that_part() {
        let (start, end) = (NOVEMBER.start(), NOVEMBER.end());
        let half = start + 15.0 * 86400.0;
        // Started in the middle of the month.
        assert_eq!(lines(&[held("a", 1.0, 0.0, 0.0, half, None)], NOVEMBER, end, &PROPOSED)[0].cpu_cents, 600);
        // Ended in the middle.
        assert_eq!(lines(&[held("a", 1.0, 0.0, 0.0, 0.0, Some(half))], NOVEMBER, end, &PROPOSED)[0].cpu_cents, 600);
        // Still going on, counted up to now.
        assert_eq!(lines(&[held("a", 1.0, 0.0, 0.0, start, None)], NOVEMBER, start + 3.0 * 86400.0, &PROPOSED)[0].cpu_cents, 120);
        // Entirely outside the month.
        assert!(lines(&[held("a", 1.0, 0.0, 0.0, 0.0, Some(start))], NOVEMBER, end, &PROPOSED).is_empty());
        assert!(lines(&[held("a", 1.0, 0.0, 0.0, end, None)], NOVEMBER, end, &PROPOSED).is_empty());
    }

    #[test]
    fn a_change_in_the_middle_is_two_stretches_on_one_line() {
        let (start, end) = (NOVEMBER.start(), NOVEMBER.end());
        let middle = start + 15.0 * 86400.0;
        let grown = [held("shop", 1.0, 1024.0, 0.0, start, Some(middle)), held("shop", 3.0, 1024.0, 0.0, middle, None)];
        let all = lines(&grown, NOVEMBER, end, &PROPOSED);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].cpu_months, 2.0);
        assert_eq!((all[0].cpu_cents, all[0].memory_cents), (2400, 600));
    }

    #[test]
    fn projects_and_job_runs_get_lines_of_their_own_and_dust_gets_none() {
        let (start, end) = (NOVEMBER.start(), NOVEMBER.end());
        let mut all = vec![held("shop", 1.0, 1024.0, 0.0, start, None), held("blog", 0.5, 512.0, 0.0, start, None)];
        // A job that ran for three hours on half a vCPU and half a GB.
        all.push(Period { job: Some("migrate".into()), ..held("shop", 0.5, 512.0, 0.0, start, Some(start + 3.0 * 3600.0)) });
        // A reservation that lasted two seconds comes to less than a cent.
        all.push(held("oops", 1.0, 1024.0, 0.0, start, Some(start + 2.0)));
        let got = lines(&all, NOVEMBER, end, &PROPOSED);
        let named: Vec<(&str, bool, i64)> = got.iter().map(|l| (l.project.as_str(), l.jobs, l.cents())).collect();
        // 3 h of 720 h: 0.5 x 12 x 3/720 = 2.5 cents, and 0.5 x 6 x 3/720 = 1.25 cents.
        assert_eq!(named, [("blog", false, 900), ("shop", false, 1800), ("shop", true, 4)]);
    }
}
