//! Email: an outbox in the database, and a sender that empties it over SMTP.
//!
//! Whatever causes a message writes it to the outbox in the same transaction
//! as the change it reports, so a message is neither lost nor sent for
//! something that did not happen. The sender tries each message until the
//! mail server takes it, with growing pauses, and gives up after a day.
//!
//! Without a mail server configured nothing is queued, and everything that
//! leans on email works as it did before: links are handed over by people.

use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use sqlx::{Postgres, Row, Transaction};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Notify;

use crate::api::AppState;

/// A message is tried this often before it is given up on: about a day.
const MAX_ATTEMPTS: i32 = 30;
/// The longest pause between two attempts.
const MAX_PAUSE_MINUTES: i32 = 60;
/// One conversation with the mail server may take this long.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Security {
    /// No encryption: a relay on the same machine, or a test.
    Plain,
    /// Starts plain and switches to TLS before anything else is said.
    StartTls,
    /// TLS from the first byte.
    Tls,
}

/// Where mail is handed in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Smtp {
    host: String,
    port: u16,
    security: Security,
    login: Option<(String, String)>,
}

impl Smtp {
    /// `smtps://user:password@host[:465]` for TLS from the start,
    /// `smtp+tls://user:password@host[:587]` for STARTTLS, and
    /// `smtp://host[:25]` for no encryption at all. Characters in the user
    /// name and password that mean something in a URL are written as `%xx`.
    pub fn parse(url: &str) -> Result<Self> {
        let (scheme, rest) = url.split_once("://").ok_or_else(|| anyhow!("a mail server is written as smtps://user:password@host"))?;
        let (security, default_port) = match scheme {
            "smtps" => (Security::Tls, 465),
            "smtp+tls" => (Security::StartTls, 587),
            "smtp" => (Security::Plain, 25),
            other => bail!("{other}:// is not a way to reach a mail server; use smtps://, smtp+tls:// or smtp://"),
        };
        let rest = rest.trim_end_matches('/');
        let (login, address) = match rest.rsplit_once('@') {
            Some((login, address)) => {
                let (user, password) = login.split_once(':').ok_or_else(|| anyhow!("the mail server's login is written as user:password"))?;
                (Some((percent_decode(user)?, percent_decode(password)?)), address)
            }
            None => (None, rest),
        };
        let (host, port) = match address.rsplit_once(':') {
            Some((host, port)) if !host.is_empty() && !port.contains(']') => (host, port.parse().context("the mail server's port is not a number")?),
            _ => (address, default_port),
        };
        if host.is_empty() {
            bail!("the mail server has no host name");
        }
        if login.is_some() && security == Security::Plain {
            bail!("a password is not sent to a mail server without encryption; use smtps:// or smtp+tls://");
        }
        Ok(Smtp { host: host.to_string(), port, security, login })
    }
}

fn percent_decode(text: &str) -> Result<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = text.get(i + 1..i + 3).ok_or_else(|| anyhow!("a % in the mail server's login must be followed by two hexadecimal digits"))?;
            out.push(u8::from_str_radix(hex, 16).context("a % in the mail server's login must be followed by two hexadecimal digits")?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).context("the mail server's login is not text")
}

/// Everything about sending mail that is set when the control plane starts.
pub struct Mail {
    smtp: Option<Smtp>,
    /// As it appears in a message: `Name <address>` or an address alone.
    from: String,
    /// Where links in messages lead: the console's address, without a slash at the end.
    console_url: String,
    /// The name this machine gives the mail server.
    hello: String,
    /// Woken when a message was queued, so it leaves at once.
    pub queued: Arc<Notify>,
}

impl Mail {
    pub fn new(smtp_url: Option<&str>, from: Option<&str>, console_url: Option<&str>, console_hostname: Option<&str>) -> Result<Self> {
        let smtp = smtp_url.map(Smtp::parse).transpose()?;
        let from = from.unwrap_or_default().trim().to_string();
        let console_url = match (console_url, console_hostname) {
            (Some(url), _) => url.trim_end_matches('/').to_string(),
            (None, Some(host)) => format!("https://{host}"),
            (None, None) => String::new(),
        };
        if smtp.is_some() {
            if !address_of(&from).is_some_and(|a| a.contains('@')) {
                bail!("with a mail server, the sender's address must be set, as `Name <address>` or an address alone");
            }
            if console_url.is_empty() {
                bail!("with a mail server, the console's address must be known for the links in messages: set the console's hostname or its URL");
            }
        }
        Ok(Mail { smtp, from, console_url, hello: console_hostname.unwrap_or("localhost").to_string(), queued: Arc::new(Notify::new()) })
    }

    /// Whether messages are sent at all.
    pub fn enabled(&self) -> bool {
        self.smtp.is_some()
    }

    /// A link into the console, such as `/#/reset/<token>`.
    pub fn link(&self, path: &str) -> String {
        format!("{}{path}", self.console_url)
    }

    /// Puts a message into the outbox. Does nothing without a mail server.
    pub async fn queue(&self, tx: &mut Transaction<'_, Postgres>, to: &str, message: Message) -> Result<(), sqlx::Error> {
        if !self.enabled() {
            return Ok(());
        }
        sqlx::query("INSERT INTO emails (to_address, subject, body) VALUES ($1, $2, $3)")
            .bind(to)
            .bind(message.subject)
            .bind(message.body)
            .execute(&mut **tx)
            .await?;
        Ok(())
    }

    /// Call after the transaction that queued something has been committed.
    pub fn wake(&self) {
        self.queued.notify_one();
    }
}

impl fyrtal_core::hooks::MailSender for Mail {
    fn enabled(&self) -> bool {
        Mail::enabled(self)
    }

    fn link(&self, path: &str) -> String {
        Mail::link(self, path)
    }

    fn queue_notice<'a>(
        &'a self,
        tx: &'a mut Transaction<'_, Postgres>,
        to: &'a str,
        subject: &'a str,
        body: String,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), sqlx::Error>> + Send + 'a>> {
        Box::pin(async move { self.queue(tx, to, Message::notice(subject, body)).await })
    }

    fn wake(&self) {
        Mail::wake(self)
    }
}

/// What is said, before it is known to whom.
pub struct Message {
    pub subject: String,
    pub body: String,
}

fn message(subject: impl Into<String>, body: String) -> Message {
    Message { subject: subject.into(), body }
}

impl Message {
    pub fn verify(name: &str, link: &str) -> Message {
        message(
            "Confirm your email address",
            format!("Hello {name},\n\nplease confirm that this address is yours by opening this link:\n\n{link}\n\nThe link is good for two days. If you did not create an account, ignore this message.\n"),
        )
    }

    pub fn reset(link: &str, hours: i64) -> Message {
        message(
            "Set a new password",
            format!("Someone asked to set a new password for the account with this address.\n\nTo set one, open this link:\n\n{link}\n\nThe link is good for {hours} hours and works once. If it was not you, ignore this message: the password stays as it is.\n"),
        )
    }

    pub fn invite(organization: &str, by: &str, role: &str, link: &str, days: i64) -> Message {
        message(
            format!("You are invited to {organization}"),
            format!("{by} invites you to the organization {organization} as {role}.\n\nTo join, open this link:\n\n{link}\n\nThe link is good for {days} days and works once.\n"),
        )
    }

    pub fn invoice(organization: &str, number: &str, month: &str, total: &str, link: &str) -> Message {
        message(
            format!("Invoice {number} for {month}"),
            format!("The invoice for {organization} for {month} has been issued.\n\nNumber: {number}\nTotal:  {total}\n\nSee and print it here:\n\n{link}\n"),
        )
    }

    pub fn account_delete_requested(name: &str, days: i64, link: &str) -> Message {
        message(
            "You asked to delete your account",
            format!("Hello {name},\n\nyou asked to delete your account. It will be deleted in {days} days. Until then you can sign in and keep it:\n\n{link}\n\nIf it was not you, sign in, keep the account and change your password.\n"),
        )
    }

    pub fn account_deleted(name: &str) -> Message {
        message("Your account is deleted", format!("Hello {name},\n\nyour account is deleted, as you asked. Nothing more is needed from you.\n"))
    }

    pub fn account_not_deleted(name: &str, why: &str, link: &str) -> Message {
        message(
            "Your account could not be deleted",
            format!("Hello {name},\n\nyou asked to delete your account, but something stands in the way now: {why}.\n\nThe account is kept. Settle that and ask again:\n\n{link}\n"),
        )
    }

    pub fn second_factor(name: &str, on: bool) -> Message {
        if on {
            message(
                "A second factor now protects your account",
                format!("Hello {name},\n\nsigning in to your account now needs a code from your authenticator app besides the password. Keep the recovery codes you were shown: each lets you in once if the device is lost.\n\nIf it was not you, answer this message at once.\n"),
            )
        } else {
            message(
                "The second factor of your account is switched off",
                format!("Hello {name},\n\nsigning in to your account no longer needs a code from an authenticator app.\n\nIf it was not you, change your password and answer this message at once.\n"),
            )
        }
    }

    pub fn payment_received(organization: &str, number: &str, total: &str, link: &str) -> Message {
        message(
            format!("Invoice {number} is paid"),
            format!("Invoice {number} of {organization} over {total} was paid by card. Nothing more is needed.\n\n{link}\n"),
        )
    }

    pub fn payment_failed(organization: &str, number: &str, total: &str, link: &str) -> Message {
        message(
            format!("Invoice {number} could not be charged"),
            format!("The card of {organization} could not be charged {total} for invoice {number}. The invoice is still open.\n\nPay it, or put another card in, here:\n\n{link}\n"),
        )
    }

    /// Something went wrong in an organization; `body` says what and where to look.
    pub fn notice(subject: &str, body: String) -> Message {
        message(subject, body)
    }

    pub fn ticket_answered(subject: &str, link: &str) -> Message {
        message(format!("An answer to: {subject}"), format!("Your support request \"{subject}\" has a new answer:\n\n{link}\n"))
    }

    pub fn ticket_from_customer(organization: &str, subject: &str, new: bool, link: &str) -> Message {
        let what = if new { "opened a support request" } else { "wrote in a support request" };
        message(format!("[{organization}] {subject}"), format!("{organization} {what}: \"{subject}\"\n\n{link}\n"))
    }
}

/// The address inside `Name <address>`, or the text itself when there are no brackets.
fn address_of(from: &str) -> Option<&str> {
    let address = match (from.rfind('<'), from.rfind('>')) {
        (Some(a), Some(b)) if a < b => &from[a + 1..b],
        _ => from,
    }
    .trim();
    (!address.is_empty() && !address.contains(char::is_whitespace)).then_some(address)
}

/// A header's value: as it is when plain, otherwise as an encoded word.
fn header_text(text: &str) -> String {
    let clean: String = text.chars().filter(|c| !c.is_control()).collect();
    if clean.is_ascii() {
        return clean;
    }
    // An encoded word holds at most 75 characters, so long text becomes several.
    let mut words = Vec::new();
    let mut chunk = String::new();
    for c in clean.chars() {
        if chunk.len() + c.len_utf8() > 39 {
            words.push(std::mem::take(&mut chunk));
        }
        chunk.push(c);
    }
    words.push(chunk);
    words
        .iter()
        .map(|w| format!("=?UTF-8?B?{}?=", base64::engine::general_purpose::STANDARD.encode(w)))
        .collect::<Vec<_>>()
        .join("\r\n ")
}

/// `From` with its display name encoded when it has to be.
fn from_header(from: &str) -> String {
    match (from.rfind('<'), address_of(from)) {
        (Some(at), Some(address)) => {
            let name = from[..at].trim().trim_matches('"');
            if name.is_empty() { format!("<{address}>") } else { format!("{} <{address}>", header_text(name)) }
        }
        _ => from.trim().to_string(),
    }
}

fn date_header(unix: u64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let days = (unix / 86400) as i64;
    let (y, m, d) = fyrtal_spec::cron::civil_from_days(days);
    let s = unix % 86400;
    format!("{}, {d:02} {} {y} {:02}:{:02}:{:02} +0000", DAYS[(days % 7) as usize], MONTHS[(m - 1) as usize], s / 3600, s / 60 % 60, s % 60)
}

/// Rejects characters that could break out of SMTP angle brackets or headers.
fn safe_envelope_address(address: &str) -> bool {
    !address.is_empty()
        && address.len() <= 254
        && address.contains('@')
        && !address
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | ',' | ';' | ':' | '"' | '\'' | '\\'))
}

/// The message as it goes over the wire: headers, an empty line, the text in
/// base64. Base64 keeps every line short and free of anything SMTP would read
/// as its own, whatever the text contains.
fn compose(from: &str, to: &str, subject: &str, body: &str, id: &str, unix: u64) -> String {
    let to: String = to
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control() && !matches!(c, '<' | '>' | ','))
        .collect();
    let domain = address_of(from).and_then(|a| a.rsplit_once('@')).map_or("localhost", |(_, d)| d);
    let encoded = base64::engine::general_purpose::STANDARD.encode(body.replace("\r\n", "\n").replace('\n', "\r\n"));
    let mut out = format!(
        "From: {}\r\nTo: <{to}>\r\nSubject: {}\r\nDate: {}\r\nMessage-ID: <{id}@{domain}>\r\nAuto-Submitted: auto-generated\r\n\
         MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n",
        from_header(from),
        header_text(subject),
        date_header(unix),
    );
    for line in encoded.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        out.push_str("\r\n");
    }
    out
}

/// One side of an SMTP conversation.
struct Conn<S> {
    stream: BufReader<S>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Conn<S> {
    fn new(stream: S) -> Self {
        Conn { stream: BufReader::new(stream) }
    }

    /// Reads one reply, which may span lines, and checks its code.
    async fn reply(&mut self, expect: &[u16]) -> Result<String> {
        const MAX_LINES: usize = 64;
        const MAX_LINE_BYTES: u64 = 4096;
        let mut text = String::new();
        for _ in 0..MAX_LINES {
            let mut line = String::new();
            let n = (&mut self.stream).take(MAX_LINE_BYTES).read_line(&mut line).await.context("reading from the mail server")?;
            if n == 0 {
                bail!("the mail server closed the connection");
            }
            if n as u64 == MAX_LINE_BYTES && !line.ends_with('\n') {
                bail!("the mail server sent an overly long SMTP line");
            }
            let line = line.trim_end();
            let code: u16 = line.get(..3).and_then(|c| c.parse().ok()).ok_or_else(|| anyhow!("the mail server said something that is not SMTP: {line:?}"))?;
            text.push_str(line.get(4..).unwrap_or_default());
            if line.as_bytes().get(3) == Some(&b'-') {
                text.push(' ');
                continue;
            }
            if !expect.contains(&code) {
                bail!("the mail server answered {code}: {text}");
            }
            return Ok(text);
        }
        bail!("the mail server sent too many continuation lines");
    }

    async fn say(&mut self, line: &str, expect: &[u16]) -> Result<String> {
        self.stream.get_mut().write_all(format!("{line}\r\n").as_bytes()).await.context("writing to the mail server")?;
        self.stream.get_mut().flush().await?;
        self.reply(expect).await
    }

    /// Everything after the connection is as secure as it is going to be.
    async fn deliver(&mut self, hello: &str, login: Option<&(String, String)>, from: &str, to: &str, data: &str) -> Result<()> {
        if !safe_envelope_address(from) || !safe_envelope_address(to) {
            bail!("the mail server answered 501: invalid envelope address");
        }
        self.say(&format!("EHLO {hello}"), &[250]).await?;
        if let Some((user, password)) = login {
            let plain = base64::engine::general_purpose::STANDARD.encode(format!("\0{user}\0{password}"));
            self.say(&format!("AUTH PLAIN {plain}"), &[235]).await.map_err(|e| anyhow!("signing in to the mail server failed: {e}"))?;
        }
        self.say(&format!("MAIL FROM:<{from}>"), &[250]).await?;
        self.say(&format!("RCPT TO:<{to}>"), &[250, 251]).await?;
        self.say("DATA", &[354]).await?;
        // A line that starts with a dot gets a second one; a dot alone ends the message.
        let mut wire = String::with_capacity(data.len() + 8);
        for line in data.split_inclusive("\r\n") {
            if line.starts_with('.') {
                wire.push('.');
            }
            wire.push_str(line);
        }
        if !wire.ends_with("\r\n") {
            wire.push_str("\r\n");
        }
        wire.push('.');
        self.say(&wire, &[250]).await?;
        let _ = self.say("QUIT", &[221]).await;
        Ok(())
    }
}

fn tls_config() -> Result<Arc<rustls::ClientConfig>> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    if let Some(cfg) = CONFIG.get() {
        return Ok(cfg.clone());
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    Ok(CONFIG.get_or_init(|| config).clone())
}

async fn tls(stream: TcpStream, host: &str) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let config = tls_config()?;
    let name = rustls::pki_types::ServerName::try_from(host.to_string()).context("the mail server's name is not a host name")?;
    tokio_rustls::TlsConnector::from(config).connect(name, stream).await.context("the mail server's certificate was not accepted")
}

/// Hands one message to the mail server.
async fn send(smtp: &Smtp, hello: &str, from: &str, to: &str, data: &str) -> Result<()> {
    let tcp = TcpStream::connect((smtp.host.as_str(), smtp.port)).await.with_context(|| format!("connecting to {}:{}", smtp.host, smtp.port))?;
    let login = smtp.login.as_ref();
    match smtp.security {
        Security::Plain => {
            let mut conn = Conn::new(tcp);
            conn.reply(&[220]).await?;
            conn.deliver(hello, login, from, to, data).await
        }
        Security::Tls => {
            let mut conn = Conn::new(tls(tcp, &smtp.host).await?);
            conn.reply(&[220]).await?;
            conn.deliver(hello, login, from, to, data).await
        }
        Security::StartTls => {
            let mut conn = Conn::new(tcp);
            conn.reply(&[220]).await?;
            conn.say(&format!("EHLO {hello}"), &[250]).await?;
            conn.say("STARTTLS", &[220]).await.map_err(|e| anyhow!("the mail server does not offer encryption: {e}"))?;
            // Anything the server sent ahead of the switch is not to be trusted.
            if !conn.stream.buffer().is_empty() {
                bail!("the mail server spoke before encryption had started");
            }
            let mut conn = Conn::new(tls(conn.stream.into_inner(), &smtp.host).await?);
            conn.deliver(hello, login, from, to, data).await
        }
    }
}

fn pause_minutes(attempts: i32) -> i32 {
    // 1, 2, 4, ... minutes, then an hour at a time.
    (1 << attempts.clamp(0, 6)).min(MAX_PAUSE_MINUTES)
}

fn is_permanent_smtp_error(err: &str) -> bool {
    err.contains("the mail server answered 5")
}

/// Sends what is due. Returns how many messages were claimed in this batch.
async fn send_due(state: &AppState, smtp: &Smtp) -> Result<usize> {
    // Atomically claim a batch so concurrent control plane instances cannot double-send.
    // Rows stuck in 'sending' past their lease (e.g. after a crash) are reclaimed.
    let due = sqlx::query(
        "UPDATE emails SET state = 'sending', next_try_at = now() + interval '5 minutes'
         WHERE id IN (
             SELECT id FROM emails
             WHERE (state = 'waiting' AND next_try_at <= now())
                OR (state = 'sending' AND next_try_at <= now())
             ORDER BY id LIMIT 20
             FOR UPDATE SKIP LOCKED
         )
         RETURNING id, to_address, subject, body, attempts,
                   extract(epoch FROM now() - created_at)::double precision AS age_secs",
    )
    .fetch_all(&state.pool)
    .await?;
    let claimed = due.len();
    let from = address_of(&state.mail.from).unwrap_or_default().to_string();
    for row in due {
        let id: i64 = row.get("id");
        let to: String = row.get("to_address");
        let body: String = row.get("body");
        let attempts: i32 = row.get("attempts");
        let age_secs: f64 = row.get("age_secs");
        // Do not retry short-lived password reset links after they have already expired.
        if body.contains("/#/reset/") && age_secs > 2.0 * 3600.0 && attempts > 0 {
            sqlx::query("UPDATE emails SET state = 'failed', body = '', last_error = 'reset link expired before delivery' WHERE id = $1")
                .bind(id)
                .execute(&state.pool)
                .await?;
            continue;
        }
        let unix = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let data = compose(&state.mail.from, &to, &row.get::<String, _>("subject"), &body, &format!("{id}.{unix}"), unix);
        let outcome = match tokio::time::timeout(SEND_TIMEOUT, send(smtp, &state.mail.hello, &from, &to, &data)).await {
            Ok(outcome) => outcome,
            Err(_) => Err(anyhow!("the mail server did not answer in time")),
        };
        match outcome {
            Ok(()) => {
                // The text may hold a link that opens an account; it is not kept.
                sqlx::query("UPDATE emails SET state = 'sent', sent_at = now(), body = '', attempts = attempts + 1, last_error = NULL WHERE id = $1")
                    .bind(id)
                    .execute(&state.pool)
                    .await?;
            }
            Err(e) => {
                let text = format!("{e:#}");
                let gave_up = attempts + 1 >= MAX_ATTEMPTS || is_permanent_smtp_error(&text);
                if attempts == 0 || gave_up {
                    eprintln!("fyrtal-control: mail to {to} {}: {text}", if gave_up { "is given up on" } else { "could not be sent yet" });
                }
                sqlx::query(
                    "UPDATE emails SET attempts = attempts + 1, last_error = $2, state = $3, body = CASE WHEN $3 = 'failed' THEN '' ELSE body END,
                            next_try_at = now() + make_interval(mins => $4) WHERE id = $1",
                )
                .bind(id)
                .bind(text)
                .bind(if gave_up { "failed" } else { "waiting" })
                .bind(pause_minutes(attempts))
                .execute(&state.pool)
                .await?;
            }
        }
    }
    Ok(claimed)
}

/// Runs until the process ends.
pub async fn run(state: AppState) {
    let Some(smtp) = state.mail.smtp.clone() else {
        return;
    };
    eprintln!("fyrtal-control: mail goes out through {}:{}", smtp.host, smtp.port);
    loop {
        match send_due(&state, &smtp).await {
            Ok(claimed) if claimed >= 20 => continue,
            Ok(_) => {}
            Err(e) => eprintln!("fyrtal-control: cannot work through the outbox: {e:#}"),
        }
        tokio::select! {
            _ = state.mail.queued.notified() => {}
            _ = tokio::time::sleep(Duration::from_secs(15)) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mail_servers_are_written_as_urls() {
        let s = Smtp::parse("smtps://apikey:s3cr%40t%3A@smtp.example.com").unwrap();
        assert_eq!((s.host.as_str(), s.port, s.security), ("smtp.example.com", 465, Security::Tls));
        assert_eq!(s.login, Some(("apikey".to_string(), "s3cr@t:".to_string())));
        let s = Smtp::parse("smtp+tls://u:p@mail.example.com:2525/").unwrap();
        assert_eq!((s.port, s.security), (2525, Security::StartTls));
        let s = Smtp::parse("smtp://127.0.0.1:1025").unwrap();
        assert_eq!((s.host.as_str(), s.port, s.security, s.login), ("127.0.0.1", 1025, Security::Plain, None));
        assert_eq!(Smtp::parse("smtp://relay").unwrap().port, 25);
        // A password never travels in the clear.
        assert!(Smtp::parse("smtp://u:p@relay").is_err());
        assert!(Smtp::parse("http://relay").is_err());
        assert!(Smtp::parse("relay.example.com").is_err());
    }

    #[test]
    fn mail_needs_a_sender_and_somewhere_for_links_to_lead() {
        assert!(!Mail::new(None, None, None, None).unwrap().enabled());
        assert!(Mail::new(Some("smtp://relay"), None, Some("http://localhost:7000"), None).is_err());
        assert!(Mail::new(Some("smtp://relay"), Some("Cloud <hello@example.com>"), None, None).is_err());
        let m = Mail::new(Some("smtp://relay"), Some("Cloud <hello@example.com>"), None, Some("console.example.com")).unwrap();
        assert!(m.enabled());
        assert_eq!(m.link("/#/reset/abc"), "https://console.example.com/#/reset/abc");
        let m = Mail::new(Some("smtp://relay"), Some("hello@example.com"), Some("http://localhost:7000/"), None).unwrap();
        assert_eq!(m.link("/#/x"), "http://localhost:7000/#/x");
    }

    #[test]
    fn a_message_is_plain_headers_and_base64_text() {
        // 2026-11-27 10:20:30 UTC, a Friday.
        let m = compose("Example Cloud <hello@example.com>", "ana@example.org", "Invoice 0000000007", "Total: 12,00 €\nThanks\n", "7.1", 1795774830);
        let (head, body) = m.split_once("\r\n\r\n").unwrap();
        assert!(head.contains("From: Example Cloud <hello@example.com>\r\n"));
        assert!(head.contains("To: <ana@example.org>\r\n"));
        assert!(head.contains("Subject: Invoice 0000000007\r\n"));
        assert!(head.contains("Date: Fri, 27 Nov 2026 10:20:30 +0000\r\n"), "{head}");
        assert!(head.contains("Message-ID: <7.1@example.com>\r\n"));
        assert!(body.lines().all(|l| l.len() <= 76));
        let text = base64::engine::general_purpose::STANDARD.decode(body.replace("\r\n", "")).unwrap();
        assert_eq!(String::from_utf8(text).unwrap(), "Total: 12,00 €\r\nThanks\r\n");
    }

    #[test]
    fn headers_cannot_be_broken_into() {
        assert_eq!(header_text("plain"), "plain");
        assert!(!header_text("one\r\nBcc: someone@example.com").contains('\n'));
        let encoded = header_text("Фактура за ноември: всичко, което е резервирано");
        assert!(encoded.lines().all(|l| l.trim().starts_with("=?UTF-8?B?") && l.trim().len() <= 75), "{encoded}");
        assert_eq!(from_header("Облак <a@b.example>"), format!("{} <a@b.example>", header_text("Облак")));
        assert_eq!(address_of("Cloud <a@b.example>"), Some("a@b.example"));
        assert_eq!(address_of("a@b.example"), Some("a@b.example"));
        assert_eq!(address_of("Cloud <>"), None);
    }

    #[test]
    fn pauses_grow_to_an_hour() {
        assert_eq!((0..9).map(pause_minutes).collect::<Vec<_>>(), [1, 2, 4, 8, 16, 32, 60, 60, 60]);
    }

    /// A mail server that takes one message and hands back what it was told.
    async fn server(listener: tokio::net::TcpListener, refuse_recipient: bool) -> Vec<String> {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let mut heard = Vec::new();
        stream.get_mut().write_all(b"220 test ready\r\n").await.unwrap();
        let mut in_data = false;
        loop {
            let mut line = String::new();
            if stream.read_line(&mut line).await.unwrap() == 0 {
                break;
            }
            let line = line.trim_end_matches("\r\n").to_string();
            heard.push(line.clone());
            let answer: &[u8] = if in_data {
                if line != "." {
                    continue;
                }
                in_data = false;
                b"250 taken\r\n"
            } else if line.starts_with("EHLO") {
                b"250-test\r\n250-AUTH PLAIN\r\n250 8BITMIME\r\n"
            } else if line.starts_with("RCPT") && refuse_recipient {
                b"550 no such person\r\n"
            } else if line == "DATA" {
                in_data = true;
                b"354 go on\r\n"
            } else if line == "QUIT" {
                stream.get_mut().write_all(b"221 bye\r\n").await.unwrap();
                break;
            } else {
                b"250 fine\r\n"
            };
            stream.get_mut().write_all(answer).await.unwrap();
        }
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest).await;
        heard
    }

    #[tokio::test]
    async fn a_message_is_handed_over_line_by_line() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let smtp = Smtp::parse(&format!("smtp://127.0.0.1:{}", listener.local_addr().unwrap().port())).unwrap();
        let taking = tokio::spawn(server(listener, false));
        send(&smtp, "console.test", "hello@example.com", "ana@example.org", "Subject: x\r\n\r\n.starts with a dot\r\nend\r\n").await.unwrap();
        let heard = taking.await.unwrap();
        assert_eq!(heard[..4], ["EHLO console.test", "MAIL FROM:<hello@example.com>", "RCPT TO:<ana@example.org>", "DATA"]);
        // The dot was doubled on the way, so the server did not take it for the end.
        assert!(heard.contains(&"..starts with a dot".to_string()));
        assert_eq!(heard[heard.len() - 2..], [".", "QUIT"]);
    }

    #[tokio::test]
    async fn a_refusal_is_reported_with_what_the_server_said() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let smtp = Smtp::parse(&format!("smtp://127.0.0.1:{}", listener.local_addr().unwrap().port())).unwrap();
        tokio::spawn(server(listener, true));
        let e = send(&smtp, "console.test", "hello@example.com", "nobody@example.org", "x\r\n").await.unwrap_err();
        assert!(e.to_string().contains("550") && e.to_string().contains("no such person"), "{e}");
    }
}
