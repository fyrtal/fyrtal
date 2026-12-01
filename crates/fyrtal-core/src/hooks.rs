//! Extension boundaries between the standalone core control plane (`fyrtal-core`)
//! and optional commercial/hosting extensions (`fyrtal-cloud`).

use std::future::Future;
use std::pin::Pin;

use serde::Serialize;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::api::{Actor, ApiResult};

/// Advertises which optional hosting/SaaS modules are enabled in this binary,
/// so the shared Console UI hides billing, signup, SSO, and support tabs when
/// running as a standalone self-hosted control plane.
#[derive(Debug, Clone, Serialize)]
pub struct Capabilities {
    pub edition: &'static str,
    pub accounts: bool,
    pub billing: bool,
    pub support: bool,
    pub sso: bool,
    pub oidc: bool,
    pub standalone_oidc: bool,
    pub multi_org: bool,
}

impl Capabilities {
    /// Standalone self-hosted control plane + UI (Argo-style): pure orchestrator,
    /// API tokens, projects, deploys, logs, metrics, terminals, alerts, and audit.
    pub fn standalone() -> Self {
        Self::standalone_with_oidc(false)
    }

    pub fn standalone_with_oidc(standalone_oidc: bool) -> Self {
        Self {
            edition: "standalone",
            accounts: false,
            billing: false,
            support: false,
            sso: false,
            oidc: false,
            standalone_oidc,
            multi_org: false,
        }
    }

    /// Hosted multi-tenant SaaS platform (`fyrtal-cloud`).
    pub fn cloud(billing: bool, sso: bool) -> Self {
        Self {
            edition: "cloud",
            accounts: true,
            billing,
            support: true,
            sso,
            oidc: true,
            standalone_oidc: false,
            multi_org: true,
        }
    }
}

/// Optional hosting/commercial hooks invoked by core control-plane endpoints.
pub trait CloudHooks: Send + Sync {
    /// Called before a deploy, job run, or secret-triggered redeploy.
    /// In `fyrtal-cloud`, enforces account status and billing/invoice standing.
    fn may_deploy<'a>(
        &'a self,
        tx: &'a mut Transaction<'_, Postgres>,
        org: Uuid,
    ) -> Pin<Box<dyn Future<Output = ApiResult<()>> + Send + 'a>> {
        let _ = (tx, org);
        Box::pin(async { Ok(()) })
    }

    /// Number of support tickets waiting on this caller (shown in top-bar badge).
    fn tickets_waiting<'a>(
        &'a self,
        actor: &'a Actor,
        org: Uuid,
    ) -> Pin<Box<dyn Future<Output = ApiResult<i64>> + Send + 'a>> {
        let _ = (actor, org);
        Box::pin(async { Ok(0) })
    }
}

/// Default no-op hooks used by the standalone `fyrtal-control` binary.
pub struct NoopCloudHooks;

impl CloudHooks for NoopCloudHooks {}

/// Optional transactional email transport used by `notify` for alert emails.
pub trait MailSender: Send + Sync {
    fn enabled(&self) -> bool;
    fn link(&self, path: &str) -> String;
    fn queue_notice<'a>(
        &'a self,
        tx: &'a mut Transaction<'_, Postgres>,
        to: &'a str,
        subject: &'a str,
        body: String,
    ) -> Pin<Box<dyn Future<Output = Result<(), sqlx::Error>> + Send + 'a>>;
    fn wake(&self);
}

/// Default mailer when running standalone (no SMTP outbox; alert webhooks still fire).
pub struct NoopMailer {
    base_url: String,
}

impl NoopMailer {
    pub fn new(console_url: Option<&str>, console_hostname: Option<&str>) -> Self {
        let base_url = match (console_url, console_hostname) {
            (Some(u), _) => u.trim_end_matches('/').to_string(),
            (None, Some(h)) => format!("https://{h}"),
            (None, None) => String::new(),
        };
        Self { base_url }
    }
}

impl MailSender for NoopMailer {
    fn enabled(&self) -> bool {
        false
    }

    fn link(&self, path: &str) -> String {
        if self.base_url.is_empty() {
            String::new()
        } else {
            format!("{}{path}", self.base_url)
        }
    }

    fn queue_notice<'a>(
        &'a self,
        _tx: &'a mut Transaction<'_, Postgres>,
        _to: &'a str,
        _subject: &'a str,
        _body: String,
    ) -> Pin<Box<dyn Future<Output = Result<(), sqlx::Error>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn wake(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standalone_capabilities_disable_all_hosting_modules() {
        let s = Capabilities::standalone();
        assert_eq!(s.edition, "standalone");
        assert!(!s.accounts && !s.billing && !s.support && !s.sso && !s.oidc && !s.multi_org);

        let c = Capabilities::cloud(true, true);
        assert_eq!(c.edition, "cloud");
        assert!(c.accounts && c.billing && c.support && c.sso && c.oidc && c.multi_org);
    }
}
