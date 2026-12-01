//! Cloud-edition application state and [`fyrtal_core::hooks::CloudHooks`]
//! implementation bridging `fyrtal-core` with accounts, billing, payments,
//! support, mail, and SSO/OIDC.

use std::future::Future;
use std::ops::Deref;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};

use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use fyrtal_core::api::{Actor, ApiResult, AppState as CoreState};
use fyrtal_core::hooks::CloudHooks;

#[derive(Clone)]
pub struct CloudState {
    pub core: CoreState,
    pub billing: Arc<crate::billing::Billing>,
    pub accounts: Arc<crate::accounts::Accounts>,
    pub mail: Arc<crate::mail::Mail>,
    pub support_email: Option<Arc<str>>,
    pub sso: Arc<crate::sso::Sso>,
}

impl Deref for CloudState {
    type Target = CoreState;
    fn deref(&self) -> &Self::Target {
        &self.core
    }
}

/// Late-bound hook bridge: initialized once `CloudState` is constructed so
/// `fyrtal-core` endpoints can invoke cloud `may_deploy` and `support::waiting`
/// without creating a circular `Arc` at construction time.
#[derive(Default)]
pub struct CloudHookBridge {
    state: OnceLock<CloudState>,
}

impl CloudHookBridge {
    pub fn bind(&self, state: CloudState) {
        let _ = self.state.set(state);
    }
}

impl CloudHooks for CloudHookBridge {
    fn may_deploy<'a>(
        &'a self,
        tx: &'a mut Transaction<'_, Postgres>,
        org: Uuid,
    ) -> Pin<Box<dyn Future<Output = ApiResult<()>> + Send + 'a>> {
        Box::pin(async move {
            if let Some(state) = self.state.get() {
                crate::accounts::may_deploy(tx, state, org).await?;
                crate::billing::may_deploy(tx, state, org).await?;
            }
            Ok(())
        })
    }

    fn tickets_waiting<'a>(
        &'a self,
        actor: &'a Actor,
        org: Uuid,
    ) -> Pin<Box<dyn Future<Output = ApiResult<i64>> + Send + 'a>> {
        Box::pin(async move {
            match self.state.get() {
                Some(state) => crate::support::waiting(state, actor, org).await,
                None => Ok(0),
            }
        })
    }
}
