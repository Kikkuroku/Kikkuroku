use std::sync::Arc;

use async_trait::async_trait;
use kc_authn::component::{RealmSteps, StepComponent};
use kc_authn::{AuthError, AuthErrorKind, AuthResult};
use kc_model::{ProviderId, RealmContext};
use kc_storage::TenantTransaction;
use kc_wasm::ComponentStep;

use super::{Realms, Unresolved};

#[async_trait]
impl RealmSteps for Realms {
    async fn step(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        name: &ProviderId,
    ) -> AuthResult<Option<Arc<dyn StepComponent>>> {
        let Some((component, settings)) = self
            .installed(tx, realm, name)
            .await
            .map_err(unresolved)?
            .filter(|(component, _)| component.decides_steps())
        else {
            return Ok(None);
        };
        ComponentStep::new(
            self.runtimes.of(realm.tenant_id()).await,
            component,
            &settings,
        )
        .map(|step| Some(Arc::new(step) as Arc<dyn StepComponent>))
        .map_err(|error| AuthError::new(AuthErrorKind::Component, error))
    }
}

/// A storage failure may pass; a module that does not run fails like a failing step.
pub(super) fn unresolved(error: Unresolved) -> AuthError {
    let kind = match error {
        Unresolved::Unavailable(_) => AuthErrorKind::Storage,
        Unresolved::Module(_) => AuthErrorKind::Component,
    };
    AuthError::new(kind, error)
}
