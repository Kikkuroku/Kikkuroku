use std::sync::Arc;

use async_trait::async_trait;
use kc_authn::component::{ActionComponent, RealmActions};
use kc_authn::{AuthError, AuthErrorKind, AuthResult};
use kc_model::{ProviderId, RealmContext};
use kc_storage::TenantTransaction;
use kc_wasm::ComponentAction;

use super::Realms;
use super::steps::unresolved;

#[async_trait]
impl RealmActions for Realms {
    async fn action(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        name: &ProviderId,
    ) -> AuthResult<Option<Arc<dyn ActionComponent>>> {
        let Some((component, settings)) = self
            .installed(tx, realm, name)
            .await
            .map_err(unresolved)?
            .filter(|(component, _)| component.performs_actions())
        else {
            return Ok(None);
        };
        ComponentAction::new(
            self.runtimes.of(realm.tenant_id()).await,
            component,
            &settings,
        )
        .map(|action| Some(Arc::new(action) as Arc<dyn ActionComponent>))
        .map_err(|error| AuthError::new(AuthErrorKind::Component, error))
    }
}
