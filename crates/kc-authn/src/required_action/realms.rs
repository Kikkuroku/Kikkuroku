use std::collections::BTreeSet;
use std::future::ready;
use std::sync::Arc;

use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{ProviderId, RealmContext, RequiredAction};
use kc_storage::TenantTransaction;

use super::RequiredActionProvider;
use super::registry::RequiredActions;
use crate::component::{ActionComponent, ComponentRequiredAction, RealmActions};
use crate::error::{AuthError, AuthResult};

impl RequiredActions {
    /// The actions also running those `realms` installed, under the providers the realm's
    /// actions name; they never replace the registered ones.
    #[must_use]
    pub fn with_realm_actions(self, realms: Arc<dyn RealmActions>) -> Self {
        Self {
            realms: Some(realms),
            ..self
        }
    }

    /// The providers the enabled actions of `defined` name that are not registered.
    pub fn lacking<'a>(&self, defined: &'a [RequiredAction]) -> BTreeSet<&'a ProviderId> {
        defined
            .iter()
            .filter(|action| action.enabled && !self.providers.contains_key(&action.provider))
            .map(|action| &action.provider)
            .collect()
    }

    /// The actions with each of `actions` registered under its provider.
    #[must_use]
    pub fn with_components(
        self,
        actions: impl IntoIterator<Item = (ProviderId, Arc<dyn ActionComponent>)>,
    ) -> Self {
        actions.into_iter().fold(self, |registered, (id, action)| {
            let action: Arc<dyn RequiredActionProvider> =
                Arc::new(ComponentRequiredAction::new(action));
            registered.with(id, action)
        })
    }

    /// These actions with the components `realm` installed for the providers of `defined` they
    /// lack; `None` when they lack none or look up no realm's.
    pub(super) async fn with_installed(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        defined: &[RequiredAction],
    ) -> AuthResult<Option<Self>> {
        let Some(realms) = &self.realms else {
            return Ok(None);
        };
        let missing = self.lacking(defined);
        if missing.is_empty() {
            return Ok(None);
        }
        let found: Vec<(ProviderId, Arc<dyn ActionComponent>)> = stream::iter(missing)
            .then(|name| async move {
                let action = realms.action(tx, realm, name).await?;
                Ok::<_, AuthError>(action.map(|action| (name.clone(), action)))
            })
            .try_filter_map(|found| ready(Ok(found)))
            .try_collect()
            .await?;
        let registered = Self {
            realms: None,
            ..self.clone()
        };
        Ok(Some(registered.with_components(found)))
    }
}

#[cfg(test)]
mod tests {
    use kc_model::vocabulary::required_action;
    use kc_model::{Alias, RealmId, RequiredActionId, TenantContext, TenantId};

    use super::*;

    fn defined(provider: &str, enabled: bool) -> RequiredAction {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        RequiredAction {
            enabled,
            ..RequiredAction::new(
                RequiredActionId::generate(),
                realm,
                Alias::parse(provider).unwrap(),
                provider,
                ProviderId::parse(provider).unwrap(),
            )
        }
    }

    #[test]
    fn actions_lack_the_providers_of_enabled_actions_not_registered() {
        let realm_actions = [
            defined(required_action::TERMS_AND_CONDITIONS, true),
            defined("acme-notice", true),
            defined("retired-notice", false),
        ];
        let lacking: Vec<&str> = RequiredActions::built_in()
            .lacking(&realm_actions)
            .into_iter()
            .map(ProviderId::as_str)
            .collect();
        assert_eq!(lacking, ["acme-notice"]);
    }
}
