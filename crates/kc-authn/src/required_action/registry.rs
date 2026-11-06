use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use kc_model::vocabulary::required_action;
use kc_model::{Alias, ProviderId, RequiredAction};

use super::{
    ConfigureRecoveryCodes, ConfigureTotp, CredentialAction, DeleteAccount, DeleteCredential,
    RegisterWebAuthn, RequiredActionProvider, TermsAndConditions, UpdateEmail, UpdateLocale,
    UpdatePassword, UpdateProfile, VerifyEmail, VerifyProfile,
};
use crate::component::RealmActions;
use crate::webauthn::{Verifier, native_verifier};

/// Required action providers by id; runs the actions pending for a user in priority order.
#[derive(Clone, Default)]
pub struct RequiredActions {
    pub(super) providers: BTreeMap<ProviderId, Arc<dyn RequiredActionProvider>>,
    /// Where the providers the realm's actions name that are not registered are looked up.
    pub(super) realms: Option<Arc<dyn RealmActions>>,
}

impl RequiredActions {
    /// The ids of the providers.
    pub fn ids(&self) -> impl Iterator<Item = &ProviderId> {
        self.providers.keys()
    }

    /// The built-in required actions, registering WebAuthn credentials with the built-in
    /// verifier.
    pub fn built_in() -> Self {
        Self::built_in_with(&native_verifier())
    }

    /// The built-in required actions, registering WebAuthn credentials with `verifier`.
    pub fn built_in_with(verifier: &Verifier) -> Self {
        let id = |raw: &'static str| ProviderId::from_builtin(raw);
        Self::default()
            .with(
                id(required_action::UPDATE_PASSWORD),
                Arc::new(UpdatePassword),
            )
            .with(id(required_action::CONFIGURE_TOTP), Arc::new(ConfigureTotp))
            .with(
                id(required_action::TERMS_AND_CONDITIONS),
                Arc::new(TermsAndConditions),
            )
            .with(id(required_action::VERIFY_EMAIL), Arc::new(VerifyEmail))
            .with(
                id(required_action::WEBAUTHN_REGISTER),
                Arc::new(RegisterWebAuthn::security_key(verifier.clone())),
            )
            .with(
                id(required_action::WEBAUTHN_REGISTER_PASSWORDLESS),
                Arc::new(RegisterWebAuthn::passkey(verifier.clone())),
            )
            .with(
                id(required_action::CONFIGURE_RECOVERY_CODES),
                Arc::new(ConfigureRecoveryCodes),
            )
            .with(
                id(required_action::DELETE_CREDENTIAL),
                Arc::new(DeleteCredential),
            )
            .with(id(required_action::DELETE_ACCOUNT), Arc::new(DeleteAccount))
            .with(id(required_action::UPDATE_PROFILE), Arc::new(UpdateProfile))
            .with(id(required_action::VERIFY_PROFILE), Arc::new(VerifyProfile))
            .with(id(required_action::UPDATE_EMAIL), Arc::new(UpdateEmail))
            .with(id(required_action::UPDATE_LOCALE), Arc::new(UpdateLocale))
    }

    #[must_use]
    pub fn with(self, id: ProviderId, provider: Arc<dyn RequiredActionProvider>) -> Self {
        Self {
            providers: self.providers.into_iter().chain([(id, provider)]).collect(),
            ..self
        }
    }

    /// The `kc_action` alias of the first enabled `defined` action doing `action`.
    pub fn offering<'a>(
        &self,
        defined: &'a [RequiredAction],
        action: CredentialAction,
    ) -> Option<&'a Alias> {
        self.offered(defined, action).map(|defined| &defined.alias)
    }

    /// The `kc_action` alias of the enabled `defined` action of `provider`.
    pub fn initiable<'a>(
        &self,
        defined: &'a [RequiredAction],
        provider: &ProviderId,
    ) -> Option<&'a Alias> {
        defined
            .iter()
            .filter(|defined| defined.enabled && defined.provider == *provider)
            .find(|defined| {
                self.providers
                    .get(&defined.provider)
                    .is_some_and(|known| known.initiated_by_applications())
            })
            .map(|defined| &defined.alias)
    }

    /// The realm's action [`RequiredActions::offering`] names, with its configuration.
    pub fn offered<'a>(
        &self,
        defined: &'a [RequiredAction],
        action: CredentialAction,
    ) -> Option<&'a RequiredAction> {
        defined
            .iter()
            .filter(|defined| defined.enabled)
            .find(|defined| {
                self.providers
                    .get(&defined.provider)
                    .is_some_and(|provider| {
                        provider.initiated_by_applications()
                            && provider.credential_action() == Some(action)
                    })
            })
    }
}

impl fmt::Debug for RequiredActions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequiredActions")
            .field("providers", &self.providers.keys().collect::<Vec<_>>())
            .field("realms", &self.realms.is_some())
            .finish()
    }
}
