use kc_model::Client;
use kc_model::realm::Executor;

use super::binding::{Authenticators, Dpop, HolderOfKey};
use super::clients::{Algorithms, Confidential, Consent, NoFullScope, SignedResponses};
use super::encryption::EncryptionAlgorithms;
use super::requests::{Objects, Pkce, Pushed};
use super::resources::ResourceIndicators;
use super::rotation::SecretRotation;
use super::uris::{SecureLogout, SecureUris};
use super::{PolicyEvent, Setup};

/// One executor: how it sets clients up, and what it refuses.
pub(super) trait PolicyExecutor {
    fn configured(&self, client: Client, _setup: &Setup<'_>) -> Client {
        client
    }

    /// The reason `event` is refused.
    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str>;
}

pub(super) fn rule(executor: &Executor) -> Box<dyn PolicyExecutor + '_> {
    match executor {
        Executor::Pkce { auto_configure } => Box::new(Pkce(*auto_configure)),
        Executor::ClientAuthenticator { allowed } => Box::new(Authenticators(allowed)),
        Executor::SecureClientUris { allow_loopback } => Box::new(SecureUris(*allow_loopback)),
        Executor::PushedRequests { auto_configure } => Box::new(Pushed(*auto_configure)),
        Executor::Dpop { auto_configure } => Box::new(Dpop(*auto_configure)),
        Executor::HolderOfKey { auto_configure } => Box::new(HolderOfKey(*auto_configure)),
        Executor::RequestObjects { auto_configure } => Box::new(Objects(*auto_configure)),
        Executor::ConsentRequired { auto_configure } => Box::new(Consent(*auto_configure)),
        Executor::FullScopeDisabled { auto_configure } => Box::new(NoFullScope(*auto_configure)),
        Executor::ConfidentialClient => Box::new(Confidential),
        Executor::SignedResponses => Box::new(SignedResponses),
        Executor::ResourceIndicators => Box::new(ResourceIndicators),
        Executor::SecureLogout { allow_frontchannel } => {
            Box::new(SecureLogout(*allow_frontchannel))
        }
        Executor::SecretRotation {
            lifespan,
            grace_period,
            renewal_window,
        } => Box::new(SecretRotation {
            lifespan: *lifespan,
            grace_period: *grace_period,
            renewal_window: *renewal_window,
        }),
        Executor::SigningAlgorithms { allowed, default } => Box::new(Algorithms {
            allowed,
            default: *default,
        }),
        Executor::EncryptionAlgorithms {
            key_management,
            content,
            auto_configure,
        } => Box::new(EncryptionAlgorithms {
            key_management,
            content,
            auto_configure: *auto_configure,
        }),
    }
}

/// `client` with its OpenID Connect settings changed by `change`.
pub(super) fn with_oidc(
    client: Client,
    change: impl FnOnce(kc_model::OidcSettings) -> kc_model::OidcSettings,
) -> Client {
    match client.oidc().cloned() {
        Some(settings) => client.with_oidc(change(settings)),
        None => client,
    }
}

pub(super) fn setting(
    client: &Client,
    holds: impl FnOnce(&kc_model::OidcSettings) -> bool,
) -> bool {
    client.oidc().is_some_and(holds)
}

pub(super) fn required(holds: bool, reason: &'static str) -> Result<(), &'static str> {
    if holds { Ok(()) } else { Err(reason) }
}
