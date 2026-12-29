mod answer;
mod authenticated;
mod authorize;
mod begin;
mod browser;
mod context;
mod device;
mod events;
mod finish;
mod identify;
mod impersonated;
mod login;
mod proceed;
mod rejection;
mod restarts;
mod show;
mod signing;
mod silently;
mod transport;

use std::fmt;
use std::sync::Arc;

use kc_authn::component::{RealmActions, RealmSteps};
use kc_authn::{FlowEngine, RequiredActions};
use kc_broker::{Broker, RealmIdpMappers};
use kc_core::user_profile::ValidatorRegistry;
use kc_core::{BreachSource, EventPublisher};
use kc_crypto::HashVerifiers;
use kc_federation::Federations;
use kc_oidc::client_auth::{JwksResolver, NoRemoteJwks};

use crate::action::ActionTokens;

pub(crate) use self::authorize::refusal_of;
pub use self::browser::{Browser, Cookies, Identity, Navigation};
pub(crate) use self::events::end_sessions;
pub(crate) use self::finish::{with_note, with_value};
pub use self::login::{Login, Outcome};
pub(crate) use self::rejection::failure_code;
pub(crate) use self::transport::Transport;

/// Runs browser logins: validates authorization requests, drives the realm's flows (browser,
/// registration, credential reset) and the user's required actions, opens action links, and
/// finishes with an authorization code. Ends single sign-on sessions on RP-initiated logout.
#[derive(Debug, Clone, Default)]
pub struct LoginService {
    engine: FlowEngine,
    actions: RequiredActions,
    events: EventPublisher,
    pub(crate) links: ActionTokens,
    pub(crate) broker: Broker,
    validators: ValidatorRegistry,
    federations: Federations,
    verifiers: HashVerifiers,
    breaches: BreachSource,
    client_keys: ClientKeys,
}

/// Fetches the key sets request objects are verified with; without remote access by default.
#[derive(Clone)]
struct ClientKeys(Arc<dyn JwksResolver>);

impl Default for ClientKeys {
    fn default() -> Self {
        Self(Arc::new(NoRemoteJwks))
    }
}

impl fmt::Debug for ClientKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientKeys").finish_non_exhaustive()
    }
}

impl LoginService {
    /// The engine running the realms' flows, with its providers.
    pub fn engine(&self) -> &FlowEngine {
        &self.engine
    }

    /// The required actions users go through, by provider id.
    pub fn actions(&self) -> &RequiredActions {
        &self.actions
    }

    /// With the built-in action links.
    pub fn new(engine: FlowEngine, actions: RequiredActions) -> Self {
        Self {
            engine,
            actions,
            events: EventPublisher::default(),
            links: ActionTokens::built_in(),
            broker: Broker::default(),
            validators: ValidatorRegistry::new(),
            federations: Federations::default(),
            verifiers: HashVerifiers::built_in(),
            breaches: BreachSource::default(),
            client_keys: ClientKeys::default(),
        }
    }

    /// Verifies request objects with remote client key sets fetched through `client_keys`.
    #[must_use]
    pub fn with_client_keys(self, client_keys: Arc<dyn JwksResolver>) -> Self {
        Self {
            client_keys: ClientKeys(client_keys),
            ..self
        }
    }

    /// Signs users in through identity providers with `broker`.
    #[must_use]
    pub fn with_broker(self, broker: Broker) -> Self {
        Self { broker, ..self }
    }

    /// The service also running the identity provider mappers realms install.
    #[must_use]
    pub fn with_realm_idp_mappers(self, realms: Arc<dyn RealmIdpMappers>) -> Self {
        Self {
            broker: self.broker.with_realm_mappers(realms),
            ..self
        }
    }

    /// The service also running the flow steps realms install.
    #[must_use]
    pub fn with_realm_steps(self, realms: Arc<dyn RealmSteps>) -> Self {
        Self {
            engine: self.engine.with_realm_steps(realms),
            ..self
        }
    }

    /// The service also running the required actions realms install.
    #[must_use]
    pub fn with_realm_actions(self, realms: Arc<dyn RealmActions>) -> Self {
        Self {
            actions: self.actions.with_realm_actions(realms),
            ..self
        }
    }

    #[must_use]
    pub fn with_events(self, events: EventPublisher) -> Self {
        Self { events, ..self }
    }

    /// Validates user profiles with `validators`, custom ones included.
    #[must_use]
    pub fn with_validators(self, validators: ValidatorRegistry) -> Self {
        Self { validators, ..self }
    }

    pub(crate) fn validators(&self) -> &ValidatorRegistry {
        &self.validators
    }

    /// The kinds of user federation provider logins find users at.
    pub fn federations(&self) -> &Federations {
        &self.federations
    }

    /// Finds and checks users in the realms' user federation providers through `federations`.
    #[must_use]
    pub fn with_federations(self, federations: Federations) -> Self {
        Self {
            federations,
            ..self
        }
    }

    /// Checks stored passwords with `verifiers`, e.g. besides the built-in ones some for hashes
    /// imported from another system.
    #[must_use]
    pub fn with_password_verifiers(self, verifiers: HashVerifiers) -> Self {
        Self { verifiers, ..self }
    }

    /// What stored passwords are checked with.
    pub fn password_verifiers(&self) -> &HashVerifiers {
        &self.verifiers
    }

    /// Whom new passwords' breaches are asked of.
    pub fn breached_passwords(&self) -> &BreachSource {
        &self.breaches
    }

    /// Asks `breaches` whether new passwords appeared in breaches, for realms that refuse them.
    #[must_use]
    pub fn with_breached_passwords(self, breaches: BreachSource) -> Self {
        Self { breaches, ..self }
    }

    #[must_use]
    pub fn with_action_tokens(self, links: ActionTokens) -> Self {
        Self { links, ..self }
    }

    /// Where login and logout events go.
    pub(crate) fn publisher(&self) -> &EventPublisher {
        &self.events
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_the_identity_cookie() {
        const VALUE: &str = "identity-cookie-value";
        let identity = Identity {
            value: VALUE.to_owned(),
            expires_at: kc_model::Timestamp::now(),
            persistent: false,
        };
        let shown = format!("{identity:?}");
        assert!(!shown.contains(VALUE), "{shown}");
    }
}
