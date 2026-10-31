use kc_core::user_profile::ValidatorRegistry;
use kc_federation::Federations;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use kc_authn::{Registry, RequiredActions, builtin};
use kc_core::EventPublisher;
use kc_model::{RealmName, Tenant, TenantAddress};
use kc_oidc::logout::{BackchannelNotifier, NoBackchannel};
use kc_oidc::{KeySource, MapperRegistry};
use kc_storage::Store;

use crate::device::{DeviceDetector, ProductTokens};

/// How the server addresses realms. Implemented by the server, which owns tenant resolution
/// and issuer URLs.
pub trait Realms: Send + Sync + fmt::Debug {
    /// The tenant a request names through its `Host` header or its path parameters.
    fn tenant_address(
        &self,
        host: Option<&str>,
        path: &BTreeMap<String, String>,
    ) -> Option<TenantAddress>;

    /// The issuer identifier of a realm, as in its tokens' `iss` claim.
    fn issuer(&self, tenant: &Tenant, realm: &RealmName) -> String;
}

/// Everything the account endpoints need.
#[derive(Clone)]
pub struct AccountState {
    store: Arc<dyn Store>,
    realms: Arc<dyn Realms>,
    keys: Arc<dyn KeySource>,
    mappers: MapperRegistry,
    events: EventPublisher,
    authenticators: Arc<Registry>,
    actions: Arc<RequiredActions>,
    devices: Arc<dyn DeviceDetector>,
    backchannel: Arc<dyn BackchannelNotifier>,
    validators: ValidatorRegistry,
    federations: Federations,
}

impl AccountState {
    /// No event listeners and no back-channel logout; the built-in flow steps, required
    /// actions and device detection.
    pub fn new(
        store: Arc<dyn Store>,
        realms: Arc<dyn Realms>,
        keys: Arc<dyn KeySource>,
        mappers: MapperRegistry,
    ) -> Self {
        Self {
            store,
            realms,
            keys,
            mappers,
            events: EventPublisher::default(),
            authenticators: Arc::new(builtin::built_in()),
            actions: Arc::new(RequiredActions::built_in()),
            devices: Arc::new(ProductTokens),
            backchannel: Arc::new(NoBackchannel),
            validators: ValidatorRegistry::new(),
            federations: Federations::default(),
        }
    }

    /// Leaves the attributes the users' federation providers own to them.
    #[must_use]
    pub fn with_federations(self, federations: Federations) -> Self {
        Self {
            federations,
            ..self
        }
    }

    pub(crate) fn federations(&self) -> &Federations {
        &self.federations
    }

    /// Validates profiles with `validators`, custom ones included.
    #[must_use]
    pub fn with_validators(self, validators: ValidatorRegistry) -> Self {
        Self { validators, ..self }
    }

    /// The state handing events to `events`' listeners.
    #[must_use]
    pub fn with_events(self, events: EventPublisher) -> Self {
        Self { events, ..self }
    }

    /// The flow steps the realms' flows run.
    #[must_use]
    pub fn with_authenticators(self, authenticators: Registry) -> Self {
        Self {
            authenticators: Arc::new(authenticators),
            ..self
        }
    }

    #[must_use]
    pub fn with_devices(self, devices: Arc<dyn DeviceDetector>) -> Self {
        Self { devices, ..self }
    }

    /// Tells clients using back-channel logout about the sessions users end.
    #[must_use]
    pub fn with_backchannel(self, backchannel: Arc<dyn BackchannelNotifier>) -> Self {
        Self {
            backchannel,
            ..self
        }
    }

    /// The required actions clients may ask for.
    #[must_use]
    pub fn with_required_actions(self, actions: RequiredActions) -> Self {
        Self {
            actions: Arc::new(actions),
            ..self
        }
    }

    pub(crate) fn store(&self) -> &dyn Store {
        self.store.as_ref()
    }

    pub(crate) fn realms(&self) -> &dyn Realms {
        self.realms.as_ref()
    }

    pub(crate) fn keys(&self) -> &dyn KeySource {
        self.keys.as_ref()
    }

    pub(crate) fn mappers(&self) -> &MapperRegistry {
        &self.mappers
    }

    pub(crate) fn events(&self) -> &EventPublisher {
        &self.events
    }

    pub(crate) fn authenticators(&self) -> &Registry {
        &self.authenticators
    }

    pub(crate) fn actions(&self) -> &RequiredActions {
        &self.actions
    }

    pub(crate) fn devices(&self) -> &dyn DeviceDetector {
        self.devices.as_ref()
    }

    pub(crate) fn backchannel(&self) -> &dyn BackchannelNotifier {
        self.backchannel.as_ref()
    }

    pub(crate) fn validators(&self) -> &ValidatorRegistry {
        &self.validators
    }
}

impl fmt::Debug for AccountState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountState")
            .field("realms", &self.realms)
            .finish_non_exhaustive()
    }
}
