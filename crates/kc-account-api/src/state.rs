use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use kc_core::EventPublisher;
use kc_model::{RealmName, Tenant, TenantAddress};
use kc_oidc::{KeySource, MapperRegistry};
use kc_storage::Store;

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
}

impl AccountState {
    /// No event listeners.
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
        }
    }

    /// The state handing events to `events`' listeners.
    #[must_use]
    pub fn with_events(self, events: EventPublisher) -> Self {
        Self { events, ..self }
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
}

impl fmt::Debug for AccountState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountState")
            .field("realms", &self.realms)
            .finish_non_exhaustive()
    }
}
