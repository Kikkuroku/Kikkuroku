mod accounts;
mod oidc;
mod trusting;
mod wiring;

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use kc_admin_api::components::RealmComponents;
use kc_core::EventPublisher;
use kc_core::user_profile::ValidatorRegistry;
use kc_email::{EmailRenderer, EmailTemplates, UnavailableTemplates};
use kc_model::{ProviderId, Quotas, Realm, Tenant, TenantAddress, TenantLimits};
use kc_storage::{StorageResult, Store};

use crate::components::RealmProviders;
use crate::config::ServerConfig;
use crate::error::ApiError;
use crate::extension::Extensions;
use crate::health::{Draining, HealthBoard};
use crate::jobs::OutboxWaker;
use crate::limits::RequestLimiter;

pub use self::oidc::OidcServices;

/// The id realms name the logging listener by.
pub const LOG_LISTENER: &str = "log";

pub(super) fn built_in_id(id: &'static str) -> ProviderId {
    ProviderId::from_builtin(id)
}

/// The built-in e-mail templates, or a stand-in failing every e-mail when they could not be
/// built.
pub(super) fn built_in_emails() -> Arc<dyn EmailRenderer> {
    match EmailTemplates::built_in() {
        Ok(templates) => Arc::new(templates),
        Err(err) => {
            tracing::error!(error = %err, "the built-in e-mail templates could not be built");
            Arc::new(UnavailableTemplates::new(&err))
        }
    }
}

/// Realms whose parsed keys are kept in memory.
pub(super) const KEY_RING_CAPACITY: u64 = 10_000;

#[derive(Clone)]
pub struct AppState {
    store: Arc<dyn Store>,
    config: Arc<ServerConfig>,
    oidc: Arc<OidcServices>,
    extensions: Arc<Extensions>,
    realms: RealmProviders,
    outbox: OutboxWaker,
    events: EventPublisher,
    draining: Draining,
    health: HealthBoard,
    limiter: Arc<RequestLimiter>,
}

impl fmt::Debug for AppState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppState")
            .field("store", &self.store)
            .finish_non_exhaustive()
    }
}

impl AppState {
    pub fn new(store: Arc<dyn Store>, config: ServerConfig) -> Self {
        Self {
            store,
            config: Arc::new(config),
            oidc: Arc::new(OidcServices::default()),
            extensions: Arc::new(Extensions::default()),
            realms: RealmProviders::default(),
            outbox: OutboxWaker::default(),
            events: EventPublisher::default(),
            draining: Draining::default(),
            health: HealthBoard::default(),
            limiter: Arc::new(RequestLimiter::default()),
        }
        .wired()
    }

    /// The state with what `extensions` add that the OpenID Connect services do not hold:
    /// presets, the admin authorizer, event listeners and realm routes. Build the services
    /// with [`OidcServices::extended`] from the same extensions.
    #[must_use]
    pub fn with_extensions(self, extensions: Extensions) -> Self {
        Self {
            extensions: Arc::new(extensions),
            ..self
        }
        .wired()
    }

    /// Every event listener and sink realms may name: the built-in `email` and `log`
    /// listeners, the `webhook` sink when configured, and the extensions' listeners and sinks.
    pub(crate) fn events(&self) -> &EventPublisher {
        &self.events
    }

    pub fn extensions(&self) -> &Extensions {
        &self.extensions
    }

    /// The state running the components realms install with `realms`.
    #[must_use]
    pub fn with_realm_components(self, realms: RealmProviders) -> Self {
        Self { realms, ..self }.wired()
    }

    pub(crate) fn realm_components(&self) -> Arc<dyn RealmComponents> {
        self.realms.admin()
    }

    pub(crate) fn realm_providers(&self) -> &RealmProviders {
        &self.realms
    }

    /// The profile validators: the extensions' and those realms install.
    pub(crate) fn validators(&self) -> ValidatorRegistry {
        self.realms.validators(self.extensions.validators())
    }

    #[must_use]
    pub fn with_oidc(self, oidc: OidcServices) -> Self {
        Self {
            oidc: Arc::new(oidc),
            ..self
        }
        .wired()
    }

    pub fn store(&self) -> &dyn Store {
        self.store.as_ref()
    }

    pub(crate) fn shared_store(&self) -> Arc<dyn Store> {
        Arc::clone(&self.store)
    }

    pub fn config(&self) -> &ServerConfig {
        &self.config
    }

    /// What `tenant` may use: its own limits, else the configured defaults.
    pub fn limits(&self, tenant: &Tenant) -> TenantLimits {
        tenant.limits.over(self.config.limits)
    }

    pub fn quotas(&self, tenant: &Tenant) -> Quotas {
        self.limits(tenant).quotas()
    }

    pub fn oidc(&self) -> &OidcServices {
        &self.oidc
    }

    /// Wakes the job that sends queued e-mails.
    pub fn outbox(&self) -> &OutboxWaker {
        &self.outbox
    }

    /// Started when the instance shuts down.
    pub fn draining(&self) -> &Draining {
        &self.draining
    }

    /// This instance's request buckets.
    pub fn limiter(&self) -> &RequestLimiter {
        &self.limiter
    }

    pub fn health(&self) -> &HealthBoard {
        &self.health
    }

    pub(crate) fn health_interval(&self) -> Duration {
        Duration::from_secs(self.config.health.interval_secs.get())
    }

    /// The issuer identifier of `realm`.
    pub fn issuer(&self, tenant: &Tenant, realm: &Realm) -> String {
        self.config
            .tenancy
            .resolution
            .issuer(&self.config.http.public_url, tenant, &realm.name)
    }

    /// The enabled tenant `address` names.
    pub(crate) async fn tenant(&self, address: &TenantAddress) -> Result<Tenant, ApiError> {
        self.enabled_tenant(address)
            .await?
            .ok_or_else(ApiError::not_found)
    }

    /// The enabled tenant `address` names, if one does.
    pub(crate) async fn enabled_tenant(
        &self,
        address: &TenantAddress,
    ) -> StorageResult<Option<Tenant>> {
        let sys = self.store.begin_system().await?;
        let tenant = match address {
            TenantAddress::Name(name) => sys.tenants().get_by_name(name).await?,
            TenantAddress::Domain(domain) => sys.tenants().get_by_domain(domain).await?,
        };
        sys.rollback().await?;
        Ok(tenant.filter(|tenant| tenant.enabled))
    }
}
