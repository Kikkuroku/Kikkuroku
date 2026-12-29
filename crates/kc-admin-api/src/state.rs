use kc_core::user_profile::ValidatorRegistry;
use kc_federation::Federations;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use kc_authn::{Registry, RequiredActions, builtin};
use kc_broker::Presets;
use kc_core::malware::MalwareScanner;
use kc_core::{
    AdminUi, Administration, BreachSource, BreachedPasswords, EventPublisher, InvitationLimits,
    RecipientLimit,
};
use kc_crypto::{HashVerifiers, PasswordHashing};
use kc_model::{DomainName, Quotas, RealmName, Tenant, TenantAddress, TenantLimits, TenantName};
use kc_oidc::logout::{BackchannelNotifier, NoBackchannel};
use kc_oidc::{KeySource, MapperRegistry};
use kc_storage::Store;

use crate::auth::{AdminAuthorizer, PermissionAuthorizer};
use crate::components::{NoRealmComponents, RealmComponents};
use crate::error::AdminError;
use crate::invitation::{InvitationDelivery, NoDelivery};
use crate::operations::Operations;
use crate::representation::ProviderCatalog;
use crate::user_mail::{NoUserMail, UserMailDelivery};
use crate::vocabulary::limit;

/// How the server addresses tenants and realms. Implemented by the server, which owns tenant
/// resolution and issuer URLs.
pub trait Tenancy: Send + Sync + fmt::Debug {
    /// The tenant a request names through its `Host` header or its path parameters.
    fn tenant_address(
        &self,
        host: Option<&str>,
        path: &BTreeMap<String, String>,
    ) -> Option<TenantAddress>;

    /// The issuer identifier of a realm, as in its tokens' `iss` claim.
    fn issuer(&self, tenant: &Tenant, realm: &RealmName) -> String;

    /// Whether the server answers `domain` itself, so no tenant may have it.
    fn reserves(&self, domain: &DomainName) -> bool;

    /// The tenant whose admin realm administers every tenant.
    fn system_tenant(&self) -> &TenantName;

    /// The name of the realm in each tenant whose admins administer the whole tenant.
    fn admin_realm(&self) -> &RealmName;

    /// Where the browser admin UI runs, which signs in with the `admin-ui` client of admin
    /// realms; nowhere by default.
    fn admin_ui(&self) -> AdminUi {
        AdminUi::default()
    }

    /// What the admins of the realm `realm` of `tenant` administer.
    fn administration(&self, tenant: &TenantName, realm: &RealmName) -> Administration {
        match (realm == self.admin_realm(), tenant == self.system_tenant()) {
            (false, _) => Administration::Realm,
            (true, false) => Administration::Tenant,
            (true, true) => Administration::AllTenants,
        }
    }
}

/// Everything the admin endpoints need.
#[derive(Clone)]
pub struct AdminState {
    store: Arc<dyn Store>,
    tenancy: Arc<dyn Tenancy>,
    keys: Arc<dyn KeySource>,
    authorizer: Arc<dyn AdminAuthorizer>,
    events: EventPublisher,
    hashing: PasswordHashing,
    verifiers: HashVerifiers,
    breaches: BreachSource,
    mappers: MapperRegistry,
    backchannel: Arc<dyn BackchannelNotifier>,
    authenticators: Arc<Registry>,
    required_actions: Arc<RequiredActions>,
    presets: Arc<Presets>,
    invitations: Arc<dyn InvitationDelivery>,
    user_mails: Arc<dyn UserMailDelivery>,
    validators: ValidatorRegistry,
    federations: Federations,
    default_limits: TenantLimits,
    recipient_limit: RecipientLimit,
    invitation_limits: InvitationLimits,
    components: Arc<dyn RealmComponents>,
    document_limit: usize,
    providers: ProviderCatalog,
    scanner: Option<Arc<dyn MalwareScanner>>,
    operations: Arc<Operations>,
}

impl AdminState {
    /// Role-based authorization, no event listeners, the default password hashing, no
    /// back-channel logout and no delivery of invitations or e-mails to users.
    pub fn new(store: Arc<dyn Store>, tenancy: Arc<dyn Tenancy>, keys: Arc<dyn KeySource>) -> Self {
        Self {
            store,
            tenancy,
            keys,
            authorizer: Arc::new(PermissionAuthorizer),
            events: EventPublisher::default(),
            hashing: PasswordHashing::default(),
            verifiers: HashVerifiers::built_in(),
            breaches: BreachSource::default(),
            mappers: MapperRegistry::default(),
            backchannel: Arc::new(NoBackchannel),
            authenticators: Arc::new(builtin::built_in()),
            required_actions: Arc::new(RequiredActions::built_in()),
            presets: Arc::new(Presets::built_in()),
            invitations: Arc::new(NoDelivery),
            user_mails: Arc::new(NoUserMail),
            validators: ValidatorRegistry::new(),
            federations: Federations::default(),
            default_limits: TenantLimits::default(),
            recipient_limit: RecipientLimit::default(),
            invitation_limits: InvitationLimits::default(),
            components: Arc::new(NoRealmComponents),
            document_limit: limit::DOCUMENT_BYTES,
            providers: ProviderCatalog::default(),
            scanner: None,
            operations: Arc::default(),
        }
    }

    /// Scans uploaded images and modules with `scanner` before storing them; without it, they
    /// are stored unscanned.
    #[must_use]
    pub fn with_scanner(self, scanner: Arc<dyn MalwareScanner>) -> Self {
        Self {
            scanner: Some(scanner),
            ..self
        }
    }

    pub(crate) fn scanner(&self) -> Option<&dyn MalwareScanner> {
        self.scanner.as_deref()
    }

    /// Lists `providers` as the installation's (`GET server-info`); without it, none.
    #[must_use]
    pub fn with_providers(self, providers: ProviderCatalog) -> Self {
        Self { providers, ..self }
    }

    pub(crate) fn providers(&self) -> &ProviderCatalog {
        &self.providers
    }

    /// Runs the WebAssembly components realms install with `components`; without it, none.
    #[must_use]
    pub fn with_components(self, components: Arc<dyn RealmComponents>) -> Self {
        Self { components, ..self }
    }

    pub(crate) fn components(&self) -> &dyn RealmComponents {
        self.components.as_ref()
    }

    /// Knows `operations`, the router's own, to check permissions for them.
    pub(crate) fn with_operations(self, operations: Operations) -> Self {
        Self {
            operations: Arc::new(operations),
            ..self
        }
    }

    pub(crate) fn operations(&self) -> &Operations {
        &self.operations
    }

    /// Takes realm and tenant documents of at most `document_limit` bytes.
    #[must_use]
    pub fn with_document_limit(self, document_limit: usize) -> Self {
        Self {
            document_limit,
            ..self
        }
    }

    pub(crate) const fn document_limit(&self) -> usize {
        self.document_limit
    }

    /// What every tenant may use unless its own limits say otherwise; unlimited by default.
    #[must_use]
    pub fn with_default_limits(self, default_limits: TenantLimits) -> Self {
        Self {
            default_limits,
            ..self
        }
    }

    /// How many invitation e-mails one address gets from a realm in a period.
    #[must_use]
    pub fn with_recipient_limit(self, recipient_limit: RecipientLimit) -> Self {
        Self {
            recipient_limit,
            ..self
        }
    }

    pub(crate) const fn recipient_limit(&self) -> RecipientLimit {
        self.recipient_limit
    }

    /// How many invitations an organization may have pending and send to new addresses.
    #[must_use]
    pub fn with_invitation_limits(self, invitation_limits: InvitationLimits) -> Self {
        Self {
            invitation_limits,
            ..self
        }
    }

    pub(crate) const fn invitation_limits(&self) -> InvitationLimits {
        self.invitation_limits
    }

    /// What every tenant may use unless its own limits say otherwise.
    pub(crate) const fn default_limits(&self) -> TenantLimits {
        self.default_limits
    }

    /// The quotas `tenant` runs under: its own, else the defaults.
    pub(crate) fn quotas(&self, tenant: &Tenant) -> Quotas {
        tenant.limits.over(self.default_limits).quotas()
    }

    /// Previews tokens with `mappers`, those the server issues them with.
    #[must_use]
    pub fn with_mappers(self, mappers: MapperRegistry) -> Self {
        Self { mappers, ..self }
    }

    pub(crate) fn mappers(&self) -> &MapperRegistry {
        &self.mappers
    }

    /// Checks the realms' user federation providers through `federations`.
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

    /// Validates user profiles with `validators`, custom ones included.
    #[must_use]
    pub fn with_validators(self, validators: ValidatorRegistry) -> Self {
        Self { validators, ..self }
    }

    pub(crate) fn validators(&self) -> &ValidatorRegistry {
        &self.validators
    }

    /// How organization invitations reach their invitees.
    #[must_use]
    pub fn with_invitations(self, invitations: Arc<dyn InvitationDelivery>) -> Self {
        Self {
            invitations,
            ..self
        }
    }

    /// How e-mails administrators send users get to them.
    #[must_use]
    pub fn with_user_mails(self, user_mails: Arc<dyn UserMailDelivery>) -> Self {
        Self { user_mails, ..self }
    }

    /// The flow step providers flows are checked against: the built-in ones by default, the
    /// login engine's in a server.
    #[must_use]
    pub fn with_authenticators(self, authenticators: Registry) -> Self {
        Self {
            authenticators: Arc::new(authenticators),
            ..self
        }
    }

    /// The required action providers realms may register actions of: the built-in ones by
    /// default, the login service's in a server.
    #[must_use]
    pub fn with_required_actions(self, required_actions: RequiredActions) -> Self {
        Self {
            required_actions: Arc::new(required_actions),
            ..self
        }
    }

    /// The presets identity providers may be configured from: the built-in ones by default.
    #[must_use]
    pub fn with_presets(self, presets: Presets) -> Self {
        Self {
            presets: Arc::new(presets),
            ..self
        }
    }

    /// How clients are told over the back channel that sessions ended by an admin are over.
    #[must_use]
    pub fn with_backchannel(self, backchannel: Arc<dyn BackchannelNotifier>) -> Self {
        Self {
            backchannel,
            ..self
        }
    }

    #[must_use]
    pub fn with_authorizer(self, authorizer: Arc<dyn AdminAuthorizer>) -> Self {
        Self { authorizer, ..self }
    }

    #[must_use]
    pub fn with_events(self, events: EventPublisher) -> Self {
        Self { events, ..self }
    }

    /// Cheaper parameters for tests. Logins rehash every password to
    /// `PasswordHashing::default()`, so a server keeps the default.
    #[must_use]
    pub fn with_password_hashing(self, hashing: PasswordHashing) -> Self {
        Self { hashing, ..self }
    }

    pub(crate) fn store(&self) -> &dyn Store {
        self.store.as_ref()
    }

    pub(crate) fn tenancy(&self) -> &dyn Tenancy {
        self.tenancy.as_ref()
    }

    pub(crate) fn keys(&self) -> &dyn KeySource {
        self.keys.as_ref()
    }

    pub(crate) fn authorizer(&self) -> &dyn AdminAuthorizer {
        self.authorizer.as_ref()
    }

    pub(crate) fn events(&self) -> &EventPublisher {
        &self.events
    }

    pub(crate) const fn hashing(&self) -> PasswordHashing {
        self.hashing
    }

    /// Checks imported password hashes and previous passwords with `verifiers`, e.g. besides
    /// the built-in ones some for hashes imported from another system.
    #[must_use]
    pub fn with_password_verifiers(self, verifiers: HashVerifiers) -> Self {
        Self { verifiers, ..self }
    }

    pub(crate) fn verifiers(&self) -> &HashVerifiers {
        &self.verifiers
    }

    /// Asks `breaches` whether passwords administrators set appeared in breaches, for realms
    /// that refuse them.
    #[must_use]
    pub fn with_breached_passwords(self, breaches: BreachSource) -> Self {
        Self { breaches, ..self }
    }

    pub(crate) fn breaches(&self) -> &dyn BreachedPasswords {
        self.breaches.get()
    }

    pub(crate) fn authenticators(&self) -> &Registry {
        &self.authenticators
    }

    pub(crate) fn required_actions(&self) -> &RequiredActions {
        &self.required_actions
    }

    pub(crate) fn presets(&self) -> &Presets {
        &self.presets
    }

    pub(crate) fn backchannel(&self) -> Arc<dyn BackchannelNotifier> {
        Arc::clone(&self.backchannel)
    }

    pub(crate) fn invitations(&self) -> Arc<dyn InvitationDelivery> {
        Arc::clone(&self.invitations)
    }

    pub(crate) fn user_mails(&self) -> Arc<dyn UserMailDelivery> {
        Arc::clone(&self.user_mails)
    }

    /// The enabled tenant `address` names.
    pub(crate) async fn enabled_tenant(
        &self,
        address: &TenantAddress,
    ) -> Result<Option<Tenant>, AdminError> {
        let sys = self.store.begin_system().await?;
        let tenant = match address {
            TenantAddress::Name(name) => sys.tenants().get_by_name(name).await?,
            TenantAddress::Domain(domain) => sys.tenants().get_by_domain(domain).await?,
        };
        sys.rollback().await?;
        Ok(tenant.filter(|tenant| tenant.enabled))
    }
}

impl fmt::Debug for AdminState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminState")
            .field("store", &self.store)
            .field("tenancy", &self.tenancy)
            .field("authorizer", &self.authorizer)
            .field("events", &self.events)
            .finish_non_exhaustive()
    }
}
