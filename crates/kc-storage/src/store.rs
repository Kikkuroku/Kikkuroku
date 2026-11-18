use std::fmt::Debug;

use async_trait::async_trait;
use kc_model::{TenantContext, Timestamp};

use crate::error::StorageResult;
use crate::guard::GuardKey;
use crate::repository::{
    AdminPermissionRepository, AuthenticationFlowRepository, AuthenticationSessionRepository,
    ClientInitialAccessRepository, ClientRepository, ClientScopeRepository,
    ClientSessionRepository, ComponentRepository, CredentialRepository, EventRepository,
    ExtensionRepository, FederatedIdentityRepository, GroupRepository,
    IdentityProviderMapperRepository, IdentityProviderRepository, InstanceReportRepository,
    JobLeaseRepository, KeyRepository, LocalizationRepository, LoginFailureRepository,
    OrganizationInvitationRepository, OrganizationRepository, OutgoingEmailRepository,
    OutgoingEventRepository, PolicyRepository, RealmRepository, RequiredActionRepository,
    ResourcePermissionRepository, ResourceRepository, ResourceScopeRepository,
    RevokedTokenRepository, RoleRepository, SingleUseRepository, TenantRepository,
    ThemeImageRepository, UserConsentRepository, UserRepository, UserSessionRepository,
};

#[async_trait]
pub trait Store: Send + Sync + Debug + 'static {
    /// Fails with `NotFound` if the tenant does not exist, here or on the first operation.
    async fn begin(&self, tenant: TenantContext) -> StorageResult<Box<dyn TenantTransaction>>;

    async fn begin_system(&self) -> StorageResult<Box<dyn SystemTransaction>>;
}

/// A snapshot-isolated unit of work over one tenant. Dropping it without `commit` rolls it
/// back. A failed operation leaves the transaction unchanged and usable.
#[async_trait]
pub trait TenantTransaction: Send + Sync + Debug {
    fn tenant(&self) -> TenantContext;

    fn realms(&self) -> &dyn RealmRepository;
    fn clients(&self) -> &dyn ClientRepository;
    fn client_scopes(&self) -> &dyn ClientScopeRepository;
    fn roles(&self) -> &dyn RoleRepository;
    fn groups(&self) -> &dyn GroupRepository;
    fn users(&self) -> &dyn UserRepository;
    fn credentials(&self) -> &dyn CredentialRepository;
    fn federated_identities(&self) -> &dyn FederatedIdentityRepository;
    fn user_consents(&self) -> &dyn UserConsentRepository;
    fn identity_providers(&self) -> &dyn IdentityProviderRepository;
    fn identity_provider_mappers(&self) -> &dyn IdentityProviderMapperRepository;
    fn organizations(&self) -> &dyn OrganizationRepository;
    fn organization_invitations(&self) -> &dyn OrganizationInvitationRepository;
    fn authentication_flows(&self) -> &dyn AuthenticationFlowRepository;
    fn required_actions(&self) -> &dyn RequiredActionRepository;
    fn components(&self) -> &dyn ComponentRepository;
    fn extensions(&self) -> &dyn ExtensionRepository;
    fn client_initial_access(&self) -> &dyn ClientInitialAccessRepository;
    fn revoked_tokens(&self) -> &dyn RevokedTokenRepository;
    fn localizations(&self) -> &dyn LocalizationRepository;
    fn theme_images(&self) -> &dyn ThemeImageRepository;
    fn keys(&self) -> &dyn KeyRepository;
    fn user_sessions(&self) -> &dyn UserSessionRepository;
    fn client_sessions(&self) -> &dyn ClientSessionRepository;
    fn single_use(&self) -> &dyn SingleUseRepository;
    fn login_failures(&self) -> &dyn LoginFailureRepository;
    fn events(&self) -> &dyn EventRepository;
    fn authentication_sessions(&self) -> &dyn AuthenticationSessionRepository;
    fn policies(&self) -> &dyn PolicyRepository;
    fn admin_permissions(&self) -> &dyn AdminPermissionRepository;
    fn resource_scopes(&self) -> &dyn ResourceScopeRepository;
    fn resources(&self) -> &dyn ResourceRepository;
    fn resource_permissions(&self) -> &dyn ResourcePermissionRepository;
    fn outgoing_emails(&self) -> &dyn OutgoingEmailRepository;
    fn outgoing_events(&self) -> &dyn OutgoingEventRepository;

    /// Makes this transaction and every concurrent one guarding `key` commit in turn: of two,
    /// the one finishing second fails with a retryable `Conflict`, here or at `commit`. A count
    /// taken after guarding its key thus sees every creation it gates.
    async fn guard(&self, key: GuardKey) -> StorageResult<()>;

    /// Fails with `Conflict` when a concurrent transaction committed conflicting changes.
    async fn commit(self: Box<Self>) -> StorageResult<()>;
    async fn rollback(self: Box<Self>) -> StorageResult<()>;
}

#[async_trait]
pub trait SystemTransaction: Send + Sync + Debug {
    fn tenants(&self) -> &dyn TenantRepository;
    fn job_leases(&self) -> &dyn JobLeaseRepository;
    fn instance_reports(&self) -> &dyn InstanceReportRepository;

    /// The storage's clock, which every instance sharing it compares its own with; the
    /// memory store's is the process clock.
    async fn clock(&self) -> StorageResult<Timestamp>;

    async fn commit(self: Box<Self>) -> StorageResult<()>;
    async fn rollback(self: Box<Self>) -> StorageResult<()>;
}
