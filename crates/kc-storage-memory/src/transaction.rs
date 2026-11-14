use std::sync::Arc;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use kc_model::{EntityKind, RealmContext, RealmId, TenantContext, TenantScoped};
use kc_storage::{
    AdminPermissionRepository, AuthenticationFlowRepository, AuthenticationSessionRepository,
    ClientInitialAccessRepository, ClientRepository, ClientScopeRepository,
    ClientSessionRepository, ComponentRepository, CredentialRepository, EventRepository,
    ExtensionRepository, FederatedIdentityRepository, GroupRepository, GuardKey,
    IdentityProviderMapperRepository, IdentityProviderRepository, KeyRepository,
    LocalizationRepository, LoginFailureRepository, OrganizationInvitationRepository,
    OrganizationRepository, OutgoingEmailRepository, OutgoingEventRepository, PolicyRepository,
    RealmRepository, RequiredActionRepository, ResourcePermissionRepository, ResourceRepository,
    ResourceScopeRepository, RevokedTokenRepository, RoleRepository, SingleUseRepository,
    StorageError, StorageResult, TenantTransaction, ThemeImageRepository, UserConsentRepository,
    UserRepository, UserSessionRepository,
};

use crate::atomic::transition;
use crate::state::{TenantState, ensure};
use crate::store::StoreState;

#[derive(Debug)]
pub(crate) struct MemoryTenantTransaction {
    tenant: TenantContext,
    base: Arc<TenantState>,
    base_version: u64,
    working: ArcSwap<TenantState>,
    store: Arc<ArcSwap<StoreState>>,
}

impl MemoryTenantTransaction {
    pub(crate) fn new(
        tenant: TenantContext,
        base: Arc<TenantState>,
        base_version: u64,
        store: Arc<ArcSwap<StoreState>>,
    ) -> Self {
        Self {
            tenant,
            working: ArcSwap::new(Arc::clone(&base)),
            base,
            base_version,
            store,
        }
    }

    pub(crate) fn read<T>(&self, query: impl FnOnce(&TenantState) -> T) -> T {
        query(&self.working.load())
    }

    /// Runs `step` against the working state; `None` as new state means "no change".
    pub(crate) fn apply<T>(
        &self,
        step: impl Fn(&TenantState) -> StorageResult<(Option<TenantState>, T)>,
    ) -> StorageResult<T> {
        transition(&self.working, step)
    }

    pub(crate) fn write<T>(
        &self,
        step: impl Fn(&TenantState) -> StorageResult<(TenantState, T)>,
    ) -> StorageResult<T> {
        self.apply(|state| step(state).map(|(next, output)| (Some(next), output)))
    }

    /// Writes when `step` returns a new state; `Ok(false)` when there was nothing to change.
    pub(crate) fn write_if(
        &self,
        step: impl Fn(&TenantState) -> StorageResult<Option<TenantState>>,
    ) -> StorageResult<bool> {
        self.apply(|state| {
            step(state).map(|next| {
                let changed = next.is_some();
                (next, changed)
            })
        })
    }

    pub(crate) fn remove(
        &self,
        step: impl Fn(&TenantState) -> Option<TenantState>,
    ) -> StorageResult<bool> {
        self.write_if(|state| Ok(step(state)))
    }

    /// The realm id of `realm`, if the context belongs to this transaction's tenant.
    pub(crate) fn scope(&self, realm: RealmContext) -> StorageResult<RealmId> {
        ensure(realm.tenant_id() == self.tenant.tenant_id(), || {
            StorageError::tenant_mismatch(
                EntityKind::Realm,
                self.tenant.tenant_id(),
                realm.tenant_id(),
            )
        })
        .map(|()| realm.realm_id())
    }

    /// `entity`, if it belongs to this transaction's tenant.
    pub(crate) fn owned<E: TenantScoped>(&self, entity: E) -> StorageResult<E> {
        let actual = entity.tenant_id();
        ensure(actual == self.tenant.tenant_id(), || {
            StorageError::tenant_mismatch(E::KIND, self.tenant.tenant_id(), actual)
        })
        .map(|()| entity)
    }
}

#[async_trait]
impl TenantTransaction for MemoryTenantTransaction {
    fn tenant(&self) -> TenantContext {
        self.tenant
    }

    fn realms(&self) -> &dyn RealmRepository {
        self
    }

    fn clients(&self) -> &dyn ClientRepository {
        self
    }

    fn client_scopes(&self) -> &dyn ClientScopeRepository {
        self
    }

    fn roles(&self) -> &dyn RoleRepository {
        self
    }

    fn groups(&self) -> &dyn GroupRepository {
        self
    }

    fn users(&self) -> &dyn UserRepository {
        self
    }

    fn credentials(&self) -> &dyn CredentialRepository {
        self
    }

    fn federated_identities(&self) -> &dyn FederatedIdentityRepository {
        self
    }

    fn user_consents(&self) -> &dyn UserConsentRepository {
        self
    }

    fn identity_providers(&self) -> &dyn IdentityProviderRepository {
        self
    }

    fn identity_provider_mappers(&self) -> &dyn IdentityProviderMapperRepository {
        self
    }

    fn organizations(&self) -> &dyn OrganizationRepository {
        self
    }

    fn authentication_flows(&self) -> &dyn AuthenticationFlowRepository {
        self
    }

    fn required_actions(&self) -> &dyn RequiredActionRepository {
        self
    }

    fn components(&self) -> &dyn ComponentRepository {
        self
    }

    fn extensions(&self) -> &dyn ExtensionRepository {
        self
    }

    fn organization_invitations(&self) -> &dyn OrganizationInvitationRepository {
        self
    }

    fn client_initial_access(&self) -> &dyn ClientInitialAccessRepository {
        self
    }

    fn revoked_tokens(&self) -> &dyn RevokedTokenRepository {
        self
    }

    fn localizations(&self) -> &dyn LocalizationRepository {
        self
    }

    fn theme_images(&self) -> &dyn ThemeImageRepository {
        self
    }

    fn keys(&self) -> &dyn KeyRepository {
        self
    }

    fn user_sessions(&self) -> &dyn UserSessionRepository {
        self
    }

    fn client_sessions(&self) -> &dyn ClientSessionRepository {
        self
    }

    fn single_use(&self) -> &dyn SingleUseRepository {
        self
    }

    fn login_failures(&self) -> &dyn LoginFailureRepository {
        self
    }

    fn events(&self) -> &dyn EventRepository {
        self
    }

    fn authentication_sessions(&self) -> &dyn AuthenticationSessionRepository {
        self
    }

    fn policies(&self) -> &dyn PolicyRepository {
        self
    }

    fn admin_permissions(&self) -> &dyn AdminPermissionRepository {
        self
    }

    fn resource_scopes(&self) -> &dyn ResourceScopeRepository {
        self
    }

    fn resources(&self) -> &dyn ResourceRepository {
        self
    }

    fn resource_permissions(&self) -> &dyn ResourcePermissionRepository {
        self
    }

    fn outgoing_emails(&self) -> &dyn OutgoingEmailRepository {
        self
    }

    fn outgoing_events(&self) -> &dyn OutgoingEventRepository {
        self
    }

    /// Writing transactions of a tenant already commit in turn; guarding makes this one writing.
    async fn guard(&self, _: GuardKey) -> StorageResult<()> {
        self.write(|state| Ok((state.clone(), ())))
    }

    async fn commit(self: Box<Self>) -> StorageResult<()> {
        let working = self.working.load_full();
        if Arc::ptr_eq(&working, &self.base) {
            return Ok(());
        }
        let tenant = self.tenant.tenant_id();
        transition(&self.store, |root| {
            root.published(tenant, self.base_version, Arc::clone(&working))
                .map(|next| (Some(next), ()))
        })
    }

    async fn rollback(self: Box<Self>) -> StorageResult<()> {
        Ok(())
    }
}
