use std::fmt;

use async_trait::async_trait;
use kc_model::{EntityKind, RealmContext, RealmScoped, TenantContext, TenantId};
use kc_storage::{
    AuthenticationFlowRepository, ClientInitialAccessRepository, ClientRepository,
    ClientScopeRepository, ClientSessionRepository, ComponentRepository, CredentialRepository,
    EventRepository, FederatedIdentityRepository, GroupRepository,
    IdentityProviderMapperRepository, IdentityProviderRepository, KeyRepository,
    LocalizationRepository, LoginFailureRepository, OrganizationInvitationRepository,
    OrganizationRepository, RealmRepository, RequiredActionRepository, RevokedTokenRepository,
    RoleRepository, SingleUseRepository, StorageError, StorageResult, SystemTransaction,
    TenantRepository, TenantTransaction, UserConsentRepository, UserRepository,
    UserSessionRepository,
};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::error::{OpResult, Operation};
use crate::session::Session;

/// Bind values of the realm an operation works in.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Scope {
    pub(crate) tenant: Uuid,
    pub(crate) realm: Uuid,
}

pub(crate) struct PgTenantTransaction {
    tenant: TenantContext,
    session: Session,
}

impl PgTenantTransaction {
    pub(crate) fn new(tenant: TenantContext, session: Session) -> Self {
        Self { tenant, session }
    }

    pub(crate) fn owns(&self, tenant: TenantId, entity: EntityKind) -> StorageResult<()> {
        let expected = self.tenant.tenant_id();
        (tenant == expected)
            .then_some(())
            .ok_or_else(|| StorageError::tenant_mismatch(entity, expected, tenant))
    }

    pub(crate) fn scope(&self, realm: RealmContext, entity: EntityKind) -> StorageResult<Scope> {
        self.owns(realm.tenant_id(), entity).map(|()| Scope {
            tenant: realm.tenant_id().into(),
            realm: realm.realm_id().into(),
        })
    }

    pub(crate) fn scope_of<E: RealmScoped>(&self, entity: &E) -> StorageResult<Scope> {
        self.scope(entity.realm_context(), E::KIND)
    }

    pub(crate) fn tenant_uuid(&self) -> Uuid {
        self.tenant.tenant_id().into()
    }

    pub(crate) async fn read<T>(
        &self,
        entity: EntityKind,
        op: impl AsyncFnOnce(&mut PgConnection) -> OpResult<T>,
    ) -> StorageResult<T> {
        self.session.read(entity, op).await
    }

    pub(crate) async fn write<T>(
        &self,
        entity: EntityKind,
        op: impl AsyncFnOnce(&mut PgConnection) -> OpResult<T>,
    ) -> StorageResult<T> {
        self.session.write(entity, Operation::Write, op).await
    }

    pub(crate) async fn remove<T>(
        &self,
        entity: EntityKind,
        op: impl AsyncFnOnce(&mut PgConnection) -> OpResult<T>,
    ) -> StorageResult<T> {
        self.session.write(entity, Operation::Delete, op).await
    }
}

impl fmt::Debug for PgTenantTransaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgTenantTransaction")
            .field("tenant", &self.tenant)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl TenantTransaction for PgTenantTransaction {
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

    fn organization_invitations(&self) -> &dyn OrganizationInvitationRepository {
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

    fn client_initial_access(&self) -> &dyn ClientInitialAccessRepository {
        self
    }

    fn revoked_tokens(&self) -> &dyn RevokedTokenRepository {
        self
    }

    fn localizations(&self) -> &dyn LocalizationRepository {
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

    async fn commit(self: Box<Self>) -> StorageResult<()> {
        self.session.commit().await
    }

    async fn rollback(self: Box<Self>) -> StorageResult<()> {
        self.session.rollback().await
    }
}

#[derive(Debug)]
pub(crate) struct PgSystemTransaction {
    pub(crate) session: Session,
}

#[async_trait]
impl SystemTransaction for PgSystemTransaction {
    fn tenants(&self) -> &dyn TenantRepository {
        self
    }

    async fn commit(self: Box<Self>) -> StorageResult<()> {
        self.session.commit().await
    }

    async fn rollback(self: Box<Self>) -> StorageResult<()> {
        self.session.rollback().await
    }
}
