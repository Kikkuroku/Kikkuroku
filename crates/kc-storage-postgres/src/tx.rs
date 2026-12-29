use std::fmt;

use async_trait::async_trait;
use kc_model::{EntityKind, RealmContext, RealmScoped, TenantContext, TenantId, Timestamp};
use kc_storage::{
    Access, AdminPermissionRepository, AuthenticationFlowRepository,
    AuthenticationSessionRepository, ClientInitialAccessRepository, ClientRepository,
    ClientScopeRepository, ClientSessionRepository, ComponentRepository, CredentialRepository,
    EventRepository, ExtensionRepository, FederatedIdentityRepository, GroupRepository, GuardKey,
    IdentityProviderMapperRepository, IdentityProviderRepository, InstanceReportRepository,
    JobLeaseRepository, KeyRepository, LocalizationRepository, LoginFailureRepository,
    OrganizationInvitationRepository, OrganizationRepository, OutgoingEmailRepository,
    OutgoingEventRepository, PolicyRepository, RealmRepository, RequiredActionRepository,
    ResourcePermissionRepository, ResourceRepository, ResourceScopeRepository,
    RevokedTokenRepository, RoleRepository, SingleUseRepository, StorageError, StorageResult,
    SystemTransaction, TenantRepository, TenantTransaction, ThemeImageRepository,
    UserConsentRepository, UserRepository, UserSessionRepository,
};
use sea_query::{Condition, Func, Query, SelectStatement};
use sqlx::PgConnection;
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use crate::error::OpResult;
use crate::instant::StoredInstant;
use crate::rows::{affected, count};
use crate::schema::{Function, Table};
use crate::session::Session;
use crate::sql::{Run, delete};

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
        self.session.write(entity, Access::Write, op).await
    }

    pub(crate) async fn remove<T>(
        &self,
        entity: EntityKind,
        op: impl AsyncFnOnce(&mut PgConnection) -> OpResult<T>,
    ) -> StorageResult<T> {
        self.session.write(entity, Access::Delete, op).await
    }

    pub(crate) async fn find_one<T>(
        &self,
        entity: EntityKind,
        query: SelectStatement,
        decode: impl Fn(&PgRow) -> OpResult<T>,
    ) -> StorageResult<Option<T>> {
        self.read(entity, async |conn| {
            query
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(decode)
                .transpose()
        })
        .await
    }

    pub(crate) async fn find_all<T>(
        &self,
        entity: EntityKind,
        query: SelectStatement,
        decode: impl Fn(&PgRow) -> OpResult<T>,
    ) -> StorageResult<Vec<T>> {
        self.read(entity, async |conn| {
            query.fetch_all(conn).await?.iter().map(decode).collect()
        })
        .await
    }

    /// Runs a `count` query (see [`crate::sql::count`]).
    pub(crate) async fn count_rows(
        &self,
        entity: EntityKind,
        query: SelectStatement,
    ) -> StorageResult<u64> {
        self.read(entity, async |conn| count(&query.fetch_one(conn).await?))
            .await
    }

    /// Deletes the rows of `T` matching `target`; whether there were any.
    pub(crate) async fn delete_rows<T: Table>(
        &self,
        entity: EntityKind,
        target: Condition,
    ) -> StorageResult<bool> {
        self.remove(entity, async |conn| {
            Ok(affected(&delete::<T>(target).run(conn).await?))
        })
        .await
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

    fn extensions(&self) -> &dyn ExtensionRepository {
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

    async fn guard(&self, key: GuardKey) -> StorageResult<()> {
        self.take_turn(key).await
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

    fn job_leases(&self) -> &dyn JobLeaseRepository {
        self
    }

    fn instance_reports(&self) -> &dyn InstanceReportRepository {
        self
    }

    async fn clock(&self) -> StorageResult<Timestamp> {
        self.session
            .read(EntityKind::Tenant, async |conn| {
                let clock: StoredInstant = Query::select()
                    .expr(Func::cust(Function::ClockTimestamp))
                    .fetch_one(conn)
                    .await?
                    .try_get(0)?;
                Ok(clock.into())
            })
            .await
    }

    async fn commit(self: Box<Self>) -> StorageResult<()> {
        self.session.commit().await
    }

    async fn rollback(self: Box<Self>) -> StorageResult<()> {
        self.session.rollback().await
    }
}
