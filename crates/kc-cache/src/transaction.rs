use std::fmt;
use std::future::Future;
use std::sync::Arc;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use imbl::OrdSet;
use kc_model::{RealmContext, RealmId, TenantContext};
use kc_storage::{
    AuthenticationFlowRepository, AuthenticationSessionRepository, ClientInitialAccessRepository,
    ClientRepository, ClientScopeRepository, ClientSessionRepository, ComponentRepository,
    CredentialRepository, EventRepository, FederatedIdentityRepository, GroupRepository,
    IdentityProviderMapperRepository, IdentityProviderRepository, KeyRepository,
    LocalizationRepository, LoginFailureRepository, OrganizationInvitationRepository,
    OrganizationRepository, RealmRepository, RequiredActionRepository, RevokedTokenRepository,
    RoleRepository, SingleUseRepository, StorageResult, TenantTransaction, UserConsentRepository,
    UserRepository, UserSessionRepository,
};

use crate::epochs::{EpochScope, Epochs};
use crate::key::{CacheKey, Lookup};
use crate::shared::Shared;

/// Scopes this transaction wrote to: they bypass the cache (read-your-writes) and are
/// invalidated on commit.
#[derive(Debug, Clone, Default)]
struct Dirty {
    tenant: bool,
    realms: OrdSet<RealmId>,
}

pub(crate) struct CachedTenantTransaction {
    pub(crate) inner: Box<dyn TenantTransaction>,
    shared: Arc<Shared>,
    /// Read before the storage snapshot was taken, so the snapshot contains every commit these
    /// epochs reflect.
    begin_epochs: Arc<Epochs>,
    dirty: ArcSwap<Dirty>,
}

impl CachedTenantTransaction {
    pub(crate) fn new(
        inner: Box<dyn TenantTransaction>,
        shared: Arc<Shared>,
        begin_epochs: Arc<Epochs>,
    ) -> Self {
        Self {
            inner,
            shared,
            begin_epochs,
            dirty: ArcSwap::from_pointee(Dirty::default()),
        }
    }

    /// Key of `lookup` in `scopes` (outermost first), or `None` when the cache must be
    /// bypassed: another transaction committed to the scope since this one began, so cached
    /// entries could be older than this transaction's snapshot.
    fn key(&self, scopes: &[EpochScope], lookup: Lookup) -> Option<CacheKey> {
        let current = self.shared.epochs();
        let epochs: Vec<u64> = scopes
            .iter()
            .map(|&scope| self.begin_epochs.of(scope))
            .collect();
        let unchanged = scopes
            .iter()
            .zip(&epochs)
            .all(|(&scope, &epoch)| current.of(scope) == epoch);
        let scope = *scopes.last()?;
        unchanged.then_some(CacheKey {
            scope,
            epochs,
            lookup,
        })
    }

    pub(crate) async fn tenant_level<T>(
        &self,
        lookup: Lookup,
        load: impl Future<Output = StorageResult<T>>,
    ) -> StorageResult<T>
    where
        T: Clone + Send + Sync + 'static,
    {
        let tenant = self.inner.tenant().tenant_id();
        match Some(())
            .filter(|()| !self.dirty.load().tenant)
            .and_then(|()| self.key(&[EpochScope::Tenant(tenant)], lookup))
        {
            Some(key) => self.shared.get_or_load(key, load).await,
            None => load.await,
        }
    }

    /// Whether reads of `realm` may use the cache.
    pub(crate) fn caches(&self, realm: RealmContext) -> bool {
        self.realm_key(realm, Lookup::Realms).is_some()
    }

    fn realm_key(&self, realm: RealmContext, lookup: Lookup) -> Option<CacheKey> {
        let tenant = self.inner.tenant().tenant_id();
        let scopes = [
            EpochScope::Tenant(tenant),
            EpochScope::Realm(tenant, realm.realm_id()),
        ];
        Some(realm)
            .filter(|realm| realm.tenant_id() == tenant)
            .filter(|realm| !self.dirty.load().realms.contains(&realm.realm_id()))
            .and_then(|_| self.key(&scopes, lookup))
    }

    pub(crate) async fn realm_level<T>(
        &self,
        realm: RealmContext,
        lookup: Lookup,
        load: impl Future<Output = StorageResult<T>>,
    ) -> StorageResult<T>
    where
        T: Clone + Send + Sync + 'static,
    {
        match self.realm_key(realm, lookup) {
            Some(key) => self.shared.get_or_load(key, load).await,
            None => load.await,
        }
    }

    /// Cached lookups of `ids` in `realm`: found values plus the ids still to be loaded, or
    /// `None` when the realm cannot use the cache.
    pub(crate) fn cached_many<K, E>(
        &self,
        realm: RealmContext,
        ids: impl IntoIterator<Item = K>,
        lookup: impl Fn(K) -> Lookup,
    ) -> Option<(Vec<E>, Vec<K>)>
    where
        K: Copy,
        E: Clone + 'static,
    {
        self.caches(realm).then(|| {
            let looked_up: Vec<(K, Option<Option<E>>)> = ids
                .into_iter()
                .map(|id| {
                    let hit = self
                        .realm_key(realm, lookup(id))
                        .and_then(|key| self.shared.get::<Option<E>>(&key));
                    (id, hit)
                })
                .collect();
            let missing = looked_up
                .iter()
                .filter(|(_, hit)| hit.is_none())
                .map(|(id, _)| *id)
                .collect();
            let found = looked_up
                .into_iter()
                .filter_map(|(_, hit)| hit.flatten())
                .collect();
            (found, missing)
        })
    }

    /// Caches `value` as the result of `lookup` in `realm`.
    pub(crate) fn remember<T: Send + Sync + 'static>(
        &self,
        realm: RealmContext,
        lookup: Lookup,
        value: T,
    ) {
        if let Some(key) = self.realm_key(realm, lookup) {
            self.shared.insert(key, value);
        }
    }

    pub(crate) fn touch(&self, realm: RealmContext) {
        self.dirty.rcu(|dirty| Dirty {
            realms: dirty.realms.update(realm.realm_id()),
            ..Dirty::clone(dirty)
        });
    }

    pub(crate) fn touch_tenant(&self) {
        self.dirty.rcu(|dirty| Dirty {
            tenant: true,
            ..Dirty::clone(dirty)
        });
    }

    fn written_scopes(&self) -> Vec<EpochScope> {
        let tenant = self.inner.tenant().tenant_id();
        let dirty = self.dirty.load();
        dirty
            .tenant
            .then_some(EpochScope::Tenant(tenant))
            .into_iter()
            .chain(
                dirty
                    .realms
                    .iter()
                    .map(|&realm| EpochScope::Realm(tenant, realm)),
            )
            .collect()
    }
}

impl fmt::Debug for CachedTenantTransaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedTenantTransaction")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl TenantTransaction for CachedTenantTransaction {
    fn tenant(&self) -> TenantContext {
        self.inner.tenant()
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
        self.inner.users()
    }

    fn credentials(&self) -> &dyn CredentialRepository {
        self.inner.credentials()
    }

    fn federated_identities(&self) -> &dyn FederatedIdentityRepository {
        self.inner.federated_identities()
    }

    fn user_consents(&self) -> &dyn UserConsentRepository {
        self.inner.user_consents()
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
        self.inner.organization_invitations()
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
        self.inner.client_initial_access()
    }

    fn revoked_tokens(&self) -> &dyn RevokedTokenRepository {
        self.inner.revoked_tokens()
    }

    fn localizations(&self) -> &dyn LocalizationRepository {
        self
    }

    fn keys(&self) -> &dyn KeyRepository {
        self
    }

    fn user_sessions(&self) -> &dyn UserSessionRepository {
        self.inner.user_sessions()
    }

    fn client_sessions(&self) -> &dyn ClientSessionRepository {
        self.inner.client_sessions()
    }

    fn single_use(&self) -> &dyn SingleUseRepository {
        self.inner.single_use()
    }

    fn login_failures(&self) -> &dyn LoginFailureRepository {
        self.inner.login_failures()
    }

    fn events(&self) -> &dyn EventRepository {
        self.inner.events()
    }

    fn authentication_sessions(&self) -> &dyn AuthenticationSessionRepository {
        self.inner.authentication_sessions()
    }

    async fn commit(self: Box<Self>) -> StorageResult<()> {
        let scopes = self.written_scopes();
        self.inner.commit().await?;
        self.shared.bump(&scopes);
        Ok(())
    }

    async fn rollback(self: Box<Self>) -> StorageResult<()> {
        self.inner.rollback().await
    }
}
