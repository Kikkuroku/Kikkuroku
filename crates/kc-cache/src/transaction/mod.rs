mod accessors;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::sync::Arc;

use arc_swap::ArcSwap;
use imbl::OrdSet;
use kc_model::{RealmContext, RealmId, TenantId, UserId};
use kc_storage::{StorageResult, TenantTransaction};
use serde::Serialize;

use crate::dirty::Dirty;
use crate::epochs::{EpochScope, Epochs};
use crate::key::{CacheKey, Lookup};
use crate::shared::Shared;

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

    fn key(&self, scope: EpochScope, lookup: Lookup) -> Option<CacheKey> {
        CacheKey::at(&self.begin_epochs, &self.shared.epochs(), scope, lookup)
    }

    pub(crate) async fn tenant_level<T>(
        &self,
        lookup: Lookup,
        load: impl Future<Output = StorageResult<T>>,
    ) -> StorageResult<T>
    where
        T: Clone + Serialize + Send + Sync + 'static,
    {
        let tenant = self.inner.tenant().tenant_id();
        match Some(())
            .filter(|()| !self.dirty.load().tenant)
            .and_then(|()| self.key(EpochScope::Tenant(tenant), lookup))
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
        Some(realm)
            .filter(|realm| realm.tenant_id() == tenant)
            .filter(|realm| !self.dirty.load().realms.contains(&realm.realm_id()))
            .and_then(|realm| self.key(EpochScope::Realm(tenant, realm.realm_id()), lookup))
    }

    pub(crate) async fn realm_level<T>(
        &self,
        realm: RealmContext,
        lookup: Lookup,
        load: impl Future<Output = StorageResult<T>>,
    ) -> StorageResult<T>
    where
        T: Clone + Serialize + Send + Sync + 'static,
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
    pub(crate) fn remember<T: Serialize + Send + Sync + 'static>(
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

    pub(crate) fn touch_users(&self, realm: RealmContext) {
        self.dirty.rcu(|dirty| Dirty {
            users: dirty.users.update(realm.realm_id()),
            ..Dirty::clone(dirty)
        });
    }

    pub(crate) fn touch_revocations(&self, realm: RealmContext) {
        self.dirty.rcu(|dirty| Dirty {
            revocations: dirty.revocations.update(realm.realm_id()),
            ..Dirty::clone(dirty)
        });
    }

    fn scoped_key(
        &self,
        realm: RealmContext,
        written: fn(&Dirty) -> &OrdSet<RealmId>,
        scope: fn(TenantId, RealmId) -> EpochScope,
        lookup: Lookup,
    ) -> Option<CacheKey> {
        let tenant = self.inner.tenant().tenant_id();
        let dirty = self.dirty.load();
        let id = realm.realm_id();
        (realm.tenant_id() == tenant
            && !dirty.realms.contains(&id)
            && !written(&dirty).contains(&id))
        .then(|| self.key(scope(tenant, id), lookup))
        .flatten()
    }

    pub(crate) async fn user_level<T>(
        &self,
        realm: RealmContext,
        lookup: Lookup,
        load: impl Future<Output = StorageResult<T>>,
    ) -> StorageResult<T>
    where
        T: Clone + Serialize + Send + Sync + 'static,
    {
        match self.scoped_key(realm, |dirty| &dirty.users, EpochScope::Users, lookup) {
            Some(key) => self.shared.get_or_load(key, load).await,
            None => load.await,
        }
    }

    pub(crate) async fn per_user<V, F>(
        &self,
        realm: RealmContext,
        users: &BTreeSet<UserId>,
        lookup: fn(UserId) -> Lookup,
        load: impl FnOnce(BTreeSet<UserId>) -> F,
    ) -> StorageResult<BTreeMap<UserId, V>>
    where
        V: Clone + Default + Serialize + Send + Sync + 'static,
        F: Future<Output = StorageResult<BTreeMap<UserId, V>>>,
    {
        let keyed: Vec<(UserId, Option<CacheKey>)> = users
            .iter()
            .map(|&user| {
                let key =
                    self.scoped_key(realm, |dirty| &dirty.users, EpochScope::Users, lookup(user));
                (user, key)
            })
            .collect();
        let found: BTreeMap<UserId, V> = keyed
            .iter()
            .filter_map(|(user, key)| {
                key.as_ref()
                    .and_then(|key| self.hit::<V>(key))
                    .map(|value| (*user, value))
            })
            .collect();
        let missing: Vec<(UserId, Option<CacheKey>)> = keyed
            .into_iter()
            .filter(|(user, _)| !found.contains_key(user))
            .collect();
        if missing.is_empty() {
            return Ok(found);
        }
        let loaded = load(missing.iter().map(|(user, _)| *user).collect()).await?;
        let fetched: BTreeMap<UserId, V> = missing
            .into_iter()
            .map(|(user, key)| {
                let value = loaded.get(&user).cloned().unwrap_or_default();
                if let Some(key) = key {
                    self.keep(key, value.clone());
                }
                (user, value)
            })
            .collect();
        Ok(found.into_iter().chain(fetched).collect())
    }

    pub(crate) fn revocation_key(&self, realm: RealmContext, lookup: Lookup) -> Option<CacheKey> {
        self.scoped_key(
            realm,
            |dirty| &dirty.revocations,
            EpochScope::Revocations,
            lookup,
        )
    }

    pub(crate) fn hit<T: Clone + 'static>(&self, key: &CacheKey) -> Option<T> {
        self.shared.get(key)
    }

    pub(crate) fn keep<T: Serialize + Send + Sync + 'static>(&self, key: CacheKey, value: T) {
        self.shared.insert(key, value);
    }

    fn written_scopes(&self) -> Vec<EpochScope> {
        self.dirty.load().scopes(self.inner.tenant().tenant_id())
    }
}

impl fmt::Debug for CachedTenantTransaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedTenantTransaction")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}
