use async_trait::async_trait;
use kc_model::{RealmContext, RealmKey, RealmKeyId, RealmScoped};
use kc_storage::{KeyRepository, StorageResult};

use crate::key::Lookup;
use crate::transaction::CachedTenantTransaction;

#[async_trait]
impl KeyRepository for CachedTenantTransaction {
    async fn create(&self, key: RealmKey) -> StorageResult<RealmKey> {
        self.touch(key.realm_context());
        self.inner.keys().create(key).await
    }

    async fn get(&self, realm: RealmContext, id: RealmKeyId) -> StorageResult<Option<RealmKey>> {
        self.realm_level(realm, Lookup::Key(id), self.inner.keys().get(realm, id))
            .await
    }

    async fn get_by_kid(&self, realm: RealmContext, kid: &str) -> StorageResult<Option<RealmKey>> {
        let load = self.inner.keys().get_by_kid(realm, kid);
        self.realm_level(realm, Lookup::KeyByKid(kid.to_owned()), load)
            .await
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<RealmKey>> {
        self.realm_level(realm, Lookup::Keys, self.inner.keys().list(realm))
            .await
    }

    async fn update(&self, key: RealmKey) -> StorageResult<RealmKey> {
        self.touch(key.realm_context());
        self.inner.keys().update(key).await
    }

    async fn delete(&self, realm: RealmContext, id: RealmKeyId) -> StorageResult<bool> {
        self.touch(realm);
        self.inner.keys().delete(realm, id).await
    }
}
