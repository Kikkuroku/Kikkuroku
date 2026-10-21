use async_trait::async_trait;
use kc_model::{Realm, RealmContext, RealmName};
use kc_storage::{RealmRepository, StorageResult};

use crate::key::Lookup;
use crate::transaction::CachedTenantTransaction;

#[async_trait]
impl RealmRepository for CachedTenantTransaction {
    async fn create(&self, realm: Realm) -> StorageResult<Realm> {
        self.touch_tenant();
        self.touch(realm.context());
        self.inner.realms().create(realm).await
    }

    async fn get(&self, realm: RealmContext) -> StorageResult<Option<Realm>> {
        self.realm_level(
            realm,
            Lookup::Realm(realm.realm_id()),
            self.inner.realms().get(realm),
        )
        .await
    }

    async fn get_by_name(&self, name: &RealmName) -> StorageResult<Option<Realm>> {
        self.tenant_level(
            Lookup::RealmByName(name.clone()),
            self.inner.realms().get_by_name(name),
        )
        .await
    }

    async fn list(&self) -> StorageResult<Vec<Realm>> {
        self.tenant_level(Lookup::Realms, self.inner.realms().list())
            .await
    }

    async fn update(&self, realm: Realm) -> StorageResult<Realm> {
        self.touch_tenant();
        self.touch(realm.context());
        self.inner.realms().update(realm).await
    }

    async fn delete(&self, realm: RealmContext) -> StorageResult<bool> {
        self.touch_tenant();
        self.touch(realm);
        self.inner.realms().delete(realm).await
    }
}
