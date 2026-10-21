use async_trait::async_trait;
use kc_model::{Component, ComponentId, RealmContext, RealmScoped};
use kc_storage::{ComponentQuery, ComponentRepository, StorageResult};

use crate::key::Lookup;
use crate::transaction::CachedTenantTransaction;

#[async_trait]
impl ComponentRepository for CachedTenantTransaction {
    async fn create(&self, component: Component) -> StorageResult<Component> {
        self.touch(component.realm_context());
        self.inner.components().create(component).await
    }

    async fn get(&self, realm: RealmContext, id: ComponentId) -> StorageResult<Option<Component>> {
        self.realm_level(
            realm,
            Lookup::Component(id),
            self.inner.components().get(realm, id),
        )
        .await
    }

    async fn list(
        &self,
        realm: RealmContext,
        query: &ComponentQuery,
    ) -> StorageResult<Vec<Component>> {
        let load = self.inner.components().list(realm, query);
        self.realm_level(realm, Lookup::Components(query.clone()), load)
            .await
    }

    async fn update(&self, component: Component) -> StorageResult<Component> {
        self.touch(component.realm_context());
        self.inner.components().update(component).await
    }

    async fn delete(&self, realm: RealmContext, id: ComponentId) -> StorageResult<bool> {
        self.touch(realm);
        self.inner.components().delete(realm, id).await
    }
}
