use async_trait::async_trait;
use kc_model::{
    ExtensionModule, ModuleHash, ProviderId, RealmContext, RealmExtension, RealmScoped, Timestamp,
};
use kc_storage::{ExtensionRepository, StorageResult};

use crate::key::Lookup;
use crate::transaction::CachedTenantTransaction;

/// Installations are cached with their realm; modules, read only when a component is compiled,
/// and counts, read against quotas, are not.
#[async_trait]
impl ExtensionRepository for CachedTenantTransaction {
    async fn create(&self, extension: RealmExtension) -> StorageResult<RealmExtension> {
        self.touch(extension.realm_context());
        self.inner.extensions().create(extension).await
    }

    async fn get_by_name(
        &self,
        realm: RealmContext,
        name: &ProviderId,
    ) -> StorageResult<Option<RealmExtension>> {
        self.realm_level(
            realm,
            Lookup::Extension(name.clone()),
            self.inner.extensions().get_by_name(realm, name),
        )
        .await
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<RealmExtension>> {
        self.realm_level(
            realm,
            Lookup::Extensions,
            self.inner.extensions().list(realm),
        )
        .await
    }

    async fn count(&self, realm: RealmContext) -> StorageResult<u64> {
        self.inner.extensions().count(realm).await
    }

    async fn update(&self, extension: RealmExtension) -> StorageResult<RealmExtension> {
        self.touch(extension.realm_context());
        self.inner.extensions().update(extension).await
    }

    async fn delete(&self, realm: RealmContext, name: &ProviderId) -> StorageResult<bool> {
        self.touch(realm);
        self.inner.extensions().delete(realm, name).await
    }

    async fn put_module(&self, module: ExtensionModule) -> StorageResult<()> {
        self.touch(module.realm_context());
        self.inner.extensions().put_module(module).await
    }

    async fn get_module(
        &self,
        realm: RealmContext,
        hash: &ModuleHash,
    ) -> StorageResult<Option<ExtensionModule>> {
        self.inner.extensions().get_module(realm, hash).await
    }

    async fn module_bytes(&self, realm: RealmContext) -> StorageResult<u64> {
        self.inner.extensions().module_bytes(realm).await
    }

    async fn delete_unused_modules(
        &self,
        realm: RealmContext,
        stored_before: Timestamp,
    ) -> StorageResult<u64> {
        self.touch(realm);
        self.inner
            .extensions()
            .delete_unused_modules(realm, stored_before)
            .await
    }
}
