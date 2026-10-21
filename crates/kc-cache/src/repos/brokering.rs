use async_trait::async_trait;
use kc_model::{
    Alias, IdentityProvider, IdentityProviderId, IdentityProviderMapper, IdentityProviderMapperId,
    RealmContext, RealmScoped,
};
use kc_storage::{
    IdentityProviderMapperRepository, IdentityProviderRepository, Page, StorageResult,
};

use crate::key::Lookup;
use crate::transaction::CachedTenantTransaction;

#[async_trait]
impl IdentityProviderRepository for CachedTenantTransaction {
    async fn create(&self, provider: IdentityProvider) -> StorageResult<IdentityProvider> {
        self.touch(provider.realm_context());
        self.inner.identity_providers().create(provider).await
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: IdentityProviderId,
    ) -> StorageResult<Option<IdentityProvider>> {
        let load = self.inner.identity_providers().get(realm, id);
        self.realm_level(realm, Lookup::IdentityProvider(id), load)
            .await
    }

    async fn get_by_alias(
        &self,
        realm: RealmContext,
        alias: &Alias,
    ) -> StorageResult<Option<IdentityProvider>> {
        let load = self.inner.identity_providers().get_by_alias(realm, alias);
        self.realm_level(realm, Lookup::IdentityProviderByAlias(alias.clone()), load)
            .await
    }

    async fn list(
        &self,
        realm: RealmContext,
        search: Option<&str>,
        page: Page,
    ) -> StorageResult<Vec<IdentityProvider>> {
        self.inner
            .identity_providers()
            .list(realm, search, page)
            .await
    }

    async fn count(&self, realm: RealmContext) -> StorageResult<u64> {
        self.inner.identity_providers().count(realm).await
    }

    async fn update(&self, provider: IdentityProvider) -> StorageResult<IdentityProvider> {
        self.touch(provider.realm_context());
        self.inner.identity_providers().update(provider).await
    }

    async fn delete(&self, realm: RealmContext, id: IdentityProviderId) -> StorageResult<bool> {
        self.touch(realm);
        self.inner.identity_providers().delete(realm, id).await
    }
}

#[async_trait]
impl IdentityProviderMapperRepository for CachedTenantTransaction {
    async fn create(
        &self,
        mapper: IdentityProviderMapper,
    ) -> StorageResult<IdentityProviderMapper> {
        self.touch(mapper.realm_context());
        self.inner.identity_provider_mappers().create(mapper).await
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: IdentityProviderMapperId,
    ) -> StorageResult<Option<IdentityProviderMapper>> {
        let load = self.inner.identity_provider_mappers().get(realm, id);
        self.realm_level(realm, Lookup::IdentityProviderMapper(id), load)
            .await
    }

    async fn list_for_provider(
        &self,
        realm: RealmContext,
        provider: &Alias,
    ) -> StorageResult<Vec<IdentityProviderMapper>> {
        let load = self
            .inner
            .identity_provider_mappers()
            .list_for_provider(realm, provider);
        self.realm_level(
            realm,
            Lookup::IdentityProviderMappersOf(provider.clone()),
            load,
        )
        .await
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<IdentityProviderMapper>> {
        let load = self.inner.identity_provider_mappers().list(realm);
        self.realm_level(realm, Lookup::IdentityProviderMappers, load)
            .await
    }

    async fn update(
        &self,
        mapper: IdentityProviderMapper,
    ) -> StorageResult<IdentityProviderMapper> {
        self.touch(mapper.realm_context());
        self.inner.identity_provider_mappers().update(mapper).await
    }

    async fn delete(
        &self,
        realm: RealmContext,
        id: IdentityProviderMapperId,
    ) -> StorageResult<bool> {
        self.touch(realm);
        self.inner
            .identity_provider_mappers()
            .delete(realm, id)
            .await
    }
}
