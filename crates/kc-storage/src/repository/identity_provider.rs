use async_trait::async_trait;
use kc_model::{
    Alias, IdentityProvider, IdentityProviderId, IdentityProviderMapper, IdentityProviderMapperId,
    RealmContext,
};

use crate::error::StorageResult;
use crate::query::Page;

#[async_trait]
pub trait IdentityProviderRepository: Send + Sync {
    async fn create(&self, provider: IdentityProvider) -> StorageResult<IdentityProvider>;
    async fn get(
        &self,
        realm: RealmContext,
        id: IdentityProviderId,
    ) -> StorageResult<Option<IdentityProvider>>;
    async fn get_by_alias(
        &self,
        realm: RealmContext,
        alias: &Alias,
    ) -> StorageResult<Option<IdentityProvider>>;
    /// `search` is a case-insensitive substring of alias or display name; sorted by alias.
    async fn list(
        &self,
        realm: RealmContext,
        search: Option<&str>,
        page: Page,
    ) -> StorageResult<Vec<IdentityProvider>>;
    async fn count(&self, realm: RealmContext) -> StorageResult<u64>;
    /// Renaming the alias while mappers, federated identities, role grants or group memberships
    /// use it is a `Constraint` violation.
    async fn update(&self, provider: IdentityProvider) -> StorageResult<IdentityProvider>;
    /// Also deletes its mappers and federated identities and unlinks it from organizations; the
    /// role grants and group memberships it owned stay, owned by nobody.
    async fn delete(&self, realm: RealmContext, id: IdentityProviderId) -> StorageResult<bool>;
}

/// Mapper names are unique within their provider: a repeated one is a `Duplicate`.
#[async_trait]
pub trait IdentityProviderMapperRepository: Send + Sync {
    async fn create(&self, mapper: IdentityProviderMapper)
    -> StorageResult<IdentityProviderMapper>;
    async fn get(
        &self,
        realm: RealmContext,
        id: IdentityProviderMapperId,
    ) -> StorageResult<Option<IdentityProviderMapper>>;
    /// Sorted by name.
    async fn list_for_provider(
        &self,
        realm: RealmContext,
        provider: &Alias,
    ) -> StorageResult<Vec<IdentityProviderMapper>>;
    /// Sorted by provider alias, then name.
    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<IdentityProviderMapper>>;
    async fn update(&self, mapper: IdentityProviderMapper)
    -> StorageResult<IdentityProviderMapper>;
    async fn delete(
        &self,
        realm: RealmContext,
        id: IdentityProviderMapperId,
    ) -> StorageResult<bool>;
}
