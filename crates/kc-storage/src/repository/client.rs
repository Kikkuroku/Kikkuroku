use async_trait::async_trait;
use kc_model::{
    Client, ClientId, ClientIdentifier, ClientScope, ClientScopeId, RealmContext, ScopeName,
};

use crate::error::StorageResult;
use crate::query::{ClientQuery, Page};

#[async_trait]
pub trait ClientRepository: Send + Sync {
    async fn create(&self, client: Client) -> StorageResult<Client>;
    async fn get(&self, realm: RealmContext, id: ClientId) -> StorageResult<Option<Client>>;
    async fn get_by_client_id(
        &self,
        realm: RealmContext,
        client_id: &ClientIdentifier,
    ) -> StorageResult<Option<Client>>;
    /// Sorted by `client_id`.
    async fn search(
        &self,
        realm: RealmContext,
        query: &ClientQuery,
        page: Page,
    ) -> StorageResult<Vec<Client>>;
    async fn count(&self, realm: RealmContext) -> StorageResult<u64>;
    async fn update(&self, client: Client) -> StorageResult<Client>;
    /// Also deletes the client's roles, its service account, the consents given to it, and as
    /// resource server its resources, scopes, permissions and policies.
    async fn delete(&self, realm: RealmContext, id: ClientId) -> StorageResult<bool>;
}

#[async_trait]
pub trait ClientScopeRepository: Send + Sync {
    async fn create(&self, scope: ClientScope) -> StorageResult<ClientScope>;
    async fn get(
        &self,
        realm: RealmContext,
        id: ClientScopeId,
    ) -> StorageResult<Option<ClientScope>>;
    async fn get_by_name(
        &self,
        realm: RealmContext,
        name: &ScopeName,
    ) -> StorageResult<Option<ClientScope>>;
    /// Sorted by name.
    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<ClientScope>>;
    async fn update(&self, scope: ClientScope) -> StorageResult<ClientScope>;
    /// Also detaches the scope from clients, realm defaults and consents.
    async fn delete(&self, realm: RealmContext, id: ClientScopeId) -> StorageResult<bool>;
}
