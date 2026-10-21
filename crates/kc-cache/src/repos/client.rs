use async_trait::async_trait;
use kc_model::{
    Client, ClientId, ClientIdentifier, ClientScope, ClientScopeId, RealmContext, RealmScoped,
    ScopeName,
};
use kc_storage::{ClientQuery, ClientRepository, ClientScopeRepository, Page, StorageResult};

use crate::key::Lookup;
use crate::transaction::CachedTenantTransaction;

#[async_trait]
impl ClientRepository for CachedTenantTransaction {
    async fn create(&self, client: Client) -> StorageResult<Client> {
        self.touch(client.realm_context());
        self.inner.clients().create(client).await
    }

    async fn get(&self, realm: RealmContext, id: ClientId) -> StorageResult<Option<Client>> {
        self.realm_level(
            realm,
            Lookup::Client(id),
            self.inner.clients().get(realm, id),
        )
        .await
    }

    async fn get_by_client_id(
        &self,
        realm: RealmContext,
        client_id: &ClientIdentifier,
    ) -> StorageResult<Option<Client>> {
        let lookup = Lookup::ClientByClientId(client_id.clone());
        self.realm_level(
            realm,
            lookup,
            self.inner.clients().get_by_client_id(realm, client_id),
        )
        .await
    }

    async fn search(
        &self,
        realm: RealmContext,
        query: &ClientQuery,
        page: Page,
    ) -> StorageResult<Vec<Client>> {
        self.inner.clients().search(realm, query, page).await
    }

    async fn count(&self, realm: RealmContext) -> StorageResult<u64> {
        self.inner.clients().count(realm).await
    }

    async fn update(&self, client: Client) -> StorageResult<Client> {
        self.touch(client.realm_context());
        self.inner.clients().update(client).await
    }

    async fn delete(&self, realm: RealmContext, id: ClientId) -> StorageResult<bool> {
        self.touch(realm);
        self.inner.clients().delete(realm, id).await
    }
}

#[async_trait]
impl ClientScopeRepository for CachedTenantTransaction {
    async fn create(&self, scope: ClientScope) -> StorageResult<ClientScope> {
        self.touch(scope.realm_context());
        self.inner.client_scopes().create(scope).await
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: ClientScopeId,
    ) -> StorageResult<Option<ClientScope>> {
        self.realm_level(
            realm,
            Lookup::ClientScope(id),
            self.inner.client_scopes().get(realm, id),
        )
        .await
    }

    async fn get_by_name(
        &self,
        realm: RealmContext,
        name: &ScopeName,
    ) -> StorageResult<Option<ClientScope>> {
        let lookup = Lookup::ClientScopeByName(name.clone());
        self.realm_level(
            realm,
            lookup,
            self.inner.client_scopes().get_by_name(realm, name),
        )
        .await
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<ClientScope>> {
        self.realm_level(
            realm,
            Lookup::ClientScopes,
            self.inner.client_scopes().list(realm),
        )
        .await
    }

    async fn update(&self, scope: ClientScope) -> StorageResult<ClientScope> {
        self.touch(scope.realm_context());
        self.inner.client_scopes().update(scope).await
    }

    async fn delete(&self, realm: RealmContext, id: ClientScopeId) -> StorageResult<bool> {
        self.touch(realm);
        self.inner.client_scopes().delete(realm, id).await
    }
}
