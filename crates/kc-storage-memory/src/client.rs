use async_trait::async_trait;
use kc_model::{
    Client, ClientId, ClientIdentifier, ClientScope, ClientScopeId, EntityKind, RealmContext,
    RealmId, SamlSettings, ScopeName,
};
use kc_storage::vocabulary::field;
use kc_storage::{
    ClientQuery, ClientRepository, ClientScopeRepository, Page, StorageError, StorageResult,
};

use crate::state::{
    TenantState, count, ensure, existing, in_realm, inserted, require_all, search_matches,
    sorted_by,
};
use crate::transaction::MemoryTenantTransaction;

impl TenantState {
    fn check_client(&self, client: &Client) -> StorageResult<()> {
        let (kind, realm) = (EntityKind::Client, client.realm_id);
        self.require_realm(kind, realm)?;
        ensure(
            !self.clients.values().any(|c| {
                c.realm_id == realm && c.id != client.id && c.client_id == client.client_id
            }),
            || StorageError::duplicate(kind, field::CLIENT_ID, &client.client_id),
        )?;
        require_all(
            &self.client_scopes,
            kind,
            realm,
            client.client_scopes.keys(),
        )?;
        require_all(&self.roles, kind, realm, &client.scope_mappings)?;
        require_all(&self.flows, kind, realm, client.browser_flow.iter())
    }

    fn created_client(&self, client: Client) -> StorageResult<(Self, Client)> {
        self.check_client(&client)?;
        let clients = inserted(&self.clients, client.id, client.clone())?;
        Ok((
            Self {
                clients,
                ..self.clone()
            },
            client,
        ))
    }

    fn updated_client(&self, client: Client) -> StorageResult<(Self, Client)> {
        existing(&self.clients, client.realm_id, &client.id)?;
        self.check_client(&client)?;
        Ok((
            Self {
                clients: self.clients.update(client.id, client.clone()),
                ..self.clone()
            },
            client,
        ))
    }

    fn without_client(&self, realm: RealmId, id: ClientId) -> Option<Self> {
        in_realm(&self.clients, realm, &id).map(|_| {
            Self {
                clients: self.clients.without(&id),
                ..self.clone()
            }
            .pruned()
        })
    }

    fn check_client_scope(&self, scope: &ClientScope) -> StorageResult<()> {
        let (kind, realm) = (EntityKind::ClientScope, scope.realm_id);
        self.require_realm(kind, realm)?;
        ensure(
            !self
                .client_scopes
                .values()
                .any(|s| s.realm_id == realm && s.id != scope.id && s.name == scope.name),
            || StorageError::duplicate(kind, field::NAME, &scope.name),
        )?;
        require_all(&self.roles, kind, realm, &scope.scope_mappings)
    }

    fn created_client_scope(&self, scope: ClientScope) -> StorageResult<(Self, ClientScope)> {
        self.check_client_scope(&scope)?;
        let client_scopes = inserted(&self.client_scopes, scope.id, scope.clone())?;
        Ok((
            Self {
                client_scopes,
                ..self.clone()
            },
            scope,
        ))
    }

    fn updated_client_scope(&self, scope: ClientScope) -> StorageResult<(Self, ClientScope)> {
        existing(&self.client_scopes, scope.realm_id, &scope.id)?;
        self.check_client_scope(&scope)?;
        Ok((
            Self {
                client_scopes: self.client_scopes.update(scope.id, scope.clone()),
                ..self.clone()
            },
            scope,
        ))
    }

    fn without_client_scope(&self, realm: RealmId, id: ClientScopeId) -> Option<Self> {
        in_realm(&self.client_scopes, realm, &id).map(|_| {
            Self {
                client_scopes: self.client_scopes.without(&id),
                ..self.clone()
            }
            .pruned()
        })
    }
}

#[async_trait]
impl ClientRepository for MemoryTenantTransaction {
    async fn create(&self, client: Client) -> StorageResult<Client> {
        let client = self.owned(client)?;
        self.write(|state| state.created_client(client.clone()))
    }

    async fn get(&self, realm: RealmContext, id: ClientId) -> StorageResult<Option<Client>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| in_realm(&state.clients, realm, &id).cloned()))
    }

    async fn get_by_client_id(
        &self,
        realm: RealmContext,
        client_id: &ClientIdentifier,
    ) -> StorageResult<Option<Client>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            state
                .clients
                .values()
                .find(|c| c.realm_id == realm && &c.client_id == client_id)
                .cloned()
        }))
    }

    async fn search(
        &self,
        realm: RealmContext,
        query: &ClientQuery,
        page: Page,
    ) -> StorageResult<Vec<Client>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let found = state.clients.values().filter(|c| {
                c.realm_id == realm
                    && search_matches(query.client_id.as_deref(), [c.client_id.as_str()])
                    && query.idp_initiated.as_ref().is_none_or(|name| {
                        c.saml()
                            .and_then(SamlSettings::idp_initiated_name)
                            .is_some_and(|taken| taken == name)
                    })
            });
            page.apply(sorted_by(found, |c| &c.client_id))
                .cloned()
                .collect()
        }))
    }

    async fn count(&self, realm: RealmContext) -> StorageResult<u64> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| count(state.clients.values().filter(|c| c.realm_id == realm))))
    }

    async fn update(&self, client: Client) -> StorageResult<Client> {
        let client = self.owned(client)?;
        self.write(|state| state.updated_client(client.clone()))
    }

    async fn delete(&self, realm: RealmContext, id: ClientId) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.without_client(realm, id))
    }
}

#[async_trait]
impl ClientScopeRepository for MemoryTenantTransaction {
    async fn create(&self, scope: ClientScope) -> StorageResult<ClientScope> {
        let scope = self.owned(scope)?;
        self.write(|state| state.created_client_scope(scope.clone()))
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: ClientScopeId,
    ) -> StorageResult<Option<ClientScope>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| in_realm(&state.client_scopes, realm, &id).cloned()))
    }

    async fn get_by_name(
        &self,
        realm: RealmContext,
        name: &ScopeName,
    ) -> StorageResult<Option<ClientScope>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            state
                .client_scopes
                .values()
                .find(|s| s.realm_id == realm && &s.name == name)
                .cloned()
        }))
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<ClientScope>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            sorted_by(
                state.client_scopes.values().filter(|s| s.realm_id == realm),
                |s| &s.name,
            )
            .cloned()
            .collect()
        }))
    }

    async fn update(&self, scope: ClientScope) -> StorageResult<ClientScope> {
        let scope = self.owned(scope)?;
        self.write(|state| state.updated_client_scope(scope.clone()))
    }

    async fn delete(&self, realm: RealmContext, id: ClientScopeId) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.without_client_scope(realm, id))
    }
}
