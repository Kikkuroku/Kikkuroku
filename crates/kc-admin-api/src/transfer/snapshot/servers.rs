use std::collections::BTreeMap;

use futures::{TryStreamExt, stream};
use kc_model::authz::Policy;
use kc_model::resource_server::{Resource, ResourcePermission, ResourceScope, ServerContext};
use kc_model::{
    ClientId, PermissionName, PolicyName, RealmContext, ResourceName, ResourceScopeName,
};
use kc_storage::{StorageResult, TenantTransaction};

/// What a client's resource server holds, by name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerSnapshot {
    pub scopes: BTreeMap<ResourceScopeName, ResourceScope>,
    pub resources: BTreeMap<ResourceName, Resource>,
    pub policies: BTreeMap<PolicyName, Policy>,
    pub permissions: BTreeMap<PermissionName, ResourcePermission>,
}

impl ServerSnapshot {
    async fn load(tx: &dyn TenantTransaction, server: ServerContext) -> StorageResult<Self> {
        let scopes = tx.resource_scopes().list(server).await?;
        let resources = tx.resources().list(server).await?;
        let policies = tx.policies().list(server.realm(), server.owner()).await?;
        let permissions = tx.resource_permissions().list(server).await?;
        Ok(Self {
            scopes: scopes
                .into_iter()
                .map(|scope| (scope.name.clone(), scope))
                .collect(),
            resources: resources
                .into_iter()
                .map(|resource| (resource.name.clone(), resource))
                .collect(),
            policies: policies
                .into_iter()
                .map(|policy| (policy.name.clone(), policy))
                .collect(),
            permissions: permissions
                .into_iter()
                .map(|permission| (permission.name.clone(), permission))
                .collect(),
        })
    }

    pub fn is_empty(&self) -> bool {
        self.scopes.is_empty()
            && self.resources.is_empty()
            && self.policies.is_empty()
            && self.permissions.is_empty()
    }
}

/// What the resource servers among `clients` hold, the empty ones left out.
pub(super) async fn servers(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    clients: impl IntoIterator<Item = ClientId>,
) -> StorageResult<BTreeMap<ClientId, ServerSnapshot>> {
    let held: Vec<(ClientId, ServerSnapshot)> = stream::iter(clients.into_iter().map(Ok))
        .and_then(|client| async move {
            ServerSnapshot::load(tx, ServerContext::new(realm, client))
                .await
                .map(|held| (client, held))
        })
        .try_collect()
        .await?;
    Ok(held
        .into_iter()
        .filter(|(_, held)| !held.is_empty())
        .collect())
}
