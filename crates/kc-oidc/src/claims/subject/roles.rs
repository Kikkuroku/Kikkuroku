use std::collections::{BTreeMap, BTreeSet};

use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{ClientId, ClientIdentifier, RealmContext, RoleContainer};
use kc_storage::{StorageResult, TenantTransaction};

use super::super::mapper::RoleGrant;

use super::{GrantedRole, RoleOwner};

pub(super) async fn granted_roles(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    grant: &RoleGrant,
) -> StorageResult<Vec<GrantedRole>> {
    let roles = tx.roles().get_many(realm, &grant.roles).await?;
    let owners: BTreeSet<ClientId> = roles
        .iter()
        .filter_map(|role| match role.container {
            RoleContainer::Client(client) => Some(client),
            RoleContainer::Realm => None,
        })
        .collect();
    let identifiers = client_identifiers(tx, realm, owners).await?;
    Ok(roles
        .into_iter()
        .filter_map(|role| {
            let owner = match role.container {
                RoleContainer::Realm => Some(RoleOwner::Realm),
                RoleContainer::Client(id) => {
                    identifiers.get(&id).map(|client_id| RoleOwner::Client {
                        id,
                        client_id: client_id.clone(),
                    })
                }
            }?;
            let name = grant
                .renamed
                .get(&role.id)
                .map_or_else(|| role.name.to_string(), ToString::to_string);
            Some(GrantedRole {
                id: role.id,
                name,
                owner,
            })
        })
        .collect())
}

pub(super) async fn client_identifiers(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    clients: BTreeSet<ClientId>,
) -> StorageResult<BTreeMap<ClientId, ClientIdentifier>> {
    stream::iter(clients)
        .then(|id| async move { tx.clients().get(realm, id).await })
        .try_filter_map(
            |client| async move { Ok(client.map(|client| (client.id, client.client_id))) },
        )
        .try_collect()
        .await
}
