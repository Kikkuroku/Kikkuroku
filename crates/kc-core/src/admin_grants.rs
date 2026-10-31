//! Which roles and groups make their holders administrators of the realm: those reaching a
//! role of `realm-management`.

use std::collections::BTreeSet;

use futures::{StreamExt, TryStreamExt, stream};
use kc_model::vocabulary::management;
use kc_model::{ClientId, ClientIdentifier, GroupId, RealmContext, RoleContainer, RoleId};
use kc_storage::{StorageResult, TenantTransaction};

use crate::roles::{expand_roles, group_roles};

/// The roles among `roles` that are, or through composites include, a role of
/// `realm-management`.
pub async fn admin_roles_among(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    roles: &BTreeSet<RoleId>,
) -> StorageResult<BTreeSet<RoleId>> {
    let Some(management) = management_client(tx, realm, roles.is_empty()).await? else {
        return Ok(BTreeSet::new());
    };
    stream::iter(roles.iter().copied())
        .then(|role| async move {
            let reached = expand_roles(tx, realm, BTreeSet::from([role])).await?;
            reaches_management(tx, realm, management, &reached)
                .await
                .map(|admin| admin.then_some(role))
        })
        .try_filter_map(|role| async move { Ok(role) })
        .try_collect()
        .await
}

/// The groups among `groups` whose members get a role of `realm-management` from the
/// mappings of the group or of its ancestors.
pub async fn admin_groups_among(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    groups: &BTreeSet<GroupId>,
) -> StorageResult<BTreeSet<GroupId>> {
    let Some(management) = management_client(tx, realm, groups.is_empty()).await? else {
        return Ok(BTreeSet::new());
    };
    stream::iter(groups.iter().copied())
        .then(|group| async move {
            let reached = group_roles(tx, realm, BTreeSet::from([group])).await?;
            reaches_management(tx, realm, management, &reached)
                .await
                .map(|admin| admin.then_some(group))
        })
        .try_filter_map(|group| async move { Ok(group) })
        .try_collect()
        .await
}

/// The id of the realm's `realm-management` client; none when there is nothing to judge.
async fn management_client(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    nothing: bool,
) -> StorageResult<Option<ClientId>> {
    if nothing {
        return Ok(None);
    }
    let client_id: ClientIdentifier = management::CLIENT_ID
        .parse()
        .expect("the management client id is valid");
    Ok(tx
        .clients()
        .get_by_client_id(realm, &client_id)
        .await?
        .map(|client| client.id))
}

async fn reaches_management(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    management: ClientId,
    reached: &BTreeSet<RoleId>,
) -> StorageResult<bool> {
    Ok(tx
        .roles()
        .get_many(realm, reached)
        .await?
        .iter()
        .any(|role| role.container == RoleContainer::Client(management)))
}
