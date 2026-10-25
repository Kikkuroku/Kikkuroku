use std::collections::BTreeSet;

use futures::{StreamExt, TryStreamExt, stream};
use kc_core::expand_roles;
use kc_model::vocabulary::management;
use kc_model::{ClientId, ClientIdentifier, RealmContext, RoleContainer, RoleId};
use kc_storage::{StorageResult, TenantTransaction};

use super::MappedUser;
use crate::error::BrokerResult;

/// `mapped` without the roles that administer the realm: those of its `realm-management`
/// client and composites that include one.
pub(crate) async fn without_admin_roles(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    mapped: MappedUser,
) -> BrokerResult<MappedUser> {
    if mapped.granted.is_empty() {
        return Ok(mapped);
    }
    let Some(management) = tx
        .clients()
        .get_by_client_id(realm, &management_client())
        .await?
    else {
        return Ok(mapped);
    };
    let judged: Vec<(RoleId, bool)> = stream::iter(mapped.granted.iter().copied())
        .then(|role| async move {
            administers(tx, realm, management.id, role)
                .await
                .map(|admin| (role, admin))
        })
        .try_collect()
        .await?;
    Ok(MappedUser {
        granted: judged
            .into_iter()
            .filter(|(_, admin)| !admin)
            .map(|(role, _)| role)
            .collect(),
        ..mapped
    })
}

/// Whether `role` is, or through composites includes, a role of the client `management`.
async fn administers(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    management: ClientId,
    role: RoleId,
) -> StorageResult<bool> {
    let reached = expand_roles(tx, realm, BTreeSet::from([role])).await?;
    Ok(tx
        .roles()
        .get_many(realm, &reached)
        .await?
        .iter()
        .any(|role| role.container == RoleContainer::Client(management)))
}

fn management_client() -> ClientIdentifier {
    management::CLIENT_ID
        .parse()
        .expect("the management client id is valid")
}
