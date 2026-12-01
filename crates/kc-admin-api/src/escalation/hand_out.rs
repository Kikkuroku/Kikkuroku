use std::collections::BTreeSet;

use futures::{TryStreamExt, stream};
use kc_core::{expand_roles, group_roles};
use kc_model::{GroupId, RealmContext, RoleId, Timestamp};
use kc_storage::TenantTransaction;

use super::{beyond, holds_admin_roles};
use crate::auth::AdminActor;
use crate::error::AdminError;
use crate::violation::Refusal;

/// Fails with 403 unless `actor` may hand out `roles`, or take them away: map them to users or
/// groups, or make them composites. Roles named by the policies of fine-grained permissions
/// count as admin roles of what those permissions grant.
pub(crate) async fn may_hand_out(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    actor: &AdminActor,
    roles: BTreeSet<RoleId>,
    now: Timestamp,
) -> Result<(), AdminError> {
    let named = match beyond(tx, realm, actor, now).await? {
        Some(beyond) if !roles.is_empty() => {
            beyond.names_roles(&expand_roles(tx, realm, roles.clone()).await?)
        }
        _ => false,
    };
    if !named && holds_admin_roles(tx, realm, actor, roles).await? {
        Ok(())
    } else {
        Err(AdminError::forbidden(&Refusal::AdminRoleNotHeld))
    }
}

/// Fails with 403 unless `actor` may hand out what members get from `groups`: their role
/// mappings and those of their ancestors, and what fine-grained permissions grant them.
pub(crate) async fn may_hand_out_groups(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    actor: &AdminActor,
    groups: BTreeSet<GroupId>,
    now: Timestamp,
) -> Result<(), AdminError> {
    if let Some(beyond) = beyond(tx, realm, actor, now).await? {
        let lineages: Vec<(GroupId, Vec<GroupId>)> = stream::iter(groups.iter().copied().map(Ok))
            .and_then(|group| async move {
                let ancestors = tx.groups().ancestors(realm, group).await?;
                Ok::<_, AdminError>((group, ancestors))
            })
            .try_collect()
            .await?;
        if beyond.names_groups(&lineages) {
            return Err(AdminError::forbidden(&Refusal::AdminRoleNotHeld));
        }
    }
    let roles = group_roles(tx, realm, groups).await?;
    may_hand_out(tx, realm, actor, roles, now).await
}
