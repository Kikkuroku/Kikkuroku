use std::collections::BTreeSet;

use kc_core::{admin_groups_among, admin_roles_among};
use kc_model::vocabulary::separator::GROUP_PATH;
use kc_model::{
    AdminRoleMapping, GrantOwner, GroupId, Realm, RoleContainer, RoleId, RoleName, User,
};
use kc_storage::{GroupParent, Page, TenantTransaction};

use crate::error::FederationResult;
use crate::provider::{FederatedUser, GroupRef, RoleRef};

use super::Configured;

/// Makes the roles and groups `provider` grants `user` those of `found` that exist.
pub(super) async fn granted(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    provider: &Configured,
    user: &User,
    found: &FederatedUser,
) -> FederationResult<()> {
    let context = realm.context();
    let owner = GrantOwner::Federation {
        provider: provider.component.id,
    };
    let roles = resolved_roles(tx, realm, &found.roles).await?;
    let groups = resolved_groups(tx, realm, &found.groups).await?;
    if roles.len() < found.roles.len() || groups.len() < found.groups.len() {
        tracing::warn!(provider = %provider.component.name, "user federation mappers name missing roles or groups");
    }
    let (roles, groups) = match provider.settings.admin_roles {
        AdminRoleMapping::Allowed => (roles, groups),
        AdminRoleMapping::Refused => {
            let admin_roles = admin_roles_among(tx, context, &roles).await?;
            let admin_groups = admin_groups_among(tx, context, &groups).await?;
            if !admin_roles.is_empty() || !admin_groups.is_empty() {
                tracing::warn!(provider = %provider.component.name, "user federation mappers name admin roles, which the provider may not grant");
            }
            (
                roles.difference(&admin_roles).copied().collect(),
                groups.difference(&admin_groups).copied().collect(),
            )
        }
    };
    tx.users()
        .replace_owned_roles(context, user.id, &owner, &roles)
        .await?;
    tx.users()
        .replace_owned_groups(context, user.id, &owner, &groups)
        .await?;
    Ok(())
}

/// The ids of the roles `refs` name that exist.
async fn resolved_roles(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    refs: &BTreeSet<RoleRef>,
) -> FederationResult<BTreeSet<RoleId>> {
    let context = realm.context();
    let ids: BTreeSet<RoleId> = refs
        .iter()
        .filter_map(|role| match role {
            RoleRef::Id(id) => Some(*id),
            _ => None,
        })
        .collect();
    let mut resolved: BTreeSet<RoleId> = tx
        .roles()
        .get_many(context, &ids)
        .await?
        .into_iter()
        .map(|role| role.id)
        .collect();
    for role in refs {
        let named = match role {
            RoleRef::Id(_) => None,
            RoleRef::Realm(name) => role_named(tx, realm, RoleContainer::Realm, name).await?,
            RoleRef::Client { client, role } => {
                match tx.clients().get_by_client_id(context, client).await? {
                    Some(client) => {
                        role_named(tx, realm, RoleContainer::Client(client.id), role).await?
                    }
                    None => None,
                }
            }
        };
        resolved.extend(named);
    }
    Ok(resolved)
}

async fn role_named(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    container: RoleContainer,
    name: &str,
) -> FederationResult<Option<RoleId>> {
    let Ok(name) = RoleName::parse(name) else {
        return Ok(None);
    };
    Ok(tx
        .roles()
        .get_by_name(realm.context(), container, &name)
        .await?
        .map(|role| role.id))
}

/// The ids of the groups `refs` name that exist.
async fn resolved_groups(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    refs: &BTreeSet<GroupRef>,
) -> FederationResult<BTreeSet<GroupId>> {
    let ids: BTreeSet<GroupId> = refs
        .iter()
        .filter_map(|group| match group {
            GroupRef::Id(id) => Some(*id),
            GroupRef::Path(_) => None,
        })
        .collect();
    let mut resolved: BTreeSet<GroupId> = tx
        .groups()
        .get_many(realm.context(), &ids)
        .await?
        .into_iter()
        .map(|group| group.id)
        .collect();
    for group in refs {
        if let GroupRef::Path(path) = group {
            resolved.extend(group_at(tx, realm, path).await?);
        }
    }
    Ok(resolved)
}

/// The realm group at `path`, one name per level from the top.
async fn group_at(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    path: &str,
) -> FederationResult<Option<GroupId>> {
    let mut parent = GroupParent::Realm;
    let mut found = None;
    for name in path.split(GROUP_PATH).filter(|name| !name.is_empty()) {
        let Some(group) = tx
            .groups()
            .list_children(realm.context(), parent, Some(name), Page::ALL)
            .await?
            .into_iter()
            .find(|group| group.name.as_str() == name)
        else {
            return Ok(None);
        };
        parent = GroupParent::Group(group.id);
        found = Some(group.id);
    }
    Ok(found)
}
