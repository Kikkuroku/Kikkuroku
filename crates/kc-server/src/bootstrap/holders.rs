//! Who effectively holds a role: through a direct mapping, a composite role, a group or an
//! ancestor of a group, or the realm's default role.

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{GroupId, RealmContext, RoleId};
use kc_storage::{GroupParent, Holding, Page, StorageResult, TenantTransaction, UserQuery};

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One holder answers whether there is any.
const ONE: Page = Page::first(1);

/// Whether any user, enabled or not, a person or a service account, effectively holds `role`.
pub(super) async fn has_holder(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    role: RoleId,
) -> StorageResult<bool> {
    let roles = containing(tx, realm, BTreeSet::new(), BTreeSet::from([role])).await?;
    let default_role = tx
        .realms()
        .get(realm)
        .await?
        .and_then(|realm| realm.defaults.role_id);
    let holding = if default_role.is_some_and(|default_role| roles.contains(&default_role)) {
        None
    } else {
        let mapped = mapped_groups(tx, realm, &roles).await?;
        let groups = with_descendants(tx, realm, BTreeSet::new(), mapped).await?;
        Some(Holding { roles, groups })
    };
    let query = UserQuery {
        include_service_accounts: true,
        holding,
        ..UserQuery::default()
    };
    Ok(!tx.users().search(realm, &query, ONE).await?.is_empty())
}

/// `seen` and `frontier` together with every role containing one of them through composites.
fn containing(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    seen: BTreeSet<RoleId>,
    frontier: BTreeSet<RoleId>,
) -> BoxFuture<'_, StorageResult<BTreeSet<RoleId>>> {
    Box::pin(async move {
        if frontier.is_empty() {
            return Ok(seen);
        }
        let seen: BTreeSet<RoleId> = seen.union(&frontier).copied().collect();
        let next = tx
            .roles()
            .containing(realm, &frontier)
            .await?
            .difference(&seen)
            .copied()
            .collect();
        containing(tx, realm, seen, next).await
    })
}

/// The groups with a direct mapping of one of `roles`.
async fn mapped_groups(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    roles: &BTreeSet<RoleId>,
) -> StorageResult<BTreeSet<GroupId>> {
    stream::iter(roles.iter().copied())
        .then(|role| async move { tx.groups().groups_with_role(realm, role, Page::ALL).await })
        .map_ok(|groups| stream::iter(groups.into_iter().map(|group| Ok(group.id))))
        .try_flatten()
        .try_collect()
        .await
}

/// `seen` and `frontier` together with every group below them.
fn with_descendants(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    seen: BTreeSet<GroupId>,
    frontier: BTreeSet<GroupId>,
) -> BoxFuture<'_, StorageResult<BTreeSet<GroupId>>> {
    Box::pin(async move {
        if frontier.is_empty() {
            return Ok(seen);
        }
        let seen: BTreeSet<GroupId> = seen.union(&frontier).copied().collect();
        let children = children(tx, realm, &frontier).await?;
        let next = children.difference(&seen).copied().collect();
        with_descendants(tx, realm, seen, next).await
    })
}

/// The groups directly below one of `parents`, asked one parent after the other.
async fn children(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    parents: &BTreeSet<GroupId>,
) -> StorageResult<BTreeSet<GroupId>> {
    let mut found = BTreeSet::new();
    for parent in parents {
        let below = tx
            .groups()
            .list_children(realm, GroupParent::Group(*parent), None, Page::ALL)
            .await?;
        found.extend(below.into_iter().map(|group| group.id));
    }
    Ok(found)
}
