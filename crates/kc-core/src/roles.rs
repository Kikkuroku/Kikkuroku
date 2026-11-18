use std::collections::BTreeSet;
use std::future::Future;
use std::iter;
use std::pin::Pin;

use kc_model::{GroupId, RealmContext, Role, RoleId, UserId};
use kc_storage::{StorageResult, TenantTransaction};

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The roles a role links to along one relation.
type Links = fn(Role) -> BTreeSet<RoleId>;

fn composites(role: Role) -> BTreeSet<RoleId> {
    role.composites
}

fn supervised(role: Role) -> BTreeSet<RoleId> {
    role.supervises
}

/// `roots` together with every role reachable through composites. Cycles are allowed.
pub fn expand_composites<'a>(
    roots: impl IntoIterator<Item = RoleId>,
    composites_of: impl Fn(RoleId) -> Option<&'a BTreeSet<RoleId>>,
) -> BTreeSet<RoleId> {
    let start: BTreeSet<RoleId> = roots.into_iter().collect();
    iter::successors(Some((start.clone(), start)), |(seen, frontier)| {
        let next: BTreeSet<RoleId> = frontier
            .iter()
            .filter_map(|&id| composites_of(id))
            .flatten()
            .filter(|id| !seen.contains(id))
            .copied()
            .collect();
        (!next.is_empty()).then(|| (seen.union(&next).copied().collect(), next))
    })
    .last()
    .map(|(seen, _)| seen)
    .unwrap_or_default()
}

/// Every role the user effectively has: direct mappings, mappings of their groups and the
/// groups' ancestors, and the realm's default role - expanded through composites.
pub async fn effective_roles(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    user: UserId,
) -> StorageResult<BTreeSet<RoleId>> {
    let direct = tx.users().role_mappings(realm, user).await?;
    let memberships = tx.users().group_memberships(realm, user).await?;
    let groups = with_ancestors(tx, realm, memberships).await?;
    let from_groups = tx
        .groups()
        .get_many(realm, &groups)
        .await?
        .into_iter()
        .flat_map(|g| g.role_mappings);
    let default_role = tx
        .realms()
        .get(realm)
        .await?
        .and_then(|r| r.defaults.role_id);
    let roots = direct
        .into_iter()
        .chain(from_groups)
        .chain(default_role)
        .collect();
    role_closure(tx, realm, composites, BTreeSet::new(), roots).await
}

/// The roles `user` supervises: those their effective roles supervise, and in turn the roles
/// those supervise. Holding a role does not mean supervising it.
pub async fn supervised_roles(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    user: UserId,
) -> StorageResult<BTreeSet<RoleId>> {
    let held = effective_roles(tx, realm, user).await?;
    let first = tx
        .roles()
        .get_many(realm, &held)
        .await?
        .into_iter()
        .flat_map(supervised)
        .collect();
    role_closure(tx, realm, supervised, BTreeSet::new(), first).await
}

/// The roles `groups` grant their members: the mappings of the groups and of their ancestors,
/// expanded through composites.
pub async fn group_roles(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    groups: BTreeSet<GroupId>,
) -> StorageResult<BTreeSet<RoleId>> {
    let roots = conferred_roles(tx, realm, groups).await?;
    role_closure(tx, realm, composites, BTreeSet::new(), roots).await
}

/// The roles mapped to `groups` and to their ancestors, not expanded through composites.
pub async fn conferred_roles(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    groups: BTreeSet<GroupId>,
) -> StorageResult<BTreeSet<RoleId>> {
    let groups = with_ancestors(tx, realm, groups).await?;
    Ok(tx
        .groups()
        .get_many(realm, &groups)
        .await?
        .into_iter()
        .flat_map(|group| group.role_mappings)
        .collect())
}

/// `roots` together with every role reachable through composites, loaded from storage.
pub async fn expand_roles(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    roots: BTreeSet<RoleId>,
) -> StorageResult<BTreeSet<RoleId>> {
    role_closure(tx, realm, composites, BTreeSet::new(), roots).await
}

/// `seen` and `frontier` together with every role reachable from them along `links`.
fn role_closure(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    links: Links,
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
            .get_many(realm, &frontier)
            .await?
            .into_iter()
            .flat_map(links)
            .filter(|id| !seen.contains(id))
            .collect();
        role_closure(tx, realm, links, seen, next).await
    })
}

pub(crate) fn with_ancestors(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    groups: BTreeSet<GroupId>,
) -> BoxFuture<'_, StorageResult<BTreeSet<GroupId>>> {
    Box::pin(async move {
        let parents: BTreeSet<GroupId> = tx
            .groups()
            .get_many(realm, &groups)
            .await?
            .into_iter()
            .filter_map(|group| group.parent_id)
            .filter(|parent| !groups.contains(parent))
            .collect();
        if parents.is_empty() {
            Ok(groups)
        } else {
            let ancestors = with_ancestors(tx, realm, parents).await?;
            Ok(groups.into_iter().chain(ancestors).collect())
        }
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn expansion_follows_composites_and_tolerates_cycles() {
        let [a, b, c, d] = [(); 4].map(|()| RoleId::generate());
        let composites = BTreeMap::from([
            (a, BTreeSet::from([b])),
            (b, BTreeSet::from([c, a])),
            (d, BTreeSet::from([a])),
        ]);
        let expanded = expand_composites([a], |id| composites.get(&id));
        assert_eq!(expanded, BTreeSet::from([a, b, c]));
        assert_eq!(
            expand_composites([], |id| composites.get(&id)),
            BTreeSet::new()
        );
    }
}
