//! What deciding fine-grained admin permissions needs to know, as a port to storage.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::iter;
use std::pin::Pin;

use async_trait::async_trait;
use kc_authz::{AccessRequest, AdminPermissions, Decision, Identity};
use kc_model::authz::{AdminPermission, Policy, PolicyOwner, UserAccess};
use kc_model::{ClientId, GroupId, RealmContext, RoleId, Timestamp, UserId};
use kc_storage::{StorageResult, TenantTransaction};

use crate::roles::{effective_roles, supervised_roles};

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The facts admin permissions are decided on.
#[async_trait]
pub trait AuthorizationFacts: Send + Sync {
    /// The realm's policies and admin permissions.
    async fn admin_permissions(
        &self,
        realm: RealmContext,
    ) -> StorageResult<(Vec<Policy>, Vec<AdminPermission>)>;

    /// `user` acting through `client`, if through one, at `at`: effective roles, groups and
    /// their ancestors, organizations.
    async fn identity(
        &self,
        realm: RealmContext,
        user: UserId,
        client: Option<ClientId>,
        at: Timestamp,
    ) -> StorageResult<Identity>;

    /// The groups of `user` by distance: the direct groups, then their parents, and so on.
    async fn lineage(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<Vec<BTreeSet<GroupId>>> {
        Ok(self
            .lineages(realm, &BTreeSet::from([user]))
            .await?
            .remove(&user)
            .unwrap_or_default())
    }

    /// The lineage of each of `users` that is in a group.
    async fn lineages(
        &self,
        realm: RealmContext,
        users: &BTreeSet<UserId>,
    ) -> StorageResult<BTreeMap<UserId, Vec<BTreeSet<GroupId>>>>;

    /// The parent of `group`, its parent and so on, nearest first.
    async fn ancestors(&self, realm: RealmContext, group: GroupId) -> StorageResult<Vec<GroupId>>;

    /// The roles `user` supervises, transitively.
    async fn supervised(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<BTreeSet<RoleId>>;

    /// The roles mapped to `user` directly or through their groups and the groups' ancestors;
    /// not expanded through composites, without the realm's default role.
    async fn held_roles(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<BTreeSet<RoleId>> {
        Ok(self
            .held_roles_of(realm, &BTreeSet::from([user]))
            .await?
            .remove(&user)
            .unwrap_or_default())
    }

    /// [`Self::held_roles`] of each of `users`.
    async fn held_roles_of(
        &self,
        realm: RealmContext,
        users: &BTreeSet<UserId>,
    ) -> StorageResult<BTreeMap<UserId, BTreeSet<RoleId>>>;
}

/// Whether the realm's admin permissions let `delegate`, acting through `client` if through one,
/// act for `user` at `at` ([`UserAccess::Delegate`]). Permissions that do not compile permit
/// nothing.
pub async fn may_delegate(
    facts: &dyn AuthorizationFacts,
    realm: RealmContext,
    delegate: UserId,
    client: Option<ClientId>,
    user: UserId,
    at: Timestamp,
) -> StorageResult<bool> {
    let (policies, permissions) = facts.admin_permissions(realm).await?;
    let Ok(permissions) = AdminPermissions::compile(&policies, permissions) else {
        tracing::warn!(realm = %realm.realm_id(), "admin permissions do not compile");
        return Ok(false);
    };
    if permissions.is_empty() {
        return Ok(false);
    }
    let identity = facts.identity(realm, delegate, client, at).await?;
    let request = AccessRequest::User {
        user,
        lineage: facts.lineage(realm, user).await?,
        access: UserAccess::Delegate,
    };
    Ok(permissions.decide(&identity, &request) == Some(Decision::Permit))
}

/// The facts as a transaction's storage holds them.
#[derive(Debug, Clone, Copy)]
pub struct StoredFacts<'a>(pub &'a dyn TenantTransaction);

#[async_trait]
impl AuthorizationFacts for StoredFacts<'_> {
    async fn admin_permissions(
        &self,
        realm: RealmContext,
    ) -> StorageResult<(Vec<Policy>, Vec<AdminPermission>)> {
        let policies = self.0.policies().list(realm, PolicyOwner::Realm).await?;
        let permissions = self.0.admin_permissions().list(realm).await?;
        Ok((policies, permissions))
    }

    async fn identity(
        &self,
        realm: RealmContext,
        user: UserId,
        client: Option<ClientId>,
        at: Timestamp,
    ) -> StorageResult<Identity> {
        let roles = effective_roles(self.0, realm, user).await?;
        let organizations = self
            .0
            .organizations()
            .memberships_of(realm, user)
            .await?
            .into_iter()
            .map(|membership| membership.organization_id);
        let lineage = self.lineage(realm, user).await?;
        let (groups, ancestors): (BTreeSet<GroupId>, BTreeSet<GroupId>) = lineage
            .split_first()
            .map(|(direct, above)| (direct.clone(), above.iter().flatten().copied().collect()))
            .unwrap_or_default();
        Ok(client
            .into_iter()
            .fold(Identity::new(at).with_user(user), Identity::with_client)
            .with_roles(roles)
            .with_groups(groups, ancestors)
            .with_organizations(organizations))
    }

    async fn lineages(
        &self,
        realm: RealmContext,
        users: &BTreeSet<UserId>,
    ) -> StorageResult<BTreeMap<UserId, Vec<BTreeSet<GroupId>>>> {
        let memberships = self.0.users().memberships_of(realm, users).await?;
        let direct: BTreeSet<GroupId> = memberships.values().flatten().copied().collect();
        let parents = parent_links(self.0, realm, BTreeMap::new(), direct.clone(), direct).await?;
        Ok(memberships
            .into_iter()
            .map(|(user, groups)| (user, lineage_of(groups, &parents)))
            .collect())
    }

    async fn ancestors(&self, realm: RealmContext, group: GroupId) -> StorageResult<Vec<GroupId>> {
        self.0.groups().ancestors(realm, group).await
    }

    async fn supervised(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<BTreeSet<RoleId>> {
        supervised_roles(self.0, realm, user).await
    }

    async fn held_roles_of(
        &self,
        realm: RealmContext,
        users: &BTreeSet<UserId>,
    ) -> StorageResult<BTreeMap<UserId, BTreeSet<RoleId>>> {
        let direct = self.0.users().role_mappings_of(realm, users).await?;
        let lineages = self.lineages(realm, users).await?;
        let groups: BTreeSet<GroupId> = lineages.values().flatten().flatten().copied().collect();
        let mapped: BTreeMap<GroupId, BTreeSet<RoleId>> = self
            .0
            .groups()
            .get_many(realm, &groups)
            .await?
            .into_iter()
            .map(|group| (group.id, group.role_mappings))
            .collect();
        Ok(users
            .iter()
            .map(|user| {
                let through_groups = lineages
                    .get(user)
                    .into_iter()
                    .flatten()
                    .flatten()
                    .filter_map(|group| mapped.get(group))
                    .flatten();
                let roles = direct
                    .get(user)
                    .into_iter()
                    .flatten()
                    .chain(through_groups)
                    .copied()
                    .collect();
                (*user, roles)
            })
            .collect())
    }
}

/// `links` with the parent of every group of `frontier` and above, `seen` holding the groups
/// already asked for.
fn parent_links(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    links: BTreeMap<GroupId, GroupId>,
    seen: BTreeSet<GroupId>,
    frontier: BTreeSet<GroupId>,
) -> BoxFuture<'_, StorageResult<BTreeMap<GroupId, GroupId>>> {
    Box::pin(async move {
        if frontier.is_empty() {
            return Ok(links);
        }
        let found: Vec<(GroupId, GroupId)> = tx
            .groups()
            .get_many(realm, &frontier)
            .await?
            .into_iter()
            .filter_map(|group| group.parent_id.map(|parent| (group.id, parent)))
            .collect();
        let next: BTreeSet<GroupId> = found
            .iter()
            .map(|(_, parent)| *parent)
            .filter(|parent| !seen.contains(parent))
            .collect();
        let seen = seen.into_iter().chain(next.iter().copied()).collect();
        let links = links.into_iter().chain(found).collect();
        parent_links(tx, realm, links, seen, next).await
    })
}

/// `groups` and the groups above them by distance, each group at its nearest level.
pub fn lineage_of(
    groups: BTreeSet<GroupId>,
    parents: &BTreeMap<GroupId, GroupId>,
) -> Vec<BTreeSet<GroupId>> {
    iter::successors(Some((groups.clone(), groups)), |(seen, level)| {
        let next: BTreeSet<GroupId> = level
            .iter()
            .filter_map(|group| parents.get(group))
            .filter(|parent| !seen.contains(*parent))
            .copied()
            .collect();
        (!next.is_empty()).then(|| (seen.union(&next).copied().collect(), next))
    })
    .map(|(_, level)| level)
    .filter(|level| !level.is_empty())
    .collect()
}

#[cfg(test)]
mod tests {
    use kc_model::GroupId;

    use super::*;

    #[test]
    fn lineages_hold_each_group_at_its_nearest_distance() {
        let (root, staff, leads) = (
            GroupId::generate(),
            GroupId::generate(),
            GroupId::generate(),
        );
        let parents = BTreeMap::from([(leads, staff), (staff, root)]);
        assert_eq!(
            lineage_of(BTreeSet::from([leads, root]), &parents),
            [BTreeSet::from([leads, root]), BTreeSet::from([staff])]
        );
        assert_eq!(
            lineage_of(BTreeSet::new(), &parents),
            Vec::<BTreeSet<GroupId>>::new()
        );
    }
}
