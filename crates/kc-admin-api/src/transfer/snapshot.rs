use std::collections::{BTreeMap, BTreeSet};

use futures::{TryStreamExt, stream};
use kc_model::{
    Alias, ClientId, ClientIdentifier, ClientScopeId, Group, GroupId, GroupName, Realm,
    RoleContainer, RoleId, RoleName, ScopeName, UserId, Username,
};
use kc_storage::{ClientQuery, Page, StorageResult, TenantTransaction};

use super::document::RealmDocument;

/// A group by the names from the root down to it.
pub type GroupPath = Vec<GroupName>;

/// A role by its client's `clientId` (none for realm roles) and its name.
pub type RoleKey = (Option<ClientIdentifier>, RoleName);

/// What a realm holds that a document can refer to or collide with, by natural key. Users are
/// only those a document names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub realm: Realm,
    pub scopes: BTreeMap<ScopeName, ClientScopeId>,
    pub clients: BTreeMap<ClientIdentifier, ClientId>,
    pub roles: BTreeMap<RoleKey, RoleId>,
    pub groups: BTreeMap<GroupPath, GroupId>,
    pub users: BTreeMap<Username, UserId>,
    /// Aliases of the realm's enabled required actions.
    pub enabled_actions: BTreeSet<Alias>,
}

impl Snapshot {
    /// Reads what `document` may refer to from `realm`.
    pub async fn load(
        tx: &dyn TenantTransaction,
        realm: Realm,
        document: &RealmDocument,
    ) -> StorageResult<Self> {
        let ctx = realm.context();
        let scopes = tx
            .client_scopes()
            .list(ctx)
            .await?
            .into_iter()
            .map(|scope| (scope.name, scope.id))
            .collect();
        let clients: BTreeMap<ClientIdentifier, ClientId> = tx
            .clients()
            .search(ctx, &ClientQuery::default(), Page::ALL)
            .await?
            .into_iter()
            .map(|client| (client.client_id, client.id))
            .collect();
        let containers = [(None, RoleContainer::Realm)].into_iter().chain(
            clients
                .iter()
                .map(|(client_id, id)| (Some(client_id.clone()), RoleContainer::Client(*id))),
        );
        let roles = stream::iter(containers.map(Ok))
            .and_then(|(owner, container)| async move {
                let roles = tx.roles().list(ctx, container, None, Page::ALL).await?;
                Ok(roles
                    .into_iter()
                    .map(move |role| ((owner.clone(), role.name), role.id)))
            })
            .try_fold(BTreeMap::new(), |all, roles| async move {
                Ok(all.into_iter().chain(roles).collect())
            })
            .await?;
        let groups = group_paths(&tx.groups().search(ctx, "", Page::ALL).await?);
        let users = stream::iter(document.users.iter().map(|user| Ok(&user.username)))
            .and_then(|username| async move {
                let user = tx.users().get_by_username(ctx, username).await?;
                Ok(user.map(|user| (user.username, user.id)))
            })
            .try_filter_map(|user| async move { Ok(user) })
            .try_collect()
            .await?;
        let enabled_actions = tx
            .required_actions()
            .list(ctx)
            .await?
            .into_iter()
            .filter(|action| action.enabled)
            .map(|action| action.alias)
            .collect();
        Ok(Self {
            realm,
            scopes,
            clients,
            roles,
            groups,
            users,
            enabled_actions,
        })
    }
}

/// The path of every group whose ancestors are all among `groups`.
pub fn group_paths(groups: &[Group]) -> BTreeMap<GroupPath, GroupId> {
    let by_id: BTreeMap<GroupId, &Group> = groups.iter().map(|group| (group.id, group)).collect();
    groups
        .iter()
        .filter_map(|group| path_of(&by_id, group, groups.len()).map(|path| (path, group.id)))
        .collect()
}

/// Names from the root to `group`; `None` when an ancestor is missing or the parents form a
/// cycle (more than `limit` steps).
fn path_of(by_id: &BTreeMap<GroupId, &Group>, group: &Group, limit: usize) -> Option<GroupPath> {
    let ancestry = std::iter::successors(Some(Some(group)), |current| {
        current.and_then(|group| group.parent_id.map(|parent| by_id.get(&parent).copied()))
    })
    .take(limit + 1)
    .collect::<Option<Vec<&Group>>>()?;
    let reaches_root = ancestry.last().is_some_and(|top| top.parent_id.is_none());
    reaches_root.then(|| {
        ancestry
            .iter()
            .rev()
            .map(|group| group.name.clone())
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use kc_model::{RealmId, TenantContext, TenantId};

    use super::*;

    fn group(name: &str, parent: Option<GroupId>) -> Group {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        Group {
            parent_id: parent,
            ..Group::new(GroupId::generate(), realm, name.parse().unwrap())
        }
    }

    fn names(path: &GroupPath) -> Vec<&str> {
        path.iter().map(GroupName::as_str).collect()
    }

    #[test]
    fn paths_follow_the_parents_up_to_the_root() {
        let staff = group("staff", None);
        let leads = group("leads", Some(staff.id));
        let orphan = group("orphan", Some(GroupId::generate()));
        let paths = group_paths(&[leads.clone(), staff.clone(), orphan]);
        let found: Vec<(Vec<&str>, GroupId)> =
            paths.iter().map(|(path, id)| (names(path), *id)).collect();
        assert_eq!(
            found,
            [
                (vec!["staff"], staff.id),
                (vec!["staff", "leads"], leads.id)
            ]
        );
    }
}
