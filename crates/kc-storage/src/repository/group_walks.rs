//! Walks up the group tree. Storage refuses parent cycles, yet every walk ends on one that is
//! stored all the same: it never visits a group twice.

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

use kc_model::vocabulary::separator::GROUP_PATH;
use kc_model::{GroupId, RealmContext};

use super::GroupRepository;
use crate::error::StorageResult;

type Walk<'a, T> = Pin<Box<dyn Future<Output = StorageResult<T>> + Send + 'a>>;

fn with<T: Ord + Copy>(set: &BTreeSet<T>, more: impl IntoIterator<Item = T>) -> BTreeSet<T> {
    set.iter().copied().chain(more).collect()
}

/// The path of `id` before `suffix`; `walked` are the groups whose names `suffix` holds.
pub(super) fn path_from<G: GroupRepository + ?Sized>(
    groups: &G,
    realm: RealmContext,
    id: GroupId,
    suffix: String,
    walked: BTreeSet<GroupId>,
) -> Walk<'_, Option<String>> {
    Box::pin(async move {
        let Some(group) = groups.get(realm, id).await? else {
            return Ok(None);
        };
        let path = format!("{GROUP_PATH}{}{suffix}", group.name);
        let walked = with(&walked, [id]);
        match group.parent_id.filter(|parent| !walked.contains(parent)) {
            Some(parent) => path_from(groups, realm, parent, path, walked).await,
            None => Ok(Some(path)),
        }
    })
}

/// `seen` and `frontier` with every ancestor of `frontier` not yet seen.
pub(super) fn with_ancestors<G: GroupRepository + ?Sized>(
    groups: &G,
    realm: RealmContext,
    seen: BTreeSet<GroupId>,
    frontier: BTreeSet<GroupId>,
) -> Walk<'_, BTreeSet<GroupId>> {
    Box::pin(async move {
        if frontier.is_empty() {
            return Ok(seen);
        }
        let seen = with(&seen, frontier.iter().copied());
        let parents = groups
            .get_many(realm, &frontier)
            .await?
            .into_iter()
            .filter_map(|group| group.parent_id)
            .filter(|parent| !seen.contains(parent))
            .collect();
        with_ancestors(groups, realm, seen, parents).await
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use async_trait::async_trait;
    use kc_model::{Group, RealmId, RoleId, TenantContext, TenantId};

    use super::*;
    use crate::query::{GroupParent, Page};

    /// Longer than a walk takes; one that follows a cycle runs into it.
    const WITHOUT_LOOPING: Duration = Duration::from_secs(5);

    /// Groups as a database holds them, parent cycles included.
    struct Stored(BTreeMap<GroupId, Group>);

    #[async_trait]
    impl GroupRepository for Stored {
        async fn create(&self, group: Group) -> StorageResult<Group> {
            Ok(group)
        }

        async fn get(&self, _: RealmContext, id: GroupId) -> StorageResult<Option<Group>> {
            tokio::task::yield_now().await;
            Ok(self.0.get(&id).cloned())
        }

        async fn get_many(
            &self,
            _: RealmContext,
            ids: &BTreeSet<GroupId>,
        ) -> StorageResult<Vec<Group>> {
            tokio::task::yield_now().await;
            Ok(ids
                .iter()
                .filter_map(|id| self.0.get(id))
                .cloned()
                .collect())
        }

        async fn list_children(
            &self,
            _: RealmContext,
            _: GroupParent,
            _: Option<&str>,
            _: Page,
        ) -> StorageResult<Vec<Group>> {
            Ok(Vec::new())
        }

        async fn ancestors(&self, _: RealmContext, _: GroupId) -> StorageResult<Vec<GroupId>> {
            Ok(Vec::new())
        }

        async fn search(&self, _: RealmContext, _: &str, _: Page) -> StorageResult<Vec<Group>> {
            Ok(Vec::new())
        }

        async fn groups_with_role(
            &self,
            _: RealmContext,
            _: RoleId,
            _: Page,
        ) -> StorageResult<Vec<Group>> {
            Ok(Vec::new())
        }

        async fn count(&self, _: RealmContext, _: bool) -> StorageResult<u64> {
            Ok(0)
        }

        async fn update(&self, group: Group) -> StorageResult<Group> {
            Ok(group)
        }

        async fn delete(&self, _: RealmContext, _: GroupId) -> StorageResult<bool> {
            Ok(false)
        }
    }

    fn realm() -> RealmContext {
        TenantContext::new(TenantId::generate()).realm(RealmId::generate())
    }

    fn group(realm: RealmContext, name: &str, parent: Option<GroupId>) -> Group {
        Group {
            parent_id: parent,
            ..Group::new(GroupId::generate(), realm, name.parse().unwrap())
        }
    }

    /// `staff` over `leads`, and `first` and `second` each the parent of the other, with
    /// `member` below `second`.
    fn stored(realm: RealmContext) -> (Stored, [Group; 5]) {
        let staff = group(realm, "staff", None);
        let leads = group(realm, "leads", Some(staff.id));
        let second_id = GroupId::generate();
        let first = group(realm, "first", Some(second_id));
        let second = Group {
            id: second_id,
            ..group(realm, "second", Some(first.id))
        };
        let member = group(realm, "member", Some(second.id));
        let all = [staff, leads, first, second, member];
        (Stored(all.iter().map(|g| (g.id, g.clone())).collect()), all)
    }

    #[tokio::test]
    async fn walks_follow_parents_to_the_top() {
        let realm = realm();
        let (groups, [staff, leads, ..]) = stored(realm);
        assert_eq!(
            groups.path(realm, leads.id).await.unwrap().as_deref(),
            Some("/staff/leads")
        );
        let unknown = GroupId::generate();
        assert_eq!(groups.path(realm, unknown).await.unwrap(), None);
        assert_eq!(
            groups
                .with_ancestors(realm, BTreeSet::from([leads.id, unknown]))
                .await
                .unwrap(),
            BTreeSet::from([leads.id, staff.id, unknown])
        );
    }

    #[tokio::test]
    async fn walks_end_on_a_stored_parent_cycle() {
        let realm = realm();
        let (groups, [_, leads, first, second, member]) = stored(realm);
        let walked = tokio::time::timeout(WITHOUT_LOOPING, async {
            (
                groups.path(realm, member.id).await.unwrap(),
                groups
                    .with_ancestors(realm, BTreeSet::from([member.id]))
                    .await
                    .unwrap(),
                groups
                    .with_ancestors(realm, BTreeSet::from([first.id, leads.id]))
                    .await
                    .unwrap(),
            )
        })
        .await
        .expect("the walks end");
        assert_eq!(walked.0.as_deref(), Some("/first/second/member"));
        assert_eq!(walked.1, BTreeSet::from([member.id, second.id, first.id]));
        assert!(walked.2.is_superset(&BTreeSet::from([first.id, second.id])));
    }
}
