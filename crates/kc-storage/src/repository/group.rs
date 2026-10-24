use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

use async_trait::async_trait;
use kc_model::vocabulary::separator::GROUP_PATH;
use kc_model::{Group, GroupId, RealmContext, RoleId};

use crate::error::StorageResult;
use crate::query::{GroupParent, Page};

#[async_trait]
pub trait GroupRepository: Send + Sync {
    /// Names are unique among siblings; a subgroup belongs to its parent's organization.
    async fn create(&self, group: Group) -> StorageResult<Group>;
    async fn get(&self, realm: RealmContext, id: GroupId) -> StorageResult<Option<Group>>;
    /// Missing ids are skipped; sorted by name.
    async fn get_many(
        &self,
        realm: RealmContext,
        ids: &BTreeSet<GroupId>,
    ) -> StorageResult<Vec<Group>>;
    /// `search` is a case-insensitive name substring; sorted by name.
    async fn list_children(
        &self,
        realm: RealmContext,
        parent: GroupParent,
        search: Option<&str>,
        page: Page,
    ) -> StorageResult<Vec<Group>>;
    /// The group's parent, the parent's parent and so on up to the top level; empty for top-level
    /// and missing groups.
    async fn ancestors(&self, realm: RealmContext, id: GroupId) -> StorageResult<Vec<GroupId>>;
    /// Realm groups at any depth; sorted by name.
    async fn search(
        &self,
        realm: RealmContext,
        search: &str,
        page: Page,
    ) -> StorageResult<Vec<Group>>;
    /// Groups of the realm and of its organizations with a direct mapping of `role`; sorted by
    /// name.
    async fn groups_with_role(
        &self,
        realm: RealmContext,
        role: RoleId,
        page: Page,
    ) -> StorageResult<Vec<Group>>;
    /// Counts realm groups only.
    async fn count(&self, realm: RealmContext, top_level_only: bool) -> StorageResult<u64>;
    /// Moving a group under itself or a descendant, or changing the organization of a group
    /// with subgroups, is a `Constraint` violation.
    async fn update(&self, group: Group) -> StorageResult<Group>;
    /// Also deletes subgroups and memberships and removes the groups from realm defaults.
    async fn delete(&self, realm: RealmContext, id: GroupId) -> StorageResult<bool>;

    /// `/`-separated names from the root, e.g. `/engineering/backend`.
    async fn path(&self, realm: RealmContext, id: GroupId) -> StorageResult<Option<String>> {
        path_from(self, realm, id, String::new()).await
    }
}

fn path_from<'a, G: GroupRepository + ?Sized>(
    groups: &'a G,
    realm: RealmContext,
    id: GroupId,
    suffix: String,
) -> Pin<Box<dyn Future<Output = StorageResult<Option<String>>> + Send + 'a>> {
    Box::pin(async move {
        match groups.get(realm, id).await? {
            None => Ok(None),
            Some(group) => {
                let path = format!("{GROUP_PATH}{}{suffix}", group.name);
                match group.parent_id {
                    Some(parent) => path_from(groups, realm, parent, path).await,
                    None => Ok(Some(path)),
                }
            }
        }
    })
}
