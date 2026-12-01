use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_model::{Group, GroupId, RealmContext, RoleId};

use super::group_walks::{path_from, with_ancestors};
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
    /// The group's parent, the parent's parent and so on up to the top level, each once; empty
    /// for top-level and missing groups.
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
    /// with subgroups, is a `Constraint` violation. Moves of a realm's groups take turns: of two
    /// concurrent transactions each giving a group another parent, the one finishing second
    /// fails with a retryable `Conflict`, here or at `commit`, so together they close no cycle.
    async fn update(&self, group: Group) -> StorageResult<Group>;
    /// Also deletes subgroups and memberships and removes the groups from realm defaults.
    async fn delete(&self, realm: RealmContext, id: GroupId) -> StorageResult<bool>;

    /// `/`-separated names from the root, e.g. `/engineering/backend`. Each group is named
    /// once: on a stored parent cycle the path starts where the walk would meet a group again.
    async fn path(&self, realm: RealmContext, id: GroupId) -> StorageResult<Option<String>> {
        path_from(self, realm, id, String::new(), BTreeSet::new()).await
    }

    /// `groups` and all their ancestors, each once, whether stored or not.
    async fn with_ancestors(
        &self,
        realm: RealmContext,
        groups: BTreeSet<GroupId>,
    ) -> StorageResult<BTreeSet<GroupId>> {
        with_ancestors(self, realm, BTreeSet::new(), groups).await
    }
}
