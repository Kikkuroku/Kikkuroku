use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_model::{RealmContext, Role, RoleContainer, RoleId, RoleName};

use crate::error::StorageResult;
use crate::query::Page;

#[async_trait]
pub trait RoleRepository: Send + Sync {
    /// Composites and supervised roles must be roles of the same realm; a role may supervise
    /// itself but not contain itself.
    async fn create(&self, role: Role) -> StorageResult<Role>;
    async fn get(&self, realm: RealmContext, id: RoleId) -> StorageResult<Option<Role>>;
    /// Missing ids are skipped; sorted by name.
    async fn get_many(
        &self,
        realm: RealmContext,
        ids: &BTreeSet<RoleId>,
    ) -> StorageResult<Vec<Role>>;
    async fn get_by_name(
        &self,
        realm: RealmContext,
        container: RoleContainer,
        name: &RoleName,
    ) -> StorageResult<Option<Role>>;
    /// `search` is a case-insensitive substring of name or description; sorted by name.
    async fn list(
        &self,
        realm: RealmContext,
        container: RoleContainer,
        search: Option<&str>,
        page: Page,
    ) -> StorageResult<Vec<Role>>;
    /// The ids of the roles with one of `roles` among their direct composites.
    async fn containing(
        &self,
        realm: RealmContext,
        roles: &BTreeSet<RoleId>,
    ) -> StorageResult<BTreeSet<RoleId>>;
    /// The container of a role cannot change; references as for [`Self::create`].
    async fn update(&self, role: Role) -> StorageResult<Role>;
    /// Also removes the role from composites, supervised roles, role and scope mappings and
    /// realm defaults.
    async fn delete(&self, realm: RealmContext, id: RoleId) -> StorageResult<bool>;
}
