use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_model::{Group, GroupId, RealmContext, RealmScoped, RoleId};
use kc_storage::{GroupParent, GroupRepository, Page, StorageResult};

use super::sorted_by;
use crate::key::Lookup;
use crate::transaction::CachedTenantTransaction;

#[async_trait]
impl GroupRepository for CachedTenantTransaction {
    async fn create(&self, group: Group) -> StorageResult<Group> {
        self.touch(group.realm_context());
        self.inner.groups().create(group).await
    }

    async fn get(&self, realm: RealmContext, id: GroupId) -> StorageResult<Option<Group>> {
        self.realm_level(realm, Lookup::Group(id), self.inner.groups().get(realm, id))
            .await
    }

    async fn get_many(
        &self,
        realm: RealmContext,
        ids: &BTreeSet<GroupId>,
    ) -> StorageResult<Vec<Group>> {
        match self.cached_many::<_, Group>(realm, ids.iter().copied(), Lookup::Group) {
            None => self.inner.groups().get_many(realm, ids).await,
            Some((cached, missing)) if missing.is_empty() => {
                Ok(sorted_by(cached, |group| group.name.clone()))
            }
            Some((cached, missing)) => {
                let missing: BTreeSet<GroupId> = missing.into_iter().collect();
                let loaded = self.inner.groups().get_many(realm, &missing).await?;
                for &id in &missing {
                    self.remember(
                        realm,
                        Lookup::Group(id),
                        loaded.iter().find(|g| g.id == id).cloned(),
                    );
                }
                Ok(sorted_by(cached.into_iter().chain(loaded), |group| {
                    group.name.clone()
                }))
            }
        }
    }

    async fn ancestors(&self, realm: RealmContext, id: GroupId) -> StorageResult<Vec<GroupId>> {
        self.inner.groups().ancestors(realm, id).await
    }

    async fn list_children(
        &self,
        realm: RealmContext,
        parent: GroupParent,
        search: Option<&str>,
        page: Page,
    ) -> StorageResult<Vec<Group>> {
        self.inner
            .groups()
            .list_children(realm, parent, search, page)
            .await
    }

    async fn search(
        &self,
        realm: RealmContext,
        search: &str,
        page: Page,
    ) -> StorageResult<Vec<Group>> {
        self.inner.groups().search(realm, search, page).await
    }

    async fn groups_with_role(
        &self,
        realm: RealmContext,
        role: RoleId,
        page: Page,
    ) -> StorageResult<Vec<Group>> {
        self.inner
            .groups()
            .groups_with_role(realm, role, page)
            .await
    }

    async fn count(&self, realm: RealmContext, top_level_only: bool) -> StorageResult<u64> {
        self.inner.groups().count(realm, top_level_only).await
    }

    async fn update(&self, group: Group) -> StorageResult<Group> {
        self.touch(group.realm_context());
        self.inner.groups().update(group).await
    }

    async fn delete(&self, realm: RealmContext, id: GroupId) -> StorageResult<bool> {
        self.touch(realm);
        self.inner.groups().delete(realm, id).await
    }
}
