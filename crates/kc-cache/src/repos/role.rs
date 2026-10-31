use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_model::{RealmContext, RealmScoped, Role, RoleContainer, RoleId, RoleName};
use kc_storage::{Page, RoleRepository, StorageResult};

use super::sorted_by;
use crate::key::Lookup;
use crate::transaction::CachedTenantTransaction;

#[async_trait]
impl RoleRepository for CachedTenantTransaction {
    async fn create(&self, role: Role) -> StorageResult<Role> {
        self.touch(role.realm_context());
        self.inner.roles().create(role).await
    }

    async fn get(&self, realm: RealmContext, id: RoleId) -> StorageResult<Option<Role>> {
        self.realm_level(realm, Lookup::Role(id), self.inner.roles().get(realm, id))
            .await
    }

    async fn get_many(
        &self,
        realm: RealmContext,
        ids: &BTreeSet<RoleId>,
    ) -> StorageResult<Vec<Role>> {
        match self.cached_many::<_, Role>(realm, ids.iter().copied(), Lookup::Role) {
            None => self.inner.roles().get_many(realm, ids).await,
            Some((cached, missing)) if missing.is_empty() => {
                Ok(sorted_by(cached, |role| role.name.clone()))
            }
            Some((cached, missing)) => {
                let missing: BTreeSet<RoleId> = missing.into_iter().collect();
                let loaded = self.inner.roles().get_many(realm, &missing).await?;
                for &id in &missing {
                    self.remember(
                        realm,
                        Lookup::Role(id),
                        loaded.iter().find(|r| r.id == id).cloned(),
                    );
                }
                let roles = cached.into_iter().chain(loaded);
                Ok(sorted_by(roles, |role| role.name.clone()))
            }
        }
    }

    async fn containing(
        &self,
        realm: RealmContext,
        roles: &BTreeSet<RoleId>,
    ) -> StorageResult<BTreeSet<RoleId>> {
        self.inner.roles().containing(realm, roles).await
    }

    async fn get_by_name(
        &self,
        realm: RealmContext,
        container: RoleContainer,
        name: &RoleName,
    ) -> StorageResult<Option<Role>> {
        let lookup = Lookup::RoleByName(container, name.clone());
        self.realm_level(
            realm,
            lookup,
            self.inner.roles().get_by_name(realm, container, name),
        )
        .await
    }

    async fn list(
        &self,
        realm: RealmContext,
        container: RoleContainer,
        search: Option<&str>,
        page: Page,
    ) -> StorageResult<Vec<Role>> {
        let load = self.inner.roles().list(realm, container, search, page);
        match search {
            None => {
                let lookup = Lookup::RolesOf(container, page.offset, page.limit);
                self.realm_level(realm, lookup, load).await
            }
            Some(_) => load.await,
        }
    }

    async fn update(&self, role: Role) -> StorageResult<Role> {
        self.touch(role.realm_context());
        self.inner.roles().update(role).await
    }

    async fn delete(&self, realm: RealmContext, id: RoleId) -> StorageResult<bool> {
        self.touch(realm);
        self.inner.roles().delete(realm, id).await
    }
}
