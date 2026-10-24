use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_model::{EntityKind, RealmContext, RealmId, Role, RoleContainer, RoleId, RoleName};
use kc_storage::vocabulary::field;
use kc_storage::{Page, RoleRepository, StorageError, StorageResult};

use crate::state::{
    TenantState, ensure, existing, in_realm, inserted, require, require_all, search_matches,
    sorted_by,
};
use crate::transaction::MemoryTenantTransaction;

impl TenantState {
    fn check_role(&self, role: &Role) -> StorageResult<()> {
        let (kind, realm) = (EntityKind::Role, role.realm_id);
        self.require_realm(kind, realm)?;
        match role.container {
            RoleContainer::Realm => Ok(()),
            RoleContainer::Client(client) => require(&self.clients, kind, realm, &client),
        }?;
        ensure(
            !self.roles.values().any(|r| {
                r.realm_id == realm
                    && r.id != role.id
                    && r.container == role.container
                    && r.name == role.name
            }),
            || StorageError::duplicate(kind, field::NAME, &role.name),
        )?;
        ensure(!role.composites.contains(&role.id), || {
            StorageError::constraint(kind, "a role cannot be its own composite")
        })?;
        require_all(&self.roles, kind, realm, &role.composites)?;
        require_all(&self.roles, kind, realm, &role.supervises)
    }

    fn created_role(&self, role: Role) -> StorageResult<(Self, Role)> {
        self.check_role(&role)?;
        let roles = inserted(&self.roles, role.id, role.clone())?;
        Ok((
            Self {
                roles,
                ..self.clone()
            },
            role,
        ))
    }

    fn updated_role(&self, role: Role) -> StorageResult<(Self, Role)> {
        let stored = existing(&self.roles, role.realm_id, &role.id)?;
        ensure(stored.container == role.container, || {
            StorageError::constraint(EntityKind::Role, "the container of a role cannot change")
        })?;
        self.check_role(&role)?;
        Ok((
            Self {
                roles: self.roles.update(role.id, role.clone()),
                ..self.clone()
            },
            role,
        ))
    }

    fn without_role(&self, realm: RealmId, id: RoleId) -> Option<Self> {
        in_realm(&self.roles, realm, &id).map(|_| {
            Self {
                roles: self.roles.without(&id),
                ..self.clone()
            }
            .pruned()
        })
    }
}

#[async_trait]
impl RoleRepository for MemoryTenantTransaction {
    async fn create(&self, role: Role) -> StorageResult<Role> {
        let role = self.owned(role)?;
        self.write(|state| state.created_role(role.clone()))
    }

    async fn get(&self, realm: RealmContext, id: RoleId) -> StorageResult<Option<Role>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| in_realm(&state.roles, realm, &id).cloned()))
    }

    async fn get_many(
        &self,
        realm: RealmContext,
        ids: &BTreeSet<RoleId>,
    ) -> StorageResult<Vec<Role>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            sorted_by(
                ids.iter()
                    .filter_map(|id| in_realm(&state.roles, realm, id)),
                |r| &r.name,
            )
            .cloned()
            .collect()
        }))
    }

    async fn get_by_name(
        &self,
        realm: RealmContext,
        container: RoleContainer,
        name: &RoleName,
    ) -> StorageResult<Option<Role>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            state
                .roles
                .values()
                .find(|r| r.realm_id == realm && r.container == container && &r.name == name)
                .cloned()
        }))
    }

    async fn list(
        &self,
        realm: RealmContext,
        container: RoleContainer,
        search: Option<&str>,
        page: Page,
    ) -> StorageResult<Vec<Role>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let found = state.roles.values().filter(|r| {
                r.realm_id == realm
                    && r.container == container
                    && search_matches(
                        search,
                        [r.name.as_str()]
                            .into_iter()
                            .chain(r.description.as_deref()),
                    )
            });
            page.apply(sorted_by(found, |r| &r.name)).cloned().collect()
        }))
    }

    async fn containing(
        &self,
        realm: RealmContext,
        roles: &BTreeSet<RoleId>,
    ) -> StorageResult<BTreeSet<RoleId>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            state
                .roles
                .values()
                .filter(|role| role.realm_id == realm && !role.composites.is_disjoint(roles))
                .map(|role| role.id)
                .collect()
        }))
    }

    async fn update(&self, role: Role) -> StorageResult<Role> {
        let role = self.owned(role)?;
        self.write(|state| state.updated_role(role.clone()))
    }

    async fn delete(&self, realm: RealmContext, id: RoleId) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.without_role(realm, id))
    }
}
