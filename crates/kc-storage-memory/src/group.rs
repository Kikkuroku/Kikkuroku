use std::collections::BTreeSet;
use std::iter;

use async_trait::async_trait;
use kc_model::{EntityKind, Group, GroupId, RealmContext, RealmId, RoleId};
use kc_storage::vocabulary::field;
use kc_storage::{GroupParent, GroupRepository, Page, StorageError, StorageResult};

use crate::state::{
    TenantState, count, ensure, existing, in_realm, inserted, require, require_all, search_matches,
    sorted_by,
};
use crate::transaction::MemoryTenantTransaction;

impl TenantState {
    fn check_group(&self, group: &Group) -> StorageResult<()> {
        let (kind, realm) = (EntityKind::Group, group.realm_id);
        self.require_realm(kind, realm)?;
        group
            .organization_id
            .iter()
            .try_for_each(|o| require(&self.organizations, kind, realm, o))?;
        group
            .parent_id
            .map_or(Ok(()), |parent_id| self.check_parent(group, parent_id))?;
        ensure(
            !self.groups.values().any(|g| {
                g.parent_id == Some(group.id) && g.organization_id != group.organization_id
            }),
            || {
                StorageError::constraint(
                    kind,
                    "a group with subgroups cannot change its organization",
                )
            },
        )?;
        ensure(
            !self.groups.values().any(|g| {
                g.realm_id == realm
                    && g.id != group.id
                    && g.parent_id == group.parent_id
                    && g.organization_id == group.organization_id
                    && g.name == group.name
            }),
            || StorageError::duplicate(kind, field::NAME, &group.name),
        )?;
        require_all(&self.roles, kind, realm, &group.role_mappings)
    }

    fn check_parent(&self, group: &Group, parent_id: GroupId) -> StorageResult<()> {
        let kind = EntityKind::Group;
        let parent = in_realm(&self.groups, group.realm_id, &parent_id)
            .ok_or_else(|| StorageError::invalid_reference(kind, kind, parent_id))?;
        ensure(parent.organization_id == group.organization_id, || {
            StorageError::constraint(kind, "a subgroup must belong to its parent's organization")
        })?;
        let cyclic = std::iter::successors(Some(parent_id), |id| {
            self.groups.get(id).and_then(|g| g.parent_id)
        })
        .any(|ancestor| ancestor == group.id);
        ensure(!cyclic, || {
            StorageError::constraint(
                kind,
                "a group cannot be moved under itself or its subgroups",
            )
        })
    }

    fn created_group(&self, group: Group) -> StorageResult<(Self, Group)> {
        self.check_group(&group)?;
        let groups = inserted(&self.groups, group.id, group.clone())?;
        Ok((
            Self {
                groups,
                ..self.clone()
            },
            group,
        ))
    }

    fn updated_group(&self, group: Group) -> StorageResult<(Self, Group)> {
        existing(&self.groups, group.realm_id, &group.id)?;
        self.check_group(&group)?;
        Ok((
            Self {
                groups: self.groups.update(group.id, group.clone()),
                ..self.clone()
            },
            group,
        ))
    }

    fn without_group(&self, realm: RealmId, id: GroupId) -> Option<Self> {
        in_realm(&self.groups, realm, &id).map(|_| {
            Self {
                groups: self.groups.without(&id),
                ..self.clone()
            }
            .pruned()
        })
    }
}

fn is_child(group: &Group, parent: GroupParent) -> bool {
    match parent {
        GroupParent::Realm => group.parent_id.is_none() && group.organization_id.is_none(),
        GroupParent::Organization(organization) => {
            group.parent_id.is_none() && group.organization_id == Some(organization)
        }
        GroupParent::Group(id) => group.parent_id == Some(id),
    }
}

#[async_trait]
impl GroupRepository for MemoryTenantTransaction {
    async fn create(&self, group: Group) -> StorageResult<Group> {
        let group = self.owned(group)?;
        self.write(|state| state.created_group(group.clone()))
    }

    async fn get(&self, realm: RealmContext, id: GroupId) -> StorageResult<Option<Group>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| in_realm(&state.groups, realm, &id).cloned()))
    }

    async fn ancestors(&self, realm: RealmContext, id: GroupId) -> StorageResult<Vec<GroupId>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let parent = |group: &GroupId| {
                in_realm(&state.groups, realm, group).and_then(|group| group.parent_id)
            };
            iter::successors(parent(&id), parent).collect()
        }))
    }

    async fn get_many(
        &self,
        realm: RealmContext,
        ids: &BTreeSet<GroupId>,
    ) -> StorageResult<Vec<Group>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            sorted_by(
                ids.iter()
                    .filter_map(|id| in_realm(&state.groups, realm, id)),
                |g| &g.name,
            )
            .cloned()
            .collect()
        }))
    }

    async fn list_children(
        &self,
        realm: RealmContext,
        parent: GroupParent,
        search: Option<&str>,
        page: Page,
    ) -> StorageResult<Vec<Group>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let children = state.groups.values().filter(|g| {
                g.realm_id == realm
                    && is_child(g, parent)
                    && search_matches(search, [g.name.as_str()])
            });
            page.apply(sorted_by(children, |g| &g.name))
                .cloned()
                .collect()
        }))
    }

    async fn search(
        &self,
        realm: RealmContext,
        search: &str,
        page: Page,
    ) -> StorageResult<Vec<Group>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let found = state.groups.values().filter(|g| {
                g.realm_id == realm
                    && g.organization_id.is_none()
                    && search_matches(Some(search), [g.name.as_str()])
            });
            page.apply(sorted_by(found, |g| &g.name)).cloned().collect()
        }))
    }

    async fn groups_with_role(
        &self,
        realm: RealmContext,
        role: RoleId,
        page: Page,
    ) -> StorageResult<Vec<Group>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let holders = state
                .groups
                .values()
                .filter(|g| g.realm_id == realm && g.role_mappings.contains(&role));
            page.apply(sorted_by(holders, |g| &g.name))
                .cloned()
                .collect()
        }))
    }

    async fn count(&self, realm: RealmContext, top_level_only: bool) -> StorageResult<u64> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            count(state.groups.values().filter(|g| {
                g.realm_id == realm
                    && g.organization_id.is_none()
                    && (!top_level_only || g.parent_id.is_none())
            }))
        }))
    }

    async fn update(&self, group: Group) -> StorageResult<Group> {
        let group = self.owned(group)?;
        self.write(|state| state.updated_group(group.clone()))
    }

    async fn delete(&self, realm: RealmContext, id: GroupId) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.without_group(realm, id))
    }
}
