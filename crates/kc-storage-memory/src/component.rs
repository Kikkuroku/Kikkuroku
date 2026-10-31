use async_trait::async_trait;
use kc_model::{Component, ComponentId, EntityKind, RealmContext, RealmId};
use kc_storage::{
    ComponentParent, ComponentQuery, ComponentRepository, StorageError, StorageResult,
};

use crate::state::{TenantState, ensure, existing, in_realm, inserted, sorted_by};
use crate::transaction::MemoryTenantTransaction;

impl TenantState {
    fn check_component(&self, component: &Component) -> StorageResult<()> {
        let kind = EntityKind::Component;
        self.require_realm(kind, component.realm_id)?;
        component.parent_id.map_or(Ok(()), |parent| {
            in_realm(&self.components, component.realm_id, &parent)
                .ok_or_else(|| StorageError::invalid_reference(kind, kind, parent))?;
            let cyclic = std::iter::successors(Some(parent), |id| {
                self.components.get(id).and_then(|c| c.parent_id)
            })
            .any(|ancestor| ancestor == component.id);
            ensure(!cyclic, || {
                StorageError::constraint(kind, "a component cannot be its own ancestor")
            })
        })
    }

    fn created_component(&self, component: Component) -> StorageResult<(Self, Component)> {
        self.check_component(&component)?;
        let components = inserted(&self.components, component.id, component.clone())?;
        Ok((
            Self {
                components,
                ..self.clone()
            },
            component,
        ))
    }

    fn updated_component(&self, component: Component) -> StorageResult<(Self, Component)> {
        existing(&self.components, component.realm_id, &component.id)?;
        self.check_component(&component)?;
        Ok((
            Self {
                components: self.components.update(component.id, component.clone()),
                ..self.clone()
            },
            component,
        ))
    }

    fn without_component(&self, realm: RealmId, id: ComponentId) -> Option<Self> {
        in_realm(&self.components, realm, &id).map(|_| {
            Self {
                components: self.components.without(&id),
                ..self.clone()
            }
            .pruned()
        })
    }
}

fn matches(component: &Component, query: &ComponentQuery) -> bool {
    let parent_matches = match query.parent {
        ComponentParent::Any => true,
        ComponentParent::Realm => component.parent_id.is_none(),
        ComponentParent::Component(parent) => component.parent_id == Some(parent),
    };
    parent_matches
        && query
            .provider_type
            .as_ref()
            .is_none_or(|t| t.as_str() == component.provider_type())
}

#[async_trait]
impl ComponentRepository for MemoryTenantTransaction {
    async fn create(&self, component: Component) -> StorageResult<Component> {
        let component = self.owned(component)?;
        self.write(|state| state.created_component(component.clone()))
    }

    async fn get(&self, realm: RealmContext, id: ComponentId) -> StorageResult<Option<Component>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| in_realm(&state.components, realm, &id).cloned()))
    }

    async fn list(
        &self,
        realm: RealmContext,
        query: &ComponentQuery,
    ) -> StorageResult<Vec<Component>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let found = state
                .components
                .values()
                .filter(|c| c.realm_id == realm && matches(c, query));
            sorted_by(found, |c| &c.name).cloned().collect()
        }))
    }

    async fn update(&self, component: Component) -> StorageResult<Component> {
        let component = self.owned(component)?;
        self.write(|state| state.updated_component(component.clone()))
    }

    async fn delete(&self, realm: RealmContext, id: ComponentId) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.without_component(realm, id))
    }
}
