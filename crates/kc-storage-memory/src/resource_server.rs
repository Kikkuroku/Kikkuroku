use std::fmt::Display;

use async_trait::async_trait;
use imbl::OrdMap;
use kc_model::resource_server::{Resource, ResourcePermission, ResourceScope, ServerContext};
use kc_model::{
    ClientId, EntityKind, RealmId, RealmScoped, ResourceId, ResourceName, ResourcePermissionId,
    ResourceScopeId, ResourceScopeName,
};
use kc_storage::vocabulary::field;
use kc_storage::{
    ResourcePermissionRepository, ResourceRepository, ResourceScopeRepository, StorageError,
    StorageResult,
};

use crate::state::{TenantState, ensure, inserted, require, sorted_by};
use crate::transaction::MemoryTenantTransaction;

/// An entity of a resource server.
trait Served: RealmScoped + Clone {
    fn server(&self) -> ClientId;
}

impl Served for ResourceScope {
    fn server(&self) -> ClientId {
        self.server
    }
}

impl Served for Resource {
    fn server(&self) -> ClientId {
        self.server
    }
}

impl Served for ResourcePermission {
    fn server(&self) -> ClientId {
        self.server
    }
}

/// The entity with `id` of `server` in `realm`.
fn on_server<'a, K: Ord + Clone, V: Served>(
    map: &'a OrdMap<K, V>,
    (realm, server): (RealmId, ClientId),
    id: &K,
) -> Option<&'a V> {
    map.get(id)
        .filter(|value| value.realm_id() == realm && value.server() == server)
}

/// The entity with `id` of `server` in `realm`, or `NotFound`.
fn existing_on<'a, K: Ord + Clone + Display, V: Served>(
    map: &'a OrdMap<K, V>,
    at: (RealmId, ClientId),
    id: &K,
) -> StorageResult<&'a V> {
    on_server(map, at, id).ok_or_else(|| StorageError::not_found(V::KIND, id))
}

/// The entities of `server` in `realm`, by name.
fn listed<'a, K: Ord + Clone, V: Served, N: Ord>(
    map: &'a OrdMap<K, V>,
    (realm, server): (RealmId, ClientId),
    name: impl Fn(&'a V) -> N,
) -> Vec<V> {
    let found = map
        .values()
        .filter(|value| value.realm_id() == realm && value.server() == server);
    sorted_by(found, name).cloned().collect()
}

/// The entity of `server` in `realm` that `has_name` picks.
fn named<K: Ord + Clone, V: Served>(
    map: &OrdMap<K, V>,
    (realm, server): (RealmId, ClientId),
    has_name: impl Fn(&V) -> bool,
) -> Option<V> {
    map.values()
        .find(|value| value.realm_id() == realm && value.server() == server && has_name(value))
        .cloned()
}

impl TenantState {
    fn require_server(
        &self,
        kind: EntityKind,
        realm: RealmId,
        server: ClientId,
    ) -> StorageResult<()> {
        self.require_realm(kind, realm)?;
        require(&self.clients, kind, realm, &server)
    }

    fn check_resource_scope(&self, scope: &ResourceScope) -> StorageResult<()> {
        let kind = EntityKind::ResourceScope;
        self.require_server(kind, scope.realm_id, scope.server)?;
        ensure(
            !self.resource_scopes.values().any(|s| {
                s.id != scope.id
                    && s.realm_id == scope.realm_id
                    && s.server == scope.server
                    && s.name == scope.name
            }),
            || StorageError::duplicate(kind, field::NAME, &scope.name),
        )
    }

    fn check_resource(&self, resource: &Resource) -> StorageResult<()> {
        let kind = EntityKind::Resource;
        self.require_server(kind, resource.realm_id, resource.server)?;
        ensure(
            !self.resources.values().any(|r| {
                r.id != resource.id
                    && r.realm_id == resource.realm_id
                    && r.server == resource.server
                    && r.name == resource.name
            }),
            || StorageError::duplicate(kind, field::NAME, &resource.name),
        )?;
        let at = (resource.realm_id, resource.server);
        resource.scopes.iter().try_for_each(|scope| {
            ensure(
                on_server(&self.resource_scopes, at, scope).is_some(),
                || StorageError::invalid_reference(kind, EntityKind::ResourceScope, scope),
            )
        })
    }

    fn check_resource_permission(&self, permission: &ResourcePermission) -> StorageResult<()> {
        let kind = EntityKind::ResourcePermission;
        self.require_server(kind, permission.realm_id, permission.server)?;
        ensure(
            !self.resource_permissions.values().any(|p| {
                p.id != permission.id
                    && p.realm_id == permission.realm_id
                    && p.server == permission.server
                    && p.name == permission.name
            }),
            || StorageError::duplicate(kind, field::NAME, &permission.name),
        )?;
        self.require_policies(
            kind,
            permission.realm_id,
            permission.context().owner(),
            &permission.policies,
        )
    }
}

fn at(server: ServerContext, realm: RealmId) -> (RealmId, ClientId) {
    (realm, server.server())
}

#[async_trait]
impl ResourceScopeRepository for MemoryTenantTransaction {
    async fn create(&self, scope: ResourceScope) -> StorageResult<ResourceScope> {
        let scope = self.owned(scope)?;
        self.write(|state| {
            state.check_resource_scope(&scope)?;
            let resource_scopes = inserted(&state.resource_scopes, scope.id, scope.clone())?;
            Ok((
                TenantState {
                    resource_scopes,
                    ..state.clone()
                },
                scope.clone(),
            ))
        })
    }

    async fn get(
        &self,
        server: ServerContext,
        id: ResourceScopeId,
    ) -> StorageResult<Option<ResourceScope>> {
        let realm = self.scope(server.realm())?;
        Ok(self.read(|state| on_server(&state.resource_scopes, at(server, realm), &id).cloned()))
    }

    async fn get_by_name(
        &self,
        server: ServerContext,
        name: &ResourceScopeName,
    ) -> StorageResult<Option<ResourceScope>> {
        let realm = self.scope(server.realm())?;
        Ok(self.read(|state| {
            named(&state.resource_scopes, at(server, realm), |s| {
                &s.name == name
            })
        }))
    }

    async fn list(&self, server: ServerContext) -> StorageResult<Vec<ResourceScope>> {
        let realm = self.scope(server.realm())?;
        Ok(self.read(|state| {
            listed(&state.resource_scopes, at(server, realm), |s| {
                s.name.as_str().as_bytes()
            })
        }))
    }

    async fn update(&self, scope: ResourceScope) -> StorageResult<ResourceScope> {
        let scope = self.owned(scope)?;
        self.write(|state| {
            existing_on(
                &state.resource_scopes,
                (scope.realm_id, scope.server),
                &scope.id,
            )?;
            state.check_resource_scope(&scope)?;
            Ok((
                TenantState {
                    resource_scopes: state.resource_scopes.update(scope.id, scope.clone()),
                    ..state.clone()
                },
                scope.clone(),
            ))
        })
    }

    async fn delete(&self, server: ServerContext, id: ResourceScopeId) -> StorageResult<bool> {
        let realm = self.scope(server.realm())?;
        self.write_if(|state| {
            Ok(
                on_server(&state.resource_scopes, at(server, realm), &id).map(|_| {
                    TenantState {
                        resource_scopes: state.resource_scopes.without(&id),
                        ..state.clone()
                    }
                    .pruned()
                }),
            )
        })
    }
}

#[async_trait]
impl ResourceRepository for MemoryTenantTransaction {
    async fn create(&self, resource: Resource) -> StorageResult<Resource> {
        let resource = self.owned(resource)?;
        self.write(|state| {
            state.check_resource(&resource)?;
            let resources = inserted(&state.resources, resource.id, resource.clone())?;
            Ok((
                TenantState {
                    resources,
                    ..state.clone()
                },
                resource.clone(),
            ))
        })
    }

    async fn get(&self, server: ServerContext, id: ResourceId) -> StorageResult<Option<Resource>> {
        let realm = self.scope(server.realm())?;
        Ok(self.read(|state| on_server(&state.resources, at(server, realm), &id).cloned()))
    }

    async fn get_by_name(
        &self,
        server: ServerContext,
        name: &ResourceName,
    ) -> StorageResult<Option<Resource>> {
        let realm = self.scope(server.realm())?;
        Ok(self.read(|state| named(&state.resources, at(server, realm), |r| &r.name == name)))
    }

    async fn list(&self, server: ServerContext) -> StorageResult<Vec<Resource>> {
        let realm = self.scope(server.realm())?;
        Ok(self.read(|state| {
            listed(&state.resources, at(server, realm), |r| {
                r.name.as_str().as_bytes()
            })
        }))
    }

    async fn update(&self, resource: Resource) -> StorageResult<Resource> {
        let resource = self.owned(resource)?;
        self.write(|state| {
            existing_on(
                &state.resources,
                (resource.realm_id, resource.server),
                &resource.id,
            )?;
            state.check_resource(&resource)?;
            Ok((
                TenantState {
                    resources: state.resources.update(resource.id, resource.clone()),
                    ..state.clone()
                },
                resource.clone(),
            ))
        })
    }

    async fn delete(&self, server: ServerContext, id: ResourceId) -> StorageResult<bool> {
        let realm = self.scope(server.realm())?;
        self.write_if(|state| {
            Ok(
                on_server(&state.resources, at(server, realm), &id).map(|_| TenantState {
                    resources: state.resources.without(&id),
                    ..state.clone()
                }),
            )
        })
    }
}

#[async_trait]
impl ResourcePermissionRepository for MemoryTenantTransaction {
    async fn create(&self, permission: ResourcePermission) -> StorageResult<ResourcePermission> {
        let permission = self.owned(permission)?;
        self.write(|state| {
            state.check_resource_permission(&permission)?;
            let resource_permissions = inserted(
                &state.resource_permissions,
                permission.id,
                permission.clone(),
            )?;
            Ok((
                TenantState {
                    resource_permissions,
                    ..state.clone()
                },
                permission.clone(),
            ))
        })
    }

    async fn get(
        &self,
        server: ServerContext,
        id: ResourcePermissionId,
    ) -> StorageResult<Option<ResourcePermission>> {
        let realm = self.scope(server.realm())?;
        Ok(self
            .read(|state| on_server(&state.resource_permissions, at(server, realm), &id).cloned()))
    }

    async fn list(&self, server: ServerContext) -> StorageResult<Vec<ResourcePermission>> {
        let realm = self.scope(server.realm())?;
        Ok(self.read(|state| {
            listed(&state.resource_permissions, at(server, realm), |p| {
                p.name.as_str().as_bytes()
            })
        }))
    }

    async fn update(&self, permission: ResourcePermission) -> StorageResult<ResourcePermission> {
        let permission = self.owned(permission)?;
        self.write(|state| {
            existing_on(
                &state.resource_permissions,
                (permission.realm_id, permission.server),
                &permission.id,
            )?;
            state.check_resource_permission(&permission)?;
            Ok((
                TenantState {
                    resource_permissions: state
                        .resource_permissions
                        .update(permission.id, permission.clone()),
                    ..state.clone()
                },
                permission.clone(),
            ))
        })
    }

    async fn delete(&self, server: ServerContext, id: ResourcePermissionId) -> StorageResult<bool> {
        let realm = self.scope(server.realm())?;
        self.write_if(|state| {
            Ok(
                on_server(&state.resource_permissions, at(server, realm), &id).map(|_| {
                    TenantState {
                        resource_permissions: state.resource_permissions.without(&id),
                        ..state.clone()
                    }
                }),
            )
        })
    }
}
