use async_trait::async_trait;
use kc_model::authz::{Policy, PolicyOwner};
use kc_model::resource_server::{Resource, ResourcePermission, ResourceScope, ServerContext};
use kc_model::{
    PolicyId, RealmContext, RealmScoped, ResourceId, ResourceName, ResourcePermissionId,
    ResourceScopeId, ResourceScopeName,
};
use kc_storage::{
    PolicyRepository, ResourcePermissionRepository, ResourceRepository, ResourceScopeRepository,
    StorageResult,
};

use crate::key::Lookup;
use crate::transaction::CachedTenantTransaction;

#[async_trait]
impl ResourceScopeRepository for CachedTenantTransaction {
    async fn create(&self, scope: ResourceScope) -> StorageResult<ResourceScope> {
        self.touch(scope.realm_context());
        self.inner.resource_scopes().create(scope).await
    }

    async fn get(
        &self,
        server: ServerContext,
        id: ResourceScopeId,
    ) -> StorageResult<Option<ResourceScope>> {
        self.inner.resource_scopes().get(server, id).await
    }

    async fn get_by_name(
        &self,
        server: ServerContext,
        name: &ResourceScopeName,
    ) -> StorageResult<Option<ResourceScope>> {
        self.inner.resource_scopes().get_by_name(server, name).await
    }

    async fn list(&self, server: ServerContext) -> StorageResult<Vec<ResourceScope>> {
        self.realm_level(
            server.realm(),
            Lookup::ResourceScopesOf(server.server()),
            self.inner.resource_scopes().list(server),
        )
        .await
    }

    async fn update(&self, scope: ResourceScope) -> StorageResult<ResourceScope> {
        self.touch(scope.realm_context());
        self.inner.resource_scopes().update(scope).await
    }

    async fn delete(&self, server: ServerContext, id: ResourceScopeId) -> StorageResult<bool> {
        self.touch(server.realm());
        self.inner.resource_scopes().delete(server, id).await
    }
}

#[async_trait]
impl ResourceRepository for CachedTenantTransaction {
    async fn create(&self, resource: Resource) -> StorageResult<Resource> {
        self.touch(resource.realm_context());
        self.inner.resources().create(resource).await
    }

    async fn get(&self, server: ServerContext, id: ResourceId) -> StorageResult<Option<Resource>> {
        self.inner.resources().get(server, id).await
    }

    async fn get_by_name(
        &self,
        server: ServerContext,
        name: &ResourceName,
    ) -> StorageResult<Option<Resource>> {
        self.inner.resources().get_by_name(server, name).await
    }

    async fn list(&self, server: ServerContext) -> StorageResult<Vec<Resource>> {
        self.realm_level(
            server.realm(),
            Lookup::ResourcesOf(server.server()),
            self.inner.resources().list(server),
        )
        .await
    }

    async fn update(&self, resource: Resource) -> StorageResult<Resource> {
        self.touch(resource.realm_context());
        self.inner.resources().update(resource).await
    }

    async fn delete(&self, server: ServerContext, id: ResourceId) -> StorageResult<bool> {
        self.touch(server.realm());
        self.inner.resources().delete(server, id).await
    }
}

#[async_trait]
impl ResourcePermissionRepository for CachedTenantTransaction {
    async fn create(&self, permission: ResourcePermission) -> StorageResult<ResourcePermission> {
        self.touch(permission.realm_context());
        self.inner.resource_permissions().create(permission).await
    }

    async fn get(
        &self,
        server: ServerContext,
        id: ResourcePermissionId,
    ) -> StorageResult<Option<ResourcePermission>> {
        self.inner.resource_permissions().get(server, id).await
    }

    async fn list(&self, server: ServerContext) -> StorageResult<Vec<ResourcePermission>> {
        self.realm_level(
            server.realm(),
            Lookup::ResourcePermissionsOf(server.server()),
            self.inner.resource_permissions().list(server),
        )
        .await
    }

    async fn update(&self, permission: ResourcePermission) -> StorageResult<ResourcePermission> {
        self.touch(permission.realm_context());
        self.inner.resource_permissions().update(permission).await
    }

    async fn delete(&self, server: ServerContext, id: ResourcePermissionId) -> StorageResult<bool> {
        self.touch(server.realm());
        self.inner.resource_permissions().delete(server, id).await
    }
}

#[async_trait]
impl PolicyRepository for CachedTenantTransaction {
    async fn create(&self, policy: Policy) -> StorageResult<Policy> {
        self.touch(policy.realm_context());
        self.inner.policies().create(policy).await
    }

    async fn get(
        &self,
        realm: RealmContext,
        owner: PolicyOwner,
        id: PolicyId,
    ) -> StorageResult<Option<Policy>> {
        self.inner.policies().get(realm, owner, id).await
    }

    async fn list(&self, realm: RealmContext, owner: PolicyOwner) -> StorageResult<Vec<Policy>> {
        self.realm_level(
            realm,
            Lookup::PoliciesOf(owner),
            self.inner.policies().list(realm, owner),
        )
        .await
    }

    async fn update(&self, policy: Policy) -> StorageResult<Policy> {
        self.touch(policy.realm_context());
        self.inner.policies().update(policy).await
    }

    async fn delete(
        &self,
        realm: RealmContext,
        owner: PolicyOwner,
        id: PolicyId,
    ) -> StorageResult<bool> {
        self.touch(realm);
        self.inner.policies().delete(realm, owner, id).await
    }
}
