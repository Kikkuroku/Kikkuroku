use async_trait::async_trait;
use kc_model::resource_server::{Resource, ResourcePermission, ResourceScope, ServerContext};
use kc_model::{
    ResourceId, ResourceName, ResourcePermissionId, ResourceScopeId, ResourceScopeName,
};

use crate::error::StorageResult;

/// The scopes of access to a resource server's resources. Names are unique per server; the
/// server must be a client of the realm (`InvalidReference`). Deleting a scope removes it from
/// the server's resources.
#[async_trait]
pub trait ResourceScopeRepository: Send + Sync {
    async fn create(&self, scope: ResourceScope) -> StorageResult<ResourceScope>;
    async fn get(
        &self,
        server: ServerContext,
        id: ResourceScopeId,
    ) -> StorageResult<Option<ResourceScope>>;
    async fn get_by_name(
        &self,
        server: ServerContext,
        name: &ResourceScopeName,
    ) -> StorageResult<Option<ResourceScope>>;
    /// Sorted by name.
    async fn list(&self, server: ServerContext) -> StorageResult<Vec<ResourceScope>>;
    /// `NotFound` unless the scope belongs to the same server.
    async fn update(&self, scope: ResourceScope) -> StorageResult<ResourceScope>;
    async fn delete(&self, server: ServerContext, id: ResourceScopeId) -> StorageResult<bool>;
}

/// The resources of a resource server. Names are unique per server; the server must be a client
/// of the realm and the resource's scopes scopes of the server (`InvalidReference`).
#[async_trait]
pub trait ResourceRepository: Send + Sync {
    async fn create(&self, resource: Resource) -> StorageResult<Resource>;
    async fn get(&self, server: ServerContext, id: ResourceId) -> StorageResult<Option<Resource>>;
    async fn get_by_name(
        &self,
        server: ServerContext,
        name: &ResourceName,
    ) -> StorageResult<Option<Resource>>;
    /// Sorted by name.
    async fn list(&self, server: ServerContext) -> StorageResult<Vec<Resource>>;
    /// `NotFound` unless the resource belongs to the same server.
    async fn update(&self, resource: Resource) -> StorageResult<Resource>;
    async fn delete(&self, server: ServerContext, id: ResourceId) -> StorageResult<bool>;
}

/// The permissions of a resource server. Names are unique per server; the server must be a
/// client of the realm and the permission's policies policies of the server
/// (`InvalidReference`). The resources and scopes a permission protects are not references:
/// deleting one leaves the permission, which then no longer applies to it.
#[async_trait]
pub trait ResourcePermissionRepository: Send + Sync {
    async fn create(&self, permission: ResourcePermission) -> StorageResult<ResourcePermission>;
    async fn get(
        &self,
        server: ServerContext,
        id: ResourcePermissionId,
    ) -> StorageResult<Option<ResourcePermission>>;
    /// Sorted by name.
    async fn list(&self, server: ServerContext) -> StorageResult<Vec<ResourcePermission>>;
    /// `NotFound` unless the permission belongs to the same server.
    async fn update(&self, permission: ResourcePermission) -> StorageResult<ResourcePermission>;
    async fn delete(&self, server: ServerContext, id: ResourcePermissionId) -> StorageResult<bool>;
}
