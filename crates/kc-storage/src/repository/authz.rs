use async_trait::async_trait;
use kc_model::authz::{AdminPermission, Policy, PolicyOwner};
use kc_model::{AdminPermissionId, PolicyId, RealmContext};

use crate::error::StorageResult;

/// Authorization policies of a realm, each owned by the realm or by one of its resource servers.
/// Names are unique per realm and owner; a resource server must be a client of the realm, and an
/// aggregate's policies must be policies of the same owner (`InvalidReference`). Cycles among
/// aggregates are left to `kc-authz`, which refuses them when compiling. Deleting a client
/// deletes the policies it owns.
#[async_trait]
pub trait PolicyRepository: Send + Sync {
    async fn create(&self, policy: Policy) -> StorageResult<Policy>;
    async fn get(
        &self,
        realm: RealmContext,
        owner: PolicyOwner,
        id: PolicyId,
    ) -> StorageResult<Option<Policy>>;
    /// Sorted by name.
    async fn list(&self, realm: RealmContext, owner: PolicyOwner) -> StorageResult<Vec<Policy>>;
    /// `NotFound` unless the policy has the same owner.
    async fn update(&self, policy: Policy) -> StorageResult<Policy>;
    /// A `Constraint` violation while an aggregate or a permission names the policy.
    async fn delete(
        &self,
        realm: RealmContext,
        owner: PolicyOwner,
        id: PolicyId,
    ) -> StorageResult<bool>;
}

/// Fine-grained admin permissions of a realm. Names are unique per realm; their policies must be
/// policies the realm owns (`InvalidReference`). The entities a grant names are not references:
/// deleting one leaves the permission, which then no longer applies to it.
#[async_trait]
pub trait AdminPermissionRepository: Send + Sync {
    async fn create(&self, permission: AdminPermission) -> StorageResult<AdminPermission>;
    async fn get(
        &self,
        realm: RealmContext,
        id: AdminPermissionId,
    ) -> StorageResult<Option<AdminPermission>>;
    /// Sorted by name.
    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<AdminPermission>>;
    async fn update(&self, permission: AdminPermission) -> StorageResult<AdminPermission>;
    async fn delete(&self, realm: RealmContext, id: AdminPermissionId) -> StorageResult<bool>;
}
