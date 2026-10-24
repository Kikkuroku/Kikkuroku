use async_trait::async_trait;
use kc_model::authz::{AdminPermission, Policy};
use kc_model::{AdminPermissionId, PolicyId, RealmContext};

use crate::error::StorageResult;

/// Authorization policies of a realm. Names are unique per realm; an aggregate's policies must
/// be policies of the realm (`InvalidReference`). Cycles among aggregates are left to
/// `kc-authz`, which refuses them when compiling.
#[async_trait]
pub trait PolicyRepository: Send + Sync {
    async fn create(&self, policy: Policy) -> StorageResult<Policy>;
    async fn get(&self, realm: RealmContext, id: PolicyId) -> StorageResult<Option<Policy>>;
    /// Sorted by name.
    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<Policy>>;
    async fn update(&self, policy: Policy) -> StorageResult<Policy>;
    /// A `Constraint` violation while an aggregate or an admin permission names the policy.
    async fn delete(&self, realm: RealmContext, id: PolicyId) -> StorageResult<bool>;
}

/// Fine-grained admin permissions of a realm. Names are unique per realm; their policies must be
/// policies of the realm (`InvalidReference`). The entities a grant names are not references:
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
