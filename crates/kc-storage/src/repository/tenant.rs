use async_trait::async_trait;
use kc_model::{Tenant, TenantId, TenantName};

use crate::error::StorageResult;
use crate::query::Page;

#[async_trait]
pub trait TenantRepository: Send + Sync {
    async fn create(&self, tenant: Tenant) -> StorageResult<Tenant>;
    async fn get(&self, id: TenantId) -> StorageResult<Option<Tenant>>;
    async fn get_by_name(&self, name: &TenantName) -> StorageResult<Option<Tenant>>;
    /// Sorted by name.
    async fn list(&self, page: Page) -> StorageResult<Vec<Tenant>>;
    async fn update(&self, tenant: Tenant) -> StorageResult<Tenant>;
    /// Deletes everything the tenant owns.
    async fn delete(&self, id: TenantId) -> StorageResult<bool>;
}
