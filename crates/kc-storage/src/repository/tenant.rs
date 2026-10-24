use async_trait::async_trait;
use kc_model::{DomainName, Tenant, TenantId, TenantName};

use crate::error::StorageResult;
use crate::query::Page;

#[async_trait]
pub trait TenantRepository: Send + Sync {
    /// Names are unique, and so are domains: a domain of another tenant is a `Duplicate`.
    async fn create(&self, tenant: Tenant) -> StorageResult<Tenant>;
    async fn get(&self, id: TenantId) -> StorageResult<Option<Tenant>>;
    async fn get_by_name(&self, name: &TenantName) -> StorageResult<Option<Tenant>>;
    /// The tenant with `domain` among its canonical domain and aliases.
    async fn get_by_domain(&self, domain: &DomainName) -> StorageResult<Option<Tenant>>;
    /// Sorted by name.
    async fn list(&self, page: Page) -> StorageResult<Vec<Tenant>>;
    /// Replaces the tenant's domains too; a domain of another tenant is a `Duplicate`.
    async fn update(&self, tenant: Tenant) -> StorageResult<Tenant>;
    /// Deletes everything the tenant owns.
    async fn delete(&self, id: TenantId) -> StorageResult<bool>;
}
