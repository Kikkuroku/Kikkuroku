use async_trait::async_trait;
use kc_model::{InstanceReport, Timestamp};

use crate::error::StorageResult;

/// What the instances sharing the storage last reported of themselves, one report each. Not
/// tenant data: tenants' transactions do not see them.
#[async_trait]
pub trait InstanceReportRepository: Send + Sync {
    /// Stores `report`, replacing its instance's previous one.
    async fn put(&self, report: InstanceReport) -> StorageResult<()>;
    /// The reports made at `since` or later, by instance.
    async fn list(&self, since: Timestamp) -> StorageResult<Vec<InstanceReport>>;
    /// Deletes the reports made before `before`; how many.
    async fn purge(&self, before: Timestamp) -> StorageResult<u64>;
}
