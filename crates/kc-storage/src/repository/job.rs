use async_trait::async_trait;
use kc_model::{InstanceId, JobLease, JobName, Timestamp};

use crate::error::StorageResult;

/// Leases of the jobs one instance runs at a time, across tenants. A lease another holder took
/// in a concurrent transaction makes one of the commits fail with `Conflict`; its loser does
/// not hold the lease. Leases are not tenant data: tenants' transactions do not see them.
#[async_trait]
pub trait JobLeaseRepository: Send + Sync {
    /// Takes `lease.job` for `lease.holder` until `lease.expires_at`, or renews it, when no one
    /// holds it, its lease expired at `now`, or `lease.holder` holds it already; whether
    /// `lease.holder` holds it once the transaction commits.
    async fn acquire(&self, lease: JobLease, now: Timestamp) -> StorageResult<bool>;
    async fn get(&self, job: &JobName) -> StorageResult<Option<JobLease>>;
    /// Every lease, expired ones included, by job.
    async fn list(&self) -> StorageResult<Vec<JobLease>>;
    /// Ends the lease of `job` if `holder` holds it, so another instance may take it at once;
    /// whether it did.
    async fn release(&self, job: &JobName, holder: InstanceId) -> StorageResult<bool>;
}
