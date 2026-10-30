use std::sync::Arc;

use async_trait::async_trait;
use kc_model::{InstanceId, JobLease, JobName, Timestamp};
use kc_storage::{JobLeaseRepository, StorageResult};

use crate::system::MemorySystemTransaction;

#[async_trait]
impl JobLeaseRepository for MemorySystemTransaction {
    async fn acquire(&self, lease: JobLease, now: Timestamp) -> StorageResult<bool> {
        let leases = self.leases.load_full();
        let free = leases
            .get(&lease.job)
            .is_none_or(|held| held.yields_to(lease.holder, now));
        if free {
            self.leases
                .store(Arc::new(leases.update(lease.job.clone(), lease)));
        }
        Ok(free)
    }

    async fn get(&self, job: &JobName) -> StorageResult<Option<JobLease>> {
        Ok(self.leases.load().get(job).cloned())
    }

    async fn release(&self, job: &JobName, holder: InstanceId) -> StorageResult<bool> {
        let leases = self.leases.load_full();
        let held = leases.get(job).is_some_and(|lease| lease.holder == holder);
        if held {
            self.leases.store(Arc::new(leases.without(job)));
        }
        Ok(held)
    }
}
