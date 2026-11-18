use std::sync::Arc;

use async_trait::async_trait;
use kc_model::{InstanceId, InstanceReport, JobLease, JobName, Timestamp};
use kc_storage::{InstanceReportRepository, JobLeaseRepository, StorageResult};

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

    async fn list(&self) -> StorageResult<Vec<JobLease>> {
        Ok(self.leases.load().values().cloned().collect())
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

#[async_trait]
impl InstanceReportRepository for MemorySystemTransaction {
    async fn put(&self, report: InstanceReport) -> StorageResult<()> {
        let reports = self.reports.load_full();
        self.reports
            .store(Arc::new(reports.update(report.instance, report)));
        Ok(())
    }

    async fn list(&self, since: Timestamp) -> StorageResult<Vec<InstanceReport>> {
        Ok(self
            .reports
            .load()
            .values()
            .filter(|report| report.reported_at >= since)
            .cloned()
            .collect())
    }

    async fn purge(&self, before: Timestamp) -> StorageResult<u64> {
        let reports = self.reports.load_full();
        let (old, kept): (Vec<_>, Vec<_>) = reports
            .iter()
            .map(|(id, report)| (*id, report.clone()))
            .partition(|(_, report)| report.reported_at < before);
        self.reports.store(Arc::new(kept.into_iter().collect()));
        Ok(u64::try_from(old.len()).unwrap_or(u64::MAX))
    }
}
