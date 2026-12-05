//! How many modules of realms' components compile at once, and how many of one tenant.

use std::sync::Arc;
use std::time::Duration;

use kc_model::TenantId;
use moka::sync::Cache;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Tenants whose slots this instance keeps at most; the least recently used go first.
const MAX_TENANTS: u64 = 100_000;
/// Slots unused this long are dropped.
const IDLE: Duration = Duration::from_secs(600);
/// One tenant compiles in at most one of this many of the instance's slots, and always in one.
const TENANT_PART: usize = 2;
pub(super) const BUSY: &str = "too many modules are being compiled; try again later";

/// No slot came free within the wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Busy;

/// What a compilation holds until it ends: one of its tenant's slots and one of the instance's.
#[derive(Debug)]
pub(super) struct CompileSlot {
    _tenant: OwnedSemaphorePermit,
    _instance: OwnedSemaphorePermit,
}

/// The slots modules compile in on this instance: `concurrency` at once, of which one tenant
/// takes a part, so that its compilations leave slots to the others. A slot is waited for at
/// most `wait`.
pub(super) struct CompileSlots {
    instance: Arc<Semaphore>,
    tenants: Cache<TenantId, Arc<Semaphore>>,
    each: usize,
    wait: Duration,
}

impl CompileSlots {
    pub(super) fn new(concurrency: u32, wait: Duration) -> Self {
        let concurrency = usize::try_from(concurrency)
            .unwrap_or(Semaphore::MAX_PERMITS)
            .min(Semaphore::MAX_PERMITS);
        Self {
            instance: Arc::new(Semaphore::new(concurrency)),
            tenants: Cache::builder()
                .max_capacity(MAX_TENANTS)
                .time_to_idle(IDLE)
                .build(),
            each: concurrency.checked_div(TENANT_PART).unwrap_or(1).max(1),
            wait,
        }
    }

    /// A free slot for a compilation of `tenant`: its own first, then the instance's.
    pub(super) async fn slot(&self, tenant: TenantId) -> Result<CompileSlot, Busy> {
        let own = self
            .tenants
            .get_with(tenant, || Arc::new(Semaphore::new(self.each)));
        let instance = Arc::clone(&self.instance);
        tokio::time::timeout(self.wait, async move {
            let tenant = own.acquire_owned().await.map_err(|_| Busy)?;
            let instance = instance.acquire_owned().await.map_err(|_| Busy)?;
            Ok(CompileSlot {
                _tenant: tenant,
                _instance: instance,
            })
        })
        .await
        .map_err(|_| Busy)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WAIT: Duration = Duration::from_millis(50);
    const PATIENCE: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn a_tenant_s_compilations_leave_slots_to_other_tenants() {
        let slots = CompileSlots::new(4, WAIT);
        let (acme, globex) = (TenantId::generate(), TenantId::generate());

        let first = slots.slot(acme).await.unwrap();
        let _second = slots.slot(acme).await.unwrap();
        assert_eq!(slots.slot(acme).await.unwrap_err(), Busy, "half of four");
        let _other = slots.slot(globex).await.unwrap();

        drop(first);
        slots.slot(acme).await.unwrap();
    }

    #[tokio::test]
    async fn a_slot_is_waited_for_no_longer_than_the_wait() {
        let slots = CompileSlots::new(1, WAIT);
        let _taken = slots.slot(TenantId::generate()).await.unwrap();

        let refused = tokio::time::timeout(PATIENCE, slots.slot(TenantId::generate())).await;

        assert_eq!(refused.unwrap().unwrap_err(), Busy);
    }

    #[tokio::test]
    async fn every_tenant_compiles_in_at_least_one_slot() {
        let slots = CompileSlots::new(1, WAIT);
        let tenant = TenantId::generate();

        drop(slots.slot(tenant).await.unwrap());

        slots.slot(tenant).await.unwrap();
    }
}
