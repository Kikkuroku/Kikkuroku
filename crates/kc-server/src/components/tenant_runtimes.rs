use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::Duration;

use kc_model::{ComponentShare, TenantId};
use kc_wasm::{Runtime, Share};
use moka::sync::Cache;
use tokio::sync::Semaphore;

use super::MIB;
use super::shares::TenantShares;

/// Tenants whose slots this instance keeps at most; the least recently used go first.
const MAX_TENANTS: u64 = 100_000;
/// Slots unused this long are dropped.
const IDLE: Duration = Duration::from_secs(600);

/// The realms' runtime as each tenant's share allows it on this instance: its calls also hold
/// one of the tenant's own slots, as many as its limit, and run with its CPU and memory. Slots
/// are kept per tenant and limit, so a changed limit takes new ones.
pub(super) struct TenantRuntimes {
    runtime: Arc<Runtime>,
    shares: Arc<dyn TenantShares>,
    slots: Cache<(TenantId, NonZeroU64), Arc<Semaphore>>,
}

impl TenantRuntimes {
    pub(super) fn new(runtime: Arc<Runtime>, shares: Arc<dyn TenantShares>) -> Self {
        Self {
            runtime,
            shares,
            slots: Cache::builder()
                .max_capacity(MAX_TENANTS)
                .time_to_idle(IDLE)
                .build(),
        }
    }

    /// The runtime itself, for what no tenant's call does, such as compiling.
    pub(super) fn whole(&self) -> &Arc<Runtime> {
        &self.runtime
    }

    /// The runtime as `tenant`'s share allows it, as its limits stand.
    pub(super) async fn of(&self, tenant: TenantId) -> Arc<Runtime> {
        let share = self.shares.share(tenant).await;
        self.runtime.share(self.share(tenant, share))
    }

    fn share(&self, tenant: TenantId, share: ComponentShare) -> Share {
        Share {
            slots: share.concurrency.map(|count| {
                self.slots.get_with((tenant, count), || {
                    Arc::new(Semaphore::new(
                        usize::try_from(count.get()).unwrap_or(usize::MAX),
                    ))
                })
            }),
            cpu: share
                .cpu_millis
                .map(|millis| Duration::from_millis(millis.get())),
            memory: share.memory_mib.map(|mib| {
                usize::try_from(mib.get())
                    .unwrap_or(usize::MAX)
                    .saturating_mul(MIB)
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use kc_wasm::Limits;

    use super::*;
    use crate::components::shares::DefaultShares;

    fn runtimes() -> TenantRuntimes {
        TenantRuntimes::new(
            Runtime::new(Limits::default()).unwrap(),
            Arc::new(DefaultShares::default()),
        )
    }

    #[test]
    fn a_tenant_s_slots_are_shared_by_its_calls_alone() {
        let runtimes = runtimes();
        let (acme, globex) = (TenantId::generate(), TenantId::generate());
        let two = ComponentShare {
            concurrency: NonZeroU64::new(2),
            ..ComponentShare::default()
        };
        let slots = |tenant, share| runtimes.share(tenant, share).slots.unwrap();
        assert!(Arc::ptr_eq(&slots(acme, two), &slots(acme, two)));
        assert!(!Arc::ptr_eq(&slots(acme, two), &slots(globex, two)));
        assert_eq!(slots(acme, two).available_permits(), 2);
        let three = ComponentShare {
            concurrency: NonZeroU64::new(3),
            ..two
        };
        assert_eq!(
            slots(acme, three).available_permits(),
            3,
            "a changed limit takes new slots"
        );
    }

    #[test]
    fn unset_parts_leave_the_runtime_s_limits() {
        let runtimes = runtimes();
        let share = runtimes.share(TenantId::generate(), ComponentShare::default());
        assert!(share.slots.is_none() && share.cpu.is_none() && share.memory.is_none());
        let bounded = runtimes.share(
            TenantId::generate(),
            ComponentShare {
                cpu_millis: NonZeroU64::new(5),
                memory_mib: NonZeroU64::new(2),
                ..ComponentShare::default()
            },
        );
        assert_eq!(
            (bounded.cpu, bounded.memory),
            (Some(Duration::from_millis(5)), Some(2 * MIB))
        );
    }
}
