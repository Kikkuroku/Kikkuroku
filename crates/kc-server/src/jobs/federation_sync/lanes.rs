use std::collections::BTreeMap;
use std::sync::{Arc, Weak};

use kc_model::TenantId;
use tokio::sync::Mutex;

/// Held by a tenant's lane while it runs; dropping it, however the lane ends, frees the lane.
#[derive(Debug)]
pub(super) struct Running(Arc<()>);

/// The tenants whose lanes run on this instance; clones share them.
#[derive(Debug, Clone, Default)]
pub(super) struct Lanes(Arc<Mutex<BTreeMap<TenantId, Weak<()>>>>);

impl Lanes {
    /// Those of `candidates` whose tenant has no lane running, each with what its new lane
    /// holds while it runs.
    pub(super) async fn enter<T>(
        &self,
        candidates: Vec<T>,
        tenant: impl Fn(&T) -> TenantId,
    ) -> Vec<(T, Running)> {
        let mut lanes = self.0.lock().await;
        let running: BTreeMap<TenantId, Weak<()>> = lanes
            .iter()
            .filter(|(_, lane)| lane.strong_count() > 0)
            .map(|(id, lane)| (*id, Weak::clone(lane)))
            .collect();
        let entered: Vec<(T, Running)> = candidates
            .into_iter()
            .filter(|candidate| !running.contains_key(&tenant(candidate)))
            .map(|candidate| (candidate, Running(Arc::new(()))))
            .collect();
        *lanes = running
            .into_iter()
            .chain(
                entered
                    .iter()
                    .map(|(candidate, running)| (tenant(candidate), Arc::downgrade(&running.0))),
            )
            .collect();
        entered
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_tenant_has_one_lane_until_it_ended() {
        let lanes = Lanes::default();
        let (first, second) = (TenantId::generate(), TenantId::generate());

        let entered = lanes.enter(vec![first], |id| *id).await;
        assert_eq!(entered.len(), 1);
        let again = lanes.enter(vec![first, second], |id| *id).await;
        assert_eq!(
            again.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            [second],
            "the first tenant's lane still runs"
        );

        drop(entered);
        let after = lanes.enter(vec![first, second], |id| *id).await;
        assert_eq!(after.iter().map(|(id, _)| *id).collect::<Vec<_>>(), [first]);
    }
}
