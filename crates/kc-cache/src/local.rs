use std::future;

use async_trait::async_trait;
use futures::stream::{self, BoxStream, StreamExt};
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;

use crate::bus::{BusError, BusNotice, Invalidation, InvalidationBus};

/// Invalidations a subscription may fall behind by before it gets [`Invalidation::All`]
/// instead of them.
const CAPACITY: usize = 1024;

/// An [`InvalidationBus`] within one process: for a single instance, or for several caches
/// over one store. Clones share their subscriptions.
#[derive(Debug, Clone)]
pub struct LocalBus {
    sender: broadcast::Sender<Invalidation>,
}

impl LocalBus {
    pub fn new() -> Self {
        Self {
            sender: broadcast::Sender::new(CAPACITY),
        }
    }
}

impl Default for LocalBus {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl InvalidationBus for LocalBus {
    async fn publish(&self, invalidations: &[Invalidation]) -> Result<(), BusError> {
        for &invalidation in invalidations {
            self.sender.send(invalidation).ok();
        }
        Ok(())
    }

    fn subscribe(&self) -> BoxStream<'static, BusNotice> {
        stream::once(future::ready(Invalidation::All))
            .chain(
                BroadcastStream::new(self.sender.subscribe())
                    .map(|received| received.unwrap_or(Invalidation::All)),
            )
            .map(BusNotice::Invalidated)
            .boxed()
    }
}

#[cfg(test)]
mod tests {
    use kc_model::{RealmId, TenantId};

    use super::*;

    #[tokio::test]
    async fn subscriptions_start_with_a_full_invalidation() {
        let bus = LocalBus::new();
        let realm = Invalidation::Realm(TenantId::generate(), RealmId::generate());
        let received = bus.subscribe();
        bus.publish(&[realm]).await.unwrap();
        assert_eq!(
            received.take(2).collect::<Vec<_>>().await,
            [Invalidation::All, realm].map(BusNotice::Invalidated)
        );
    }

    #[tokio::test]
    async fn lagging_subscriptions_get_a_full_invalidation() {
        let bus = LocalBus::new();
        let tenant = Invalidation::Tenant(TenantId::generate());
        let received = bus.subscribe();
        bus.publish(&vec![tenant; CAPACITY + 1]).await.unwrap();
        assert_eq!(
            received.take(3).collect::<Vec<_>>().await,
            [Invalidation::All, Invalidation::All, tenant].map(BusNotice::Invalidated)
        );
    }
}
