use std::num::NonZeroU16;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use async_trait::async_trait;
use tokio::sync::Mutex;

use crate::error::{LdapError, LdapResult};

/// Makes the connections of a [`Pool`].
#[async_trait]
pub(crate) trait Connector: Send + Sync {
    type Connection: Clone + Send;

    async fn connect(&self) -> LdapResult<Self::Connection>;

    /// Whether `connection` is known to be closed, as far as can be told without using it.
    fn is_closed(&self, connection: &mut Self::Connection) -> bool;
}

/// A connection of a [`Pool`], with the slot it is kept in.
#[derive(Debug, Clone)]
pub(crate) struct Pooled<C> {
    slot: usize,
    id: u64,
    pub(crate) connection: C,
}

/// Connections taken in turn, each made when first needed and made again once it closed or
/// broke. A slot is locked to read or replace its connection only, not while one is made.
pub(crate) struct Pool<K: Connector> {
    connector: K,
    slots: Vec<Mutex<Option<Pooled<K::Connection>>>>,
    next: AtomicUsize,
    made: AtomicU64,
}

impl<K: Connector> Pool<K> {
    pub(crate) fn new(connector: K, size: NonZeroU16) -> Self {
        Self {
            connector,
            slots: (0..size.get()).map(|_| Mutex::new(None)).collect(),
            next: AtomicUsize::new(0),
            made: AtomicU64::new(0),
        }
    }

    pub(crate) fn connector(&self) -> &K {
        &self.connector
    }

    pub(crate) fn size(&self) -> usize {
        self.slots.len()
    }

    /// The connection of the next slot, made anew when the slot has none or it closed.
    pub(crate) async fn take(&self) -> LdapResult<Pooled<K::Connection>> {
        let slot = self
            .next
            .fetch_add(1, Ordering::Relaxed)
            .checked_rem(self.slots.len())
            .unwrap_or_default();
        self.renewed(slot, None).await
    }

    /// A new connection in the slot of `broken`, or the open one another task put there since.
    pub(crate) async fn replace(
        &self,
        broken: &Pooled<K::Connection>,
    ) -> LdapResult<Pooled<K::Connection>> {
        self.renewed(broken.slot, Some(broken.id)).await
    }

    /// The open connection of `slot` other than `stale`, else a new one kept there; when another
    /// task kept one there meanwhile, that one, the new one being dropped.
    async fn renewed(&self, slot: usize, stale: Option<u64>) -> LdapResult<Pooled<K::Connection>> {
        let held = self.slot(slot)?.lock().await.clone();
        if let Some(open) = self.usable(held, stale) {
            return Ok(open);
        }
        let made = Pooled {
            slot,
            id: self.made.fetch_add(1, Ordering::Relaxed),
            connection: self.connector.connect().await?,
        };
        let mut held = self.slot(slot)?.lock().await;
        Ok(match self.usable(held.clone(), stale) {
            Some(open) => open,
            None => held.insert(made).clone(),
        })
    }

    /// The lock of `slot`; there is one for every slot index [`Self::take`] picks.
    fn slot(&self, slot: usize) -> LdapResult<&Mutex<Option<Pooled<K::Connection>>>> {
        self.slots
            .get(slot)
            .ok_or_else(|| LdapError::unavailable("the connection pool has no such slot"))
    }

    /// `held` unless it is `stale` or closed.
    fn usable(
        &self,
        held: Option<Pooled<K::Connection>>,
        stale: Option<u64>,
    ) -> Option<Pooled<K::Connection>> {
        held.filter(|pooled| Some(pooled.id) != stale)
            .and_then(|mut pooled| {
                (!self.connector.is_closed(&mut pooled.connection)).then_some(pooled)
            })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::sync::Notify;

    use super::*;

    /// Connections numbered in the order they are made; the first waits for `gate` when set.
    #[derive(Default)]
    struct Numbered {
        made: AtomicU64,
        closed: std::sync::Mutex<HashSet<u64>>,
        gate: Option<Arc<Notify>>,
    }

    #[async_trait]
    impl Connector for Numbered {
        type Connection = u64;

        async fn connect(&self) -> LdapResult<u64> {
            let number = self.made.fetch_add(1, Ordering::SeqCst);
            if let Some(gate) = self.gate.as_ref().filter(|_| number == 0) {
                gate.notified().await;
            }
            Ok(number)
        }

        fn is_closed(&self, connection: &mut u64) -> bool {
            self.closed.lock().unwrap().contains(connection)
        }
    }

    fn pool(size: u16, connector: Numbered) -> Pool<Numbered> {
        Pool::new(connector, NonZeroU16::new(size).unwrap())
    }

    #[tokio::test]
    async fn slots_are_taken_in_turn_and_closed_connections_made_again() {
        let pool = pool(2, Numbered::default());
        let first = pool.take().await.unwrap();
        let second = pool.take().await.unwrap();
        assert_eq!((first.connection, second.connection), (0, 1));
        assert_eq!(pool.take().await.unwrap().connection, 0);

        pool.connector().closed.lock().unwrap().insert(1);
        assert_eq!(pool.take().await.unwrap().connection, 2);
    }

    #[tokio::test]
    async fn broken_connections_are_replaced_in_their_slot_once() {
        let pool = pool(2, Numbered::default());
        let broken = pool.take().await.unwrap();
        pool.take().await.unwrap();

        let replaced = pool.replace(&broken).await.unwrap();
        assert_eq!(
            replaced.connection, 2,
            "a new connection, not the next slot's"
        );
        let again = pool.replace(&broken).await.unwrap();
        assert_eq!(again.connection, 2, "another task's replacement is kept");
        assert_eq!(pool.connector().made.load(Ordering::SeqCst), 3);
        assert_eq!(pool.take().await.unwrap().connection, 2);
    }

    #[tokio::test]
    async fn slots_are_not_locked_while_a_connection_is_made() {
        let gate = Arc::new(Notify::new());
        let pool = Arc::new(pool(
            1,
            Numbered {
                gate: Some(Arc::clone(&gate)),
                ..Numbered::default()
            },
        ));
        let waiting = tokio::spawn({
            let pool = Arc::clone(&pool);
            async move { pool.take().await.unwrap().connection }
        });
        while pool.connector().made.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }

        let taken = tokio::time::timeout(Duration::from_secs(5), pool.take())
            .await
            .expect("the slot is not locked")
            .unwrap();
        assert_eq!(taken.connection, 1);
        gate.notify_one();
        assert_eq!(
            waiting.await.unwrap(),
            1,
            "the connection kept first is used"
        );
    }
}
