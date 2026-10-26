use std::any::Any;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use futures::stream::BoxStream;
use kc_model::duration::minutes;
use kc_storage::StorageResult;
use moka::notification::RemovalCause;
use moka::sync::Cache;

use crate::bus::{Invalidation, InvalidationBus};
use crate::epochs::{EpochScope, Epochs};
use crate::key::CacheKey;

type Value = Arc<dyn Any + Send + Sync>;

const DEFAULT_MAX_ENTRIES: u64 = 100_000;
const DEFAULT_TIME_TO_LIVE: Duration = minutes(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheConfig {
    pub max_entries: u64,
    /// Upper bound for staleness when an invalidation from another instance is lost.
    pub time_to_live: Option<Duration>,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_ENTRIES,
            time_to_live: Some(DEFAULT_TIME_TO_LIVE),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    /// Entries removed to stay within [`CacheConfig::max_entries`].
    pub evicted: u64,
    /// Entries removed once [`CacheConfig::time_to_live`] passed.
    pub expired: u64,
    /// Entries held, approximately.
    pub entries: u64,
}

/// Entries the cache removed on its own, by cause.
#[derive(Debug, Default)]
struct Removals {
    evicted: AtomicU64,
    expired: AtomicU64,
}

impl Removals {
    fn count(&self, cause: RemovalCause) {
        let counter = match cause {
            RemovalCause::Size => Some(&self.evicted),
            RemovalCause::Expired => Some(&self.expired),
            RemovalCause::Explicit | RemovalCause::Replaced => None,
        };
        if let Some(counter) = counter {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub(crate) struct Shared {
    cache: Cache<CacheKey, Value>,
    epochs: ArcSwap<Epochs>,
    bus: Arc<dyn InvalidationBus>,
    hits: AtomicU64,
    misses: AtomicU64,
    removals: Arc<Removals>,
}

impl Shared {
    pub(crate) fn new(config: CacheConfig, bus: Arc<dyn InvalidationBus>) -> Self {
        let removals = Arc::new(Removals::default());
        let counted = Arc::clone(&removals);
        let cache = config
            .time_to_live
            .into_iter()
            .fold(
                Cache::builder()
                    .max_capacity(config.max_entries)
                    .eviction_listener(move |_, _, cause| counted.count(cause)),
                moka::sync::CacheBuilder::time_to_live,
            )
            .build();
        Self {
            cache,
            epochs: ArcSwap::from_pointee(Epochs::default()),
            bus,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            removals,
        }
    }

    pub(crate) fn epochs(&self) -> Arc<Epochs> {
        self.epochs.load_full()
    }

    fn bump(&self, scopes: &[EpochScope]) {
        self.epochs
            .rcu(|epochs| epochs.bumped(scopes.iter().copied()));
    }

    /// Outdates the scopes a transaction committed to, here and, through the bus, on the
    /// other instances. A failed publication cannot undo the commit; it is logged, and
    /// [`CacheConfig::time_to_live`] bounds the staleness it causes elsewhere.
    pub(crate) async fn committed(&self, scopes: &[EpochScope]) {
        self.bump(scopes);
        let published = match scopes {
            [] => Ok(()),
            scopes => self.bus.publish(scopes).await,
        };
        if let Err(error) = published {
            tracing::warn!(%error, "cache invalidation not published");
        }
    }

    pub(crate) fn invalidate(&self, invalidation: Invalidation) {
        match invalidation {
            Invalidation::All => {
                self.epochs.rcu(|epochs| epochs.flushed());
                self.cache.invalidate_all();
            }
            scope => self.bump(&[scope]),
        }
    }

    pub(crate) fn subscribe(&self) -> BoxStream<'static, Invalidation> {
        self.bus.subscribe()
    }

    pub(crate) fn stats(&self) -> CacheStats {
        CacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evicted: self.removals.evicted.load(Ordering::Relaxed),
            expired: self.removals.expired.load(Ordering::Relaxed),
            entries: self.cache.entry_count(),
        }
    }

    pub(crate) fn get<T: Clone + 'static>(&self, key: &CacheKey) -> Option<T> {
        let hit = self
            .cache
            .get(key)
            .and_then(|value| value.downcast_ref::<T>().cloned());
        let counter = if hit.is_some() {
            &self.hits
        } else {
            &self.misses
        };
        counter.fetch_add(1, Ordering::Relaxed);
        hit
    }

    pub(crate) fn insert<T: Send + Sync + 'static>(&self, key: CacheKey, value: T) {
        self.cache.insert(key, Arc::new(value));
    }

    /// The cached value of `key`, or the result of `load`, which is then cached.
    pub(crate) async fn get_or_load<T>(
        &self,
        key: CacheKey,
        load: impl Future<Output = StorageResult<T>>,
    ) -> StorageResult<T>
    where
        T: Clone + Send + Sync + 'static,
    {
        if let Some(hit) = self.get(&key) {
            Ok(hit)
        } else {
            let loaded = load.await?;
            self.insert(key, loaded.clone());
            Ok(loaded)
        }
    }
}

#[cfg(test)]
mod tests {
    use kc_model::TenantId;

    use super::*;
    use crate::epochs::EpochScope;
    use crate::key::Lookup;
    use crate::local::LocalBus;

    const CAPACITY: u64 = 2;
    const INSERTED: u64 = 5;

    fn key(epochs: &Epochs) -> CacheKey {
        CacheKey::at(
            epochs,
            epochs,
            EpochScope::Tenants,
            Lookup::Tenant(TenantId::generate()),
        )
        .unwrap()
    }

    #[test]
    fn entries_beyond_the_capacity_are_counted_as_evicted() {
        let shared = Shared::new(
            CacheConfig {
                max_entries: CAPACITY,
                time_to_live: None,
            },
            Arc::new(LocalBus::new()),
        );
        let epochs = shared.epochs();
        (0..INSERTED).for_each(|_| shared.insert(key(&epochs), ()));
        shared.cache.run_pending_tasks();

        let stats = shared.stats();
        assert_eq!(stats.evicted, INSERTED - CAPACITY);
        assert_eq!(stats.entries, CAPACITY);
        assert_eq!(stats.expired, 0);
    }
}
