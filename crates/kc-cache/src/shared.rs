use std::any::Any;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use futures::stream::BoxStream;
use kc_model::duration::minutes;
use kc_storage::StorageResult;
use moka::Expiry;
use moka::notification::RemovalCause;
use moka::sync::Cache;

use crate::bus::{BusNotice, Invalidation, InvalidationBus};
use crate::coherence::Coherence;
use crate::epochs::{EpochScope, Epochs};
use crate::key::CacheKey;
use crate::unpublished::Unpublished;

type Value = Arc<dyn Any + Send + Sync>;

const DEFAULT_MAX_ENTRIES: u64 = 100_000;
const DEFAULT_TIME_TO_LIVE: Duration = minutes(5);
const DEFAULT_USER_TIME_TO_LIVE: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheConfig {
    pub max_entries: u64,
    /// Upper bound for staleness when an invalidation from another instance is lost.
    pub time_to_live: Option<Duration>,
    pub user_time_to_live: Option<Duration>,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_ENTRIES,
            time_to_live: Some(DEFAULT_TIME_TO_LIVE),
            user_time_to_live: Some(DEFAULT_USER_TIME_TO_LIVE),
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

struct Lifetimes {
    configuration: Option<Duration>,
    users: Option<Duration>,
}

impl Expiry<CacheKey, Value> for Lifetimes {
    fn expire_after_create(
        &self,
        key: &CacheKey,
        _value: &Value,
        _created_at: Instant,
    ) -> Option<Duration> {
        match key.scope() {
            EpochScope::Users(..) | EpochScope::Revocations(..) => self.users,
            _ => self.configuration,
        }
    }
}

pub(crate) struct Shared {
    cache: Cache<CacheKey, Value>,
    epochs: ArcSwap<Epochs>,
    coherence: ArcSwap<Coherence>,
    bus: Arc<dyn InvalidationBus>,
    unpublished: ArcSwap<Unpublished>,
    hits: AtomicU64,
    misses: AtomicU64,
    removals: Arc<Removals>,
}

impl Shared {
    pub(crate) fn new(config: CacheConfig, bus: Arc<dyn InvalidationBus>) -> Self {
        let removals = Arc::new(Removals::default());
        let counted = Arc::clone(&removals);
        let cache = Cache::builder()
            .max_capacity(config.max_entries)
            .eviction_listener(move |_, _, cause| counted.count(cause))
            .expire_after(Lifetimes {
                configuration: config.time_to_live,
                users: config.user_time_to_live,
            })
            .build();
        Self {
            cache,
            epochs: ArcSwap::from_pointee(Epochs::default()),
            coherence: ArcSwap::from_pointee(Coherence::Following),
            bus,
            unpublished: ArcSwap::from_pointee(Unpublished::default()),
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
    /// other instances; what the bus refused goes out with the next publication.
    pub(crate) async fn committed(&self, scopes: &[EpochScope]) {
        self.bump(scopes);
        self.publish(scopes).await;
    }

    pub(crate) async fn redeliver(&self) {
        self.publish(&[]).await;
    }

    pub(crate) fn announce_start(&self) {
        self.unpublished
            .rcu(|unpublished| unpublished.with([Invalidation::All]));
    }

    async fn publish(&self, scopes: &[EpochScope]) {
        let attempt = self.unpublished.load().with(scopes.iter().copied());
        if attempt.is_empty() {
            return;
        }
        match self.bus.publish(&attempt.invalidations()).await {
            Ok(()) => {
                self.unpublished
                    .rcu(|unpublished| unpublished.without(&attempt));
            }
            Err(error) => {
                tracing::warn!(%error, "cache invalidation not published yet");
                self.unpublished
                    .rcu(|unpublished| unpublished.with(scopes.iter().copied()));
            }
        }
    }

    pub(crate) fn coherence(&self) -> Coherence {
        **self.coherence.load()
    }

    pub(crate) fn bypass(&self, now: Instant) {
        self.coherence.rcu(|coherence| coherence.bypassed(now));
    }

    pub(crate) fn heard(&self, notice: BusNotice, now: Instant) {
        match notice {
            BusNotice::Invalidated(Invalidation::All) => {
                self.invalidate(Invalidation::All);
                self.coherence.store(Arc::new(Coherence::Following));
            }
            BusNotice::Invalidated(scope) => self.invalidate(scope),
            BusNotice::Lost => self.bypass(now),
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

    pub(crate) fn subscribe(&self) -> BoxStream<'static, BusNotice> {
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
            .coherence()
            .is_following()
            .then(|| self.cache.get(key))
            .flatten()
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
        if self.coherence().is_following() {
            self.cache.insert(key, Arc::new(value));
        }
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
                user_time_to_live: None,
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
