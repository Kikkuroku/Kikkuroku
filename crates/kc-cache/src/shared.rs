use std::any::Any;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use kc_model::duration::minutes;
use kc_storage::StorageResult;
use moka::sync::Cache;

use crate::epochs::{EpochScope, Epochs};
use crate::key::CacheKey;

type Value = Arc<dyn Any + Send + Sync>;

const DEFAULT_MAX_ENTRIES: u64 = 100_000;
const DEFAULT_TIME_TO_LIVE: Duration = minutes(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheConfig {
    pub max_entries: u64,
    /// Upper bound for staleness when other processes write to the same storage.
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
}

pub(crate) struct Shared {
    cache: Cache<CacheKey, Value>,
    epochs: ArcSwap<Epochs>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl Shared {
    pub(crate) fn new(config: CacheConfig) -> Self {
        let cache = config
            .time_to_live
            .into_iter()
            .fold(
                Cache::builder().max_capacity(config.max_entries),
                moka::sync::CacheBuilder::time_to_live,
            )
            .build();
        Self {
            cache,
            epochs: ArcSwap::from_pointee(Epochs::default()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    pub(crate) fn epochs(&self) -> Arc<Epochs> {
        self.epochs.load_full()
    }

    pub(crate) fn bump(&self, scopes: &[EpochScope]) {
        self.epochs
            .rcu(|epochs| epochs.bumped(scopes.iter().copied()));
    }

    pub(crate) fn stats(&self) -> CacheStats {
        CacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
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
