//! Opening the configured storage backend.

use std::fmt;
use std::sync::Arc;

use kc_cache::{CachedStore, InvalidationBus};
use kc_storage::{Rekeying, StorageError, StorageResult, Store};
use kc_storage_memory::MemoryStore;
#[cfg(feature = "postgres")]
use kc_storage_postgres::{PgInvalidationBus, PgStore};

use crate::config::{CacheConfig, CacheInvalidation, StorageConfig};
use crate::jobs::FollowsInvalidations;
#[cfg(feature = "postgres")]
use crate::key_files;
#[cfg(feature = "postgres")]
use crate::telemetry::StorageMetrics;
use crate::telemetry::{CacheStatistics, PoolStatistics};

/// An opened storage backend.
#[derive(Clone)]
pub struct Storage {
    pub store: Arc<dyn Store>,
    /// Statistics of the cache in front of `store`, when enabled.
    pub cache: Option<Arc<dyn CacheStatistics>>,
    /// The connections of the backend's pool, when it pools them.
    pub pool: Option<Arc<dyn PoolStatistics>>,
    /// The cache, when other instances invalidate it; run it with
    /// [`jobs::spawn_invalidations`].
    pub invalidations: Option<Arc<dyn FollowsInvalidations>>,
    /// Moves the sealed secrets onto the current keys, when the backend seals them.
    pub rekeying: Option<Arc<dyn Rekeying>>,
}

impl fmt::Debug for Storage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Storage")
            .field("store", &self.store)
            .field("cached", &self.cache.is_some())
            .field("pooled", &self.pool.is_some())
            .field("invalidated", &self.invalidations.is_some())
            .field("sealed", &self.rekeying.is_some())
            .finish()
    }
}

/// The configured storage backend, migrated and wrapped in the cache when enabled.
pub async fn open_storage(
    storage: &StorageConfig,
    cache: Option<CacheConfig>,
) -> StorageResult<Storage> {
    let invalidation =
        cache.map(|cache| cache.invalidation.unwrap_or_else(|| storage.invalidation()));
    match storage {
        StorageConfig::Memory => match invalidation {
            Some(CacheInvalidation::Postgres) => {
                Err(StorageError::backend(InvalidationNeedsPostgres))
            }
            Some(CacheInvalidation::Local) | None => Ok(cached(MemoryStore::new(), cache, None)),
        },
        #[cfg(feature = "postgres")]
        StorageConfig::Postgres { url, encryption } => {
            let store = PgStore::connect(url.expose())
                .await?
                .with_observer(Arc::new(StorageMetrics));
            let store = if let Some(encryption) = encryption {
                store.with_encryption(key_files::key_encryption_keys(encryption).await?)
            } else {
                tracing::warn!(
                    "secrets are stored unencrypted: no storage.encryption key is configured"
                );
                store
            };
            let rekeying = encryption
                .is_some()
                .then(|| Arc::new(store.clone()) as Arc<dyn Rekeying>);
            store.migrate().await?;
            if invalidation == Some(CacheInvalidation::Local) {
                tracing::info!(
                    "cache invalidations stay within this instance: run no other instance on this database"
                );
            }
            let bus = (invalidation == Some(CacheInvalidation::Postgres)).then(|| {
                Arc::new(PgInvalidationBus::new(store.pool().clone())) as Arc<dyn InvalidationBus>
            });
            let pool: Arc<dyn PoolStatistics> = Arc::new(store.clone());
            Ok(Storage {
                pool: Some(pool),
                rekeying,
                ..cached(store, cache, bus)
            })
        }
        #[cfg(not(feature = "postgres"))]
        StorageConfig::Postgres { .. } => Err(StorageError::backend(PostgresDisabled)),
    }
}

/// `cache.invalidation = "postgres"` without the postgres storage.
#[derive(Debug)]
struct InvalidationNeedsPostgres;

impl fmt::Display for InvalidationNeedsPostgres {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("cache invalidation over PostgreSQL needs the postgres storage")
    }
}

impl std::error::Error for InvalidationNeedsPostgres {}

/// The server was built without the `postgres` feature.
#[cfg(not(feature = "postgres"))]
#[derive(Debug)]
struct PostgresDisabled;

#[cfg(not(feature = "postgres"))]
impl std::fmt::Display for PostgresDisabled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("this build has no PostgreSQL support")
    }
}

#[cfg(not(feature = "postgres"))]
impl std::error::Error for PostgresDisabled {}

/// Like [`open_storage`], without the cache statistics and invalidations.
pub async fn open_store(
    storage: &StorageConfig,
    cache: Option<CacheConfig>,
) -> StorageResult<Arc<dyn Store>> {
    open_storage(storage, cache)
        .await
        .map(|storage| storage.store)
}

/// `store` behind the cache when enabled, publishing on `bus` when other instances follow.
fn cached<S: Store>(
    store: S,
    cache: Option<CacheConfig>,
    bus: Option<Arc<dyn InvalidationBus>>,
) -> Storage {
    match cache {
        Some(config) => {
            let followed = bus.is_some();
            let cached = Arc::new(match bus {
                Some(bus) => CachedStore::with_bus(store, config.into(), bus),
                None => CachedStore::new(store, config.into()),
            });
            let invalidations: Arc<dyn FollowsInvalidations> = cached.clone();
            Storage {
                store: cached.clone(),
                cache: Some(cached),
                pool: None,
                invalidations: followed.then_some(invalidations),
                rekeying: None,
            }
        }
        None => Storage {
            store: Arc::new(store),
            cache: None,
            pool: None,
            invalidations: None,
            rekeying: None,
        },
    }
}
