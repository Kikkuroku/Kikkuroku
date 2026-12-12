//! Opening the configured storage backend.

use std::fmt;
use std::sync::Arc;
#[cfg(feature = "postgres")]
use std::time::Duration;

use kc_cache::{CachedStore, InvalidationBus};
use kc_storage::{Rekeying, StorageError, StorageResult, Store};
#[cfg(feature = "memory")]
use kc_storage_memory::MemoryStore;
#[cfg(feature = "postgres")]
use kc_storage_postgres::{IsolationBypassed, PgInvalidationBus, PgStore, SchemaMismatch};

#[cfg(any(feature = "memory", feature = "postgres"))]
use crate::config::CacheInvalidation;
use crate::config::{CacheConfig, PoolConfig, StorageConfig};
#[cfg(feature = "postgres")]
use crate::config::{Migrations, PrivilegedRole};
use crate::jobs::FollowsInvalidations;
#[cfg(feature = "postgres")]
use crate::key_encryption;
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
    /// [`crate::jobs::spawn_invalidations`].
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
#[cfg_attr(
    not(any(feature = "memory", feature = "postgres")),
    expect(
        unused_variables,
        reason = "a build without a storage backend opens none"
    )
)]
pub async fn open_storage(
    storage: &StorageConfig,
    cache: Option<CacheConfig>,
) -> StorageResult<Storage> {
    let invalidation =
        cache.map(|cache| cache.invalidation.unwrap_or_else(|| storage.invalidation()));
    match storage {
        #[cfg(feature = "memory")]
        StorageConfig::Memory => match invalidation {
            Some(CacheInvalidation::Postgres) => {
                Err(StorageError::backend(InvalidationNeedsPostgres))
            }
            Some(CacheInvalidation::Local) | None => {
                tracing::warn!(
                    "storage is in memory: everything is lost when the process stops, and \
                     instances share nothing; it is meant for development"
                );
                Ok(cached(MemoryStore::new(), cache, None))
            }
        },
        #[cfg(not(feature = "memory"))]
        StorageConfig::Memory => Err(StorageError::backend(MemoryDisabled)),
        #[cfg(feature = "postgres")]
        StorageConfig::Postgres {
            url,
            encryption,
            pool,
            migrations,
            privileged_role,
        } => {
            let store = connected(url, pool, *migrations).await?;
            isolated(&store, *privileged_role).await?;
            let store = store.with_observer(Arc::new(StorageMetrics));
            let store = if let Some(encryption) = encryption {
                if encryption.accept_unsealed {
                    tracing::warn!(
                        "storage.encryption.accept_unsealed is on: stored secrets that are not \
                         sealed are read; turn it off once `kc-server rekey` sealed them"
                    );
                }
                store.with_encryption(
                    key_encryption::key_encryption_keys(encryption).await?,
                    encryption.unsealed_secrets(),
                )
            } else {
                tracing::warn!(
                    "secrets are stored unencrypted: no storage.encryption key is configured"
                );
                store
            };
            let rekeying = encryption
                .is_some()
                .then(|| Arc::new(store.clone()) as Arc<dyn Rekeying>);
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

/// Applies the migrations of this build to the database at `url`, waiting for the database as
/// startup does.
#[cfg(feature = "postgres")]
pub(crate) async fn migrate_database(
    url: &kc_model::Secret,
    pool: &PoolConfig,
) -> StorageResult<()> {
    connected(url, pool, Migrations::Apply).await.map(drop)
}

#[cfg(not(feature = "postgres"))]
pub(crate) async fn migrate_database(_: &kc_model::Secret, _: &PoolConfig) -> StorageResult<()> {
    Err(StorageError::backend(PostgresDisabled))
}

/// Fails when the role `store` connects as bypasses row-level security, unless
/// `privileged_role` lets such a role serve with a warning.
#[cfg(feature = "postgres")]
async fn isolated(store: &PgStore, privileged_role: PrivilegedRole) -> StorageResult<()> {
    match store.verify_isolation().await {
        Err(err) if privileged_role == PrivilegedRole::Warn && bypassed(&err) => {
            tracing::warn!(
                "the database role bypasses row-level security (superuser or BYPASSRLS): the \
                 database does not keep tenants apart; storage.privileged_role = \"warn\" is \
                 meant for development"
            );
            Ok(())
        }
        verified => verified,
    }
}

#[cfg(feature = "postgres")]
fn bypassed(err: &StorageError) -> bool {
    std::error::Error::source(err).is_some_and(<dyn std::error::Error>::is::<IsolationBypassed>)
}

/// The store at `url`, connected, its schema migrated or verified as `migrations` says, trying
/// again while the database is not ready ([`not_ready`]) as long as the next attempt starts
/// within `pool.startup_timeout_secs`; an attempt takes up to the pool's acquire timeout.
#[cfg(feature = "postgres")]
async fn connected(
    url: &kc_model::Secret,
    pool: &PoolConfig,
    migrations: Migrations,
) -> StorageResult<PgStore> {
    let settings = pool.settings();
    let attempt = || async {
        let store = PgStore::connect(url.expose(), &settings).await?;
        match migrations {
            Migrations::Apply => store.migrate().await,
            Migrations::Verify => store.verify_schema().await,
        }
        .map(|()| store)
    };
    let deadline =
        tokio::time::Instant::now().checked_add(Duration::from_secs(pool.startup_timeout_secs));
    let mut delays = startup_delays();
    loop {
        match attempt().await {
            Err(err) if not_ready(&err) => {
                let delay = delays.next().unwrap_or(startup::MAX_DELAY);
                let next = tokio::time::Instant::now().checked_add(delay);
                if deadline
                    .zip(next)
                    .is_some_and(|(deadline, next)| next > deadline)
                {
                    return Err(err);
                }
                tracing::warn!(error = %err, retry_in_secs = delay.as_secs(), "the database is not ready; trying again");
                tokio::time::sleep(delay).await;
            }
            connected => return connected,
        }
    }
}

/// Whether `err` may pass while startup waits: the database cannot be reached (it is starting,
/// restarting or failing over), or its schema lacks migrations of this build that
/// `kc-server migrate` has yet to apply. A migration applied with other contents does not pass.
#[cfg(feature = "postgres")]
fn not_ready(err: &StorageError) -> bool {
    err.is_unavailable()
        || std::error::Error::source(err)
            .and_then(|source| source.downcast_ref::<SchemaMismatch>())
            .is_some_and(|mismatch| mismatch.changed.is_empty())
}

/// The pauses between attempts to reach the database at startup: doubling from
/// [`startup::FIRST_DELAY`] up to [`startup::MAX_DELAY`].
#[cfg(feature = "postgres")]
fn startup_delays() -> impl Iterator<Item = Duration> {
    std::iter::successors(Some(startup::FIRST_DELAY), |delay| {
        Some(delay.saturating_mul(2).min(startup::MAX_DELAY))
    })
}

/// Pauses between attempts to reach the database at startup.
#[cfg(feature = "postgres")]
mod startup {
    use std::time::Duration;

    pub(super) const FIRST_DELAY: Duration = Duration::from_secs(1);
    pub(super) const MAX_DELAY: Duration = Duration::from_secs(30);
}

/// `cache.invalidation = "postgres"` without the postgres storage.
#[cfg(feature = "memory")]
#[derive(Debug)]
struct InvalidationNeedsPostgres;

#[cfg(feature = "memory")]
impl fmt::Display for InvalidationNeedsPostgres {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("cache invalidation over PostgreSQL needs the postgres storage")
    }
}

#[cfg(feature = "memory")]
impl std::error::Error for InvalidationNeedsPostgres {}

/// The server was built without the `memory` feature, as images are.
#[cfg(not(feature = "memory"))]
#[derive(Debug)]
struct MemoryDisabled;

#[cfg(not(feature = "memory"))]
impl fmt::Display for MemoryDisabled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("this build has no in-memory storage: configure storage.kind = \"postgres\"")
    }
}

#[cfg(not(feature = "memory"))]
impl std::error::Error for MemoryDisabled {}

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
#[cfg_attr(
    not(any(feature = "memory", feature = "postgres")),
    expect(dead_code, reason = "a build without a storage backend opens none")
)]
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

#[cfg(all(test, feature = "postgres"))]
mod tests {
    use kc_storage::ErrorKind;

    use super::*;

    #[test]
    fn startup_waits_for_the_database_and_its_migrations() {
        let behind = |changed: Vec<i64>| {
            StorageError::backend(SchemaMismatch {
                missing: vec![29],
                changed,
            })
        };
        assert!(not_ready(&StorageError::unavailable(
            std::io::Error::other("restarting")
        )));
        assert!(not_ready(&behind(Vec::new())), "migrate has yet to run");
        assert!(!not_ready(&behind(vec![1])), "another build's migration");
        assert!(!not_ready(&StorageError::backend(std::io::Error::other(
            "password authentication failed"
        ))));
    }

    #[test]
    fn startup_waits_ever_longer_up_to_a_limit() {
        let delays: Vec<u64> = startup_delays()
            .take(7)
            .map(|delay| delay.as_secs())
            .collect();
        assert_eq!(delays, [1, 2, 4, 8, 16, 30, 30]);
    }

    #[tokio::test(start_paused = true)]
    async fn an_unreachable_database_is_tried_until_the_startup_limit() {
        let pool = PoolConfig {
            startup_timeout_secs: 10,
            ..PoolConfig::default()
        };
        let attempt = Duration::from_secs(pool.acquire_timeout_secs.get());
        let limit = Duration::from_secs(pool.startup_timeout_secs);
        let started = tokio::time::Instant::now();
        let refused = connected(
            &kc_model::Secret::new("postgres://kc@127.0.0.1:1/kc"),
            &pool,
            Migrations::Apply,
        )
        .await
        .unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::Unavailable);
        let waited = started.elapsed();
        assert!(waited > attempt, "tried again: {waited:?}");
        assert!(waited <= limit + attempt, "gave up in time: {waited:?}");

        let misconfigured = connected(
            &kc_model::Secret::new("postgres://kc@127.0.0.1:1/kc?sslmode=bogus"),
            &pool,
            Migrations::Apply,
        )
        .await
        .unwrap_err();
        assert_ne!(misconfigured.kind(), ErrorKind::Unavailable, "not retried");
    }
}
