use std::sync::Arc;
use std::time::Duration;

use kc_cache::CachedStore;
use kc_server::config::{CacheConfig, CacheInvalidation, StorageConfig};
use kc_server::{jobs, open_storage};
use kc_storage_memory::MemoryStore;
use tokio_util::sync::CancellationToken;

const STOP_WITHIN: Duration = Duration::from_secs(5);

#[tokio::test]
async fn local_invalidation_runs_nothing_in_the_background() {
    let storage = open_storage(&StorageConfig::Memory, Some(CacheConfig::default()))
        .await
        .unwrap();
    assert!(storage.cache.is_some());
    assert!(storage.invalidations.is_none());
}

#[tokio::test]
async fn postgres_invalidation_needs_the_postgres_storage() {
    let cache = CacheConfig {
        invalidation: Some(CacheInvalidation::Postgres),
        ..CacheConfig::default()
    };
    assert!(
        open_storage(&StorageConfig::Memory, Some(cache))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn following_invalidations_stops_on_shutdown() {
    let cache = Arc::new(CachedStore::new(
        MemoryStore::new(),
        CacheConfig::default().into(),
    ));
    let shutdown = CancellationToken::new();
    let follower = jobs::spawn_invalidations(cache, shutdown.clone());
    shutdown.cancel();
    tokio::time::timeout(STOP_WITHIN, follower)
        .await
        .expect("stopped")
        .unwrap();
}
