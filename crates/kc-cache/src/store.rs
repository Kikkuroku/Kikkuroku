use std::fmt;
use std::future::{self, Future};
use std::sync::Arc;

use std::time::Instant;

use async_trait::async_trait;
use futures::{FutureExt, StreamExt};
use kc_model::TenantContext;
use kc_storage::{StorageResult, Store, SystemTransaction, TenantTransaction};

use crate::bus::InvalidationBus;
use crate::coherence::Coherence;
use crate::local::LocalBus;
use crate::shared::{CacheConfig, CacheStats, Shared};
use crate::system::CachedSystemTransaction;
use crate::transaction::CachedTenantTransaction;

/// Caches configuration reads (tenants, realms, clients, scopes, roles, groups, identity
/// providers, organizations, flows, required actions, components, texts) of any [`Store`].
///
/// Cached reads observe the latest committed state of this process: a transaction that wrote
/// to a realm reads that realm from storage, and a transaction that began before another one
/// committed to a realm bypasses the cache for it. Writes of other instances become visible
/// once their invalidations arrive (see [`CachedStore::apply_invalidations`]), at the latest
/// after [`CacheConfig::time_to_live`]. While the bus is not heard, reads bypass the cache.
#[derive(Clone)]
pub struct CachedStore<S> {
    inner: S,
    shared: Arc<Shared>,
}

impl<S: Store> CachedStore<S> {
    /// A cache for a single instance: invalidations stay within this process.
    pub fn new(inner: S, config: CacheConfig) -> Self {
        Self::with_bus(inner, config, Arc::new(LocalBus::new()))
    }

    /// A cache that publishes the invalidations of its commits on `bus`.
    pub fn with_bus(inner: S, config: CacheConfig, bus: Arc<dyn InvalidationBus>) -> Self {
        Self {
            inner,
            shared: Arc::new(Shared::new(config, bus)),
        }
    }

    /// Applies the invalidations published on the bus, by any instance, until the bus ends the
    /// subscription. Run it in the background while other instances write to the storage.
    /// Reads bypass the cache until the bus is heard, whenever it is lost, and once it ended.
    pub fn apply_invalidations(&self) -> impl Future<Output = ()> + Send + 'static {
        self.shared.bypass(Instant::now());
        let (shared, ended) = (Arc::clone(&self.shared), Arc::clone(&self.shared));
        self.shared
            .subscribe()
            .for_each(move |notice| {
                shared.heard(notice, Instant::now());
                future::ready(())
            })
            .map(move |()| ended.bypass(Instant::now()))
    }

    pub fn coherence(&self) -> Coherence {
        self.shared.coherence()
    }

    pub fn announce_start(&self) {
        self.shared.announce_start();
    }

    pub fn redeliver(&self) -> impl Future<Output = ()> + Send + 'static {
        let shared = Arc::clone(&self.shared);
        async move { shared.redeliver().await }
    }

    pub fn stats(&self) -> CacheStats {
        self.shared.stats()
    }

    pub fn inner(&self) -> &S {
        &self.inner
    }
}

impl<S: fmt::Debug> fmt::Debug for CachedStore<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedStore")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl<S: Store> Store for CachedStore<S> {
    async fn begin(&self, tenant: TenantContext) -> StorageResult<Box<dyn TenantTransaction>> {
        let begin_epochs = self.shared.epochs();
        let inner = self.inner.begin(tenant).await?;
        Ok(Box::new(CachedTenantTransaction::new(
            inner,
            Arc::clone(&self.shared),
            begin_epochs,
        )))
    }

    async fn begin_system(&self) -> StorageResult<Box<dyn SystemTransaction>> {
        let begin_epochs = self.shared.epochs();
        let inner = self.inner.begin_system().await?;
        Ok(Box::new(CachedSystemTransaction::new(
            inner,
            Arc::clone(&self.shared),
            begin_epochs,
        )))
    }
}
