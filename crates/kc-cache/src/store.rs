use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use kc_model::TenantContext;
use kc_storage::{StorageResult, Store, SystemTransaction, TenantTransaction};

use crate::shared::{CacheConfig, CacheStats, Shared};
use crate::system::CachedSystemTransaction;
use crate::transaction::CachedTenantTransaction;

/// Caches configuration reads (tenants, realms, clients, scopes, roles, groups, identity
/// providers, organizations, flows, required actions, components, texts) of any [`Store`].
///
/// Cached reads observe the latest committed state of this process: a transaction that wrote
/// to a realm reads that realm from storage, and a transaction that began before another one
/// committed to a realm bypasses the cache for it. Writes from other processes become visible
/// after [`CacheConfig::time_to_live`].
#[derive(Clone)]
pub struct CachedStore<S> {
    inner: S,
    shared: Arc<Shared>,
}

impl<S: Store> CachedStore<S> {
    pub fn new(inner: S, config: CacheConfig) -> Self {
        Self {
            inner,
            shared: Arc::new(Shared::new(config)),
        }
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
