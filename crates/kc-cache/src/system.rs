use std::fmt;
use std::future::Future;
use std::sync::Arc;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use imbl::OrdSet;
use kc_model::{DomainName, Tenant, TenantId, TenantName, Timestamp};
use kc_storage::{
    InstanceReportRepository, JobLeaseRepository, Page, StorageResult, SystemTransaction,
    TenantRepository,
};
use serde::Serialize;

use crate::epochs::{EpochScope, Epochs};
use crate::key::{CacheKey, Lookup};
use crate::shared::Shared;

pub(crate) struct CachedSystemTransaction {
    inner: Box<dyn SystemTransaction>,
    shared: Arc<Shared>,
    /// Read before the storage snapshot was taken (see `CachedTenantTransaction`).
    begin_epochs: Arc<Epochs>,
    written: ArcSwap<Option<OrdSet<TenantId>>>,
}

impl CachedSystemTransaction {
    pub(crate) fn new(
        inner: Box<dyn SystemTransaction>,
        shared: Arc<Shared>,
        begin_epochs: Arc<Epochs>,
    ) -> Self {
        Self {
            inner,
            shared,
            begin_epochs,
            written: ArcSwap::from_pointee(None),
        }
    }

    async fn cached<T: Clone + Serialize + Send + Sync + 'static>(
        &self,
        lookup: Lookup,
        load: impl Future<Output = StorageResult<T>>,
    ) -> StorageResult<T> {
        let key = Some(())
            .filter(|()| self.written.load().is_none())
            .and_then(|()| {
                CacheKey::at(
                    &self.begin_epochs,
                    &self.shared.epochs(),
                    EpochScope::Tenants,
                    lookup,
                )
            });
        match key {
            Some(key) => self.shared.get_or_load(key, load).await,
            None => load.await,
        }
    }

    fn touch(&self, tenant: TenantId) {
        self.written
            .rcu(|written| Some(Option::clone(written).unwrap_or_default().update(tenant)));
    }
}

impl fmt::Debug for CachedSystemTransaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedSystemTransaction")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl SystemTransaction for CachedSystemTransaction {
    fn tenants(&self) -> &dyn TenantRepository {
        self
    }

    fn job_leases(&self) -> &dyn JobLeaseRepository {
        self.inner.job_leases()
    }

    fn instance_reports(&self) -> &dyn InstanceReportRepository {
        self.inner.instance_reports()
    }

    async fn clock(&self) -> StorageResult<Timestamp> {
        self.inner.clock().await
    }

    async fn commit(self: Box<Self>) -> StorageResult<()> {
        let written = self.written.load_full();
        self.inner.commit().await?;
        let scopes: Vec<EpochScope> = written
            .iter()
            .flatten()
            .map(|&tenant| EpochScope::Tenant(tenant))
            .chain(written.is_some().then_some(EpochScope::Tenants))
            .collect();
        self.shared.committed(&scopes).await;
        Ok(())
    }

    async fn rollback(self: Box<Self>) -> StorageResult<()> {
        self.inner.rollback().await
    }
}

#[async_trait]
impl TenantRepository for CachedSystemTransaction {
    async fn create(&self, tenant: Tenant) -> StorageResult<Tenant> {
        self.touch(tenant.id);
        self.inner.tenants().create(tenant).await
    }

    async fn get(&self, id: TenantId) -> StorageResult<Option<Tenant>> {
        self.cached(Lookup::Tenant(id), self.inner.tenants().get(id))
            .await
    }

    async fn get_by_name(&self, name: &TenantName) -> StorageResult<Option<Tenant>> {
        self.cached(
            Lookup::TenantByName(name.clone()),
            self.inner.tenants().get_by_name(name),
        )
        .await
    }

    async fn get_by_domain(&self, domain: &DomainName) -> StorageResult<Option<Tenant>> {
        self.cached(
            Lookup::TenantByDomain(domain.clone()),
            self.inner.tenants().get_by_domain(domain),
        )
        .await
    }

    async fn list(&self, page: Page) -> StorageResult<Vec<Tenant>> {
        self.inner.tenants().list(page).await
    }

    async fn update(&self, tenant: Tenant) -> StorageResult<Tenant> {
        self.touch(tenant.id);
        self.inner.tenants().update(tenant).await
    }

    async fn delete(&self, id: TenantId) -> StorageResult<bool> {
        self.touch(id);
        self.inner.tenants().delete(id).await
    }
}
