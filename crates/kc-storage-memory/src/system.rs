use std::sync::Arc;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use kc_model::{DomainName, EntityKind, Tenant, TenantId, TenantName};
use kc_storage::vocabulary::field;
use kc_storage::{Page, StorageError, StorageResult, SystemTransaction, TenantRepository};

use crate::atomic::transition;
use crate::state::{ensure, sorted_by};
use crate::store::{StoreState, Tenants};

#[derive(Debug)]
pub(crate) struct MemorySystemTransaction {
    base: Arc<Tenants>,
    base_version: u64,
    working: ArcSwap<Tenants>,
    store: Arc<ArcSwap<StoreState>>,
}

impl MemorySystemTransaction {
    pub(crate) fn new(
        tenants: Tenants,
        base_version: u64,
        store: Arc<ArcSwap<StoreState>>,
    ) -> Self {
        let base = Arc::new(tenants);
        Self {
            working: ArcSwap::new(Arc::clone(&base)),
            base,
            base_version,
            store,
        }
    }

    fn read<T>(&self, query: impl FnOnce(&Tenants) -> T) -> T {
        query(&self.working.load())
    }

    fn write<T>(&self, step: impl Fn(&Tenants) -> StorageResult<(Tenants, T)>) -> StorageResult<T> {
        transition(&self.working, |tenants| {
            step(tenants).map(|(next, output)| (Some(next), output))
        })
    }
}

fn check(tenants: &Tenants, tenant: &Tenant) -> StorageResult<()> {
    let others = || tenants.values().filter(|t| t.id != tenant.id);
    ensure(!others().any(|t| t.name == tenant.name), || {
        StorageError::duplicate(EntityKind::Tenant, field::NAME, &tenant.name)
    })?;
    tenant
        .domains
        .hosts()
        .find(|host| others().any(|t| t.domains.hosts().any(|taken| taken == *host)))
        .map_or(Ok(()), |host| {
            Err(StorageError::duplicate(
                EntityKind::Tenant,
                field::DOMAIN,
                host,
            ))
        })
}

fn created(tenants: &Tenants, tenant: Tenant) -> StorageResult<(Tenants, Tenant)> {
    ensure(!tenants.contains_key(&tenant.id), || {
        StorageError::duplicate(EntityKind::Tenant, field::ID, tenant.id)
    })?;
    check(tenants, &tenant)?;
    Ok((tenants.update(tenant.id, tenant.clone()), tenant))
}

fn updated(tenants: &Tenants, tenant: Tenant) -> StorageResult<(Tenants, Tenant)> {
    ensure(tenants.contains_key(&tenant.id), || {
        StorageError::not_found(EntityKind::Tenant, tenant.id)
    })?;
    check(tenants, &tenant)?;
    Ok((tenants.update(tenant.id, tenant.clone()), tenant))
}

#[async_trait]
impl TenantRepository for MemorySystemTransaction {
    async fn create(&self, tenant: Tenant) -> StorageResult<Tenant> {
        self.write(|tenants| created(tenants, tenant.clone()))
    }

    async fn get(&self, id: TenantId) -> StorageResult<Option<Tenant>> {
        Ok(self.read(|tenants| tenants.get(&id).cloned()))
    }

    async fn get_by_name(&self, name: &TenantName) -> StorageResult<Option<Tenant>> {
        Ok(self.read(|tenants| tenants.values().find(|t| &t.name == name).cloned()))
    }

    async fn get_by_domain(&self, domain: &DomainName) -> StorageResult<Option<Tenant>> {
        Ok(self.read(|tenants| {
            tenants
                .values()
                .find(|t| t.domains.hosts().any(|host| host == domain))
                .cloned()
        }))
    }

    async fn list(&self, page: Page) -> StorageResult<Vec<Tenant>> {
        Ok(self.read(|tenants| {
            page.apply(sorted_by(tenants.values(), |t| &t.name))
                .cloned()
                .collect()
        }))
    }

    async fn update(&self, tenant: Tenant) -> StorageResult<Tenant> {
        self.write(|tenants| updated(tenants, tenant.clone()))
    }

    async fn delete(&self, id: TenantId) -> StorageResult<bool> {
        transition(&self.working, |tenants| {
            Ok(tenants
                .contains_key(&id)
                .then(|| tenants.without(&id))
                .map_or((None, false), |next| (Some(next), true)))
        })
    }
}

#[async_trait]
impl SystemTransaction for MemorySystemTransaction {
    fn tenants(&self) -> &dyn TenantRepository {
        self
    }

    async fn commit(self: Box<Self>) -> StorageResult<()> {
        let tenants = self.working.load_full();
        if Arc::ptr_eq(&tenants, &self.base) {
            return Ok(());
        }
        transition(&self.store, |root| {
            root.with_tenants(self.base_version, &tenants)
                .map(|next| (Some(next), ()))
        })
    }

    async fn rollback(self: Box<Self>) -> StorageResult<()> {
        Ok(())
    }
}
