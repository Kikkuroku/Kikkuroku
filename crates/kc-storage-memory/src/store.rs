use std::sync::Arc;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use imbl::OrdMap;
use kc_model::{
    EntityKind, InstanceId, InstanceReport, JobLease, JobName, Tenant, TenantContext, TenantId,
};
use kc_storage::{StorageError, StorageResult, Store, SystemTransaction, TenantTransaction};

use crate::state::{TenantState, ensure};
use crate::system::MemorySystemTransaction;
use crate::transaction::MemoryTenantTransaction;

/// In-memory [`Store`] with snapshot isolation; the first of two conflicting committers wins.
/// Clones share the same data.
#[derive(Debug, Clone, Default)]
pub struct MemoryStore {
    root: Arc<ArcSwap<StoreState>>,
}

impl MemoryStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct StoreState {
    system_version: u64,
    tenants: OrdMap<TenantId, TenantEntry>,
    /// Versioned apart from the tenants: taking a lease does not conflict with tenant changes.
    leases_version: u64,
    leases: Leases,
    /// Versioned apart too: an instance's report conflicts with nothing else.
    reports_version: u64,
    reports: Reports,
}

#[derive(Debug, Clone)]
struct TenantEntry {
    tenant: Tenant,
    data: Arc<TenantState>,
    version: u64,
}

pub(crate) type Tenants = OrdMap<TenantId, Tenant>;
pub(crate) type Leases = OrdMap<JobName, JobLease>;
pub(crate) type Reports = OrdMap<InstanceId, InstanceReport>;

impl StoreState {
    /// The state after publishing `data` as the new state of `tenant`; `Conflict` if the
    /// tenant changed or disappeared since `base_version` was read.
    pub(crate) fn published(
        &self,
        tenant: TenantId,
        base_version: u64,
        data: Arc<TenantState>,
    ) -> StorageResult<Self> {
        let entry = self
            .tenants
            .get(&tenant)
            .ok_or_else(|| StorageError::conflict(format!("tenant {tenant} was deleted")))?;
        ensure(entry.version == base_version, || {
            StorageError::conflict(format!(
                "tenant {tenant} was modified by a concurrent transaction"
            ))
        })?;
        let entry = TenantEntry {
            data,
            version: entry.version.saturating_add(1),
            ..entry.clone()
        };
        Ok(Self {
            tenants: self.tenants.update(tenant, entry),
            ..self.clone()
        })
    }

    /// The state with `tenants` as the new tenant set; `Conflict` if another system
    /// transaction committed since `base_version`.
    pub(crate) fn with_tenants(&self, base_version: u64, tenants: &Tenants) -> StorageResult<Self> {
        ensure(self.system_version == base_version, || {
            StorageError::conflict("tenants were modified by a concurrent transaction")
        })?;
        let entries = tenants
            .iter()
            .map(|(id, tenant)| {
                let entry = self.tenants.get(id).map_or_else(
                    || TenantEntry {
                        tenant: tenant.clone(),
                        data: Arc::default(),
                        version: 0,
                    },
                    |entry| TenantEntry {
                        tenant: tenant.clone(),
                        ..entry.clone()
                    },
                );
                (*id, entry)
            })
            .collect();
        Ok(Self {
            system_version: base_version.saturating_add(1),
            tenants: entries,
            ..self.clone()
        })
    }

    /// The state with `leases` as the new leases; `Conflict` if another system transaction
    /// changed leases since `base_version`.
    pub(crate) fn with_leases(&self, base_version: u64, leases: &Leases) -> StorageResult<Self> {
        ensure(self.leases_version == base_version, || {
            StorageError::conflict("job leases were taken by a concurrent transaction")
        })?;
        Ok(Self {
            leases_version: base_version.saturating_add(1),
            leases: leases.clone(),
            ..self.clone()
        })
    }

    /// The state with `reports` as the new instance reports; `Conflict` if another system
    /// transaction changed them since `base_version`.
    pub(crate) fn with_reports(&self, base_version: u64, reports: &Reports) -> StorageResult<Self> {
        ensure(self.reports_version == base_version, || {
            StorageError::conflict("instance reports changed in a concurrent transaction")
        })?;
        Ok(Self {
            reports_version: base_version.saturating_add(1),
            reports: reports.clone(),
            ..self.clone()
        })
    }

    fn tenants(&self) -> Tenants {
        self.tenants
            .iter()
            .map(|(id, entry)| (*id, entry.tenant.clone()))
            .collect()
    }
}

#[async_trait]
impl Store for MemoryStore {
    async fn begin(&self, tenant: TenantContext) -> StorageResult<Box<dyn TenantTransaction>> {
        let root = self.root.load_full();
        let entry = root
            .tenants
            .get(&tenant.tenant_id())
            .ok_or_else(|| StorageError::not_found(EntityKind::Tenant, tenant.tenant_id()))?;
        Ok(Box::new(MemoryTenantTransaction::new(
            tenant,
            Arc::clone(&entry.data),
            entry.version,
            Arc::clone(&self.root),
        )))
    }

    async fn begin_system(&self) -> StorageResult<Box<dyn SystemTransaction>> {
        let root = self.root.load_full();
        Ok(Box::new(MemorySystemTransaction::new(
            (root.tenants(), root.system_version),
            (root.leases.clone(), root.leases_version),
            (root.reports.clone(), root.reports_version),
            Arc::clone(&self.root),
        )))
    }
}
