//! How much of the realms' component runtime each tenant may take.

use std::sync::Arc;

use async_trait::async_trait;
use kc_model::{ComponentShare, TenantId, TenantLimits};
use kc_storage::{StorageResult, Store};

/// Where the realms' runtime reads a tenant's share, as its limits stand.
#[async_trait]
pub trait TenantShares: Send + Sync {
    async fn share(&self, tenant: TenantId) -> ComponentShare;
}

/// The server's default limits, for every tenant alike.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultShares(pub TenantLimits);

#[async_trait]
impl TenantShares for DefaultShares {
    async fn share(&self, _: TenantId) -> ComponentShare {
        self.0.component_share()
    }
}

/// Each tenant's own limits over the server's defaults, read through the store, whose cache
/// keeps tenants and drops them on every instance when they change; a tenant that cannot be
/// read gets the defaults.
pub struct StoredShares {
    store: Arc<dyn Store>,
    defaults: TenantLimits,
}

impl StoredShares {
    pub fn new(store: Arc<dyn Store>, defaults: TenantLimits) -> Self {
        Self { store, defaults }
    }

    async fn own(&self, tenant: TenantId) -> StorageResult<Option<TenantLimits>> {
        let sys = self.store.begin_system().await?;
        let limits = sys.tenants().get(tenant).await?.map(|tenant| tenant.limits);
        sys.rollback().await?;
        Ok(limits)
    }
}

#[async_trait]
impl TenantShares for StoredShares {
    async fn share(&self, tenant: TenantId) -> ComponentShare {
        let own = self.own(tenant).await.unwrap_or_else(|error| {
            tracing::warn!(%tenant, %error, "a tenant's limits cannot be read; its components get the server's");
            None
        });
        own.unwrap_or_default()
            .over(self.defaults)
            .component_share()
    }
}

impl std::fmt::Debug for StoredShares {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredShares")
            .field("defaults", &self.defaults)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use kc_model::{Limit, Tenant, Timestamp};
    use kc_storage_memory::MemoryStore;

    use super::*;

    fn at(count: u64) -> Option<Limit<NonZeroU64>> {
        NonZeroU64::new(count).map(Limit::At)
    }

    #[tokio::test]
    async fn a_tenant_s_own_limits_go_over_the_server_s() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
        let defaults = TenantLimits {
            extension_concurrency: at(4),
            extension_cpu_millis: at(10),
            ..TenantLimits::default()
        };
        let tenant = Tenant {
            limits: TenantLimits {
                extension_concurrency: at(1),
                extension_cpu_millis: Some(Limit::Unlimited),
                ..TenantLimits::default()
            },
            ..Tenant::new(
                TenantId::generate(),
                "acme".parse().unwrap(),
                Timestamp::now(),
            )
        };
        let sys = store.begin_system().await.unwrap();
        sys.tenants().create(tenant.clone()).await.unwrap();
        sys.commit().await.unwrap();
        let shares = StoredShares::new(Arc::clone(&store), defaults);

        assert_eq!(
            shares.share(tenant.id).await,
            ComponentShare {
                concurrency: NonZeroU64::new(1),
                cpu_millis: None,
                memory_mib: None,
            }
        );
        assert_eq!(
            shares.share(TenantId::generate()).await,
            defaults.component_share(),
            "a tenant the store does not hold"
        );
        assert_eq!(
            DefaultShares(defaults).share(tenant.id).await,
            defaults.component_share()
        );
    }
}
