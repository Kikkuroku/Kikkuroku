//! The purge job over several tenants.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{TimeDelta, Utc};
use kc_model::{Realm, RealmId, SingleUseEntry, Tenant, TenantContext, TenantId};
use kc_server::jobs::{self, PurgeRound};
use kc_storage::{StorageError, StorageResult, Store, SystemTransaction, TenantTransaction};
use kc_storage_memory::MemoryStore;

const EXPIRED_KEY: &str = "expired";

/// A store that cannot begin transactions of one tenant.
#[derive(Debug)]
struct DownFor {
    inner: Arc<MemoryStore>,
    tenant: TenantId,
}

#[async_trait]
impl Store for DownFor {
    async fn begin(&self, tenant: TenantContext) -> StorageResult<Box<dyn TenantTransaction>> {
        if tenant.tenant_id() == self.tenant {
            Err(StorageError::unavailable(std::io::Error::other(
                "the tenant's statements time out",
            )))
        } else {
            self.inner.begin(tenant).await
        }
    }

    async fn begin_system(&self) -> StorageResult<Box<dyn SystemTransaction>> {
        self.inner.begin_system().await
    }
}

/// A tenant called `name` whose realm holds a single-use entry that expired a minute ago.
async fn tenant_with_an_expired_entry(store: &MemoryStore, name: &str) -> Tenant {
    let now = Utc::now();
    let sys = store.begin_system().await.unwrap();
    let tenant = sys
        .tenants()
        .create(Tenant::new(
            TenantId::generate(),
            name.parse().unwrap(),
            now,
        ))
        .await
        .unwrap();
    sys.commit().await.unwrap();
    let tx = store.begin(tenant.context()).await.unwrap();
    let realm = tx
        .realms()
        .create(Realm::new(
            RealmId::generate(),
            tenant.context(),
            "main".parse().unwrap(),
        ))
        .await
        .unwrap();
    let long_ago = now - TimeDelta::hours(1);
    assert!(
        tx.single_use()
            .put_if_absent(
                SingleUseEntry::new(realm.context(), EXPIRED_KEY, now - TimeDelta::minutes(1)),
                long_ago,
            )
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();
    tenant
}

async fn expired_entries_left(store: &MemoryStore, tenant: &Tenant) -> u64 {
    let tx = store.begin(tenant.context()).await.unwrap();
    let left = tx.single_use().purge(Utc::now()).await.unwrap();
    tx.rollback().await.unwrap();
    left
}

#[tokio::test]
async fn a_tenant_whose_purge_fails_holds_up_no_other_tenants_purge() {
    let inner = Arc::new(MemoryStore::new());
    let failing = tenant_with_an_expired_entry(&inner, "aaa").await;
    let healthy = tenant_with_an_expired_entry(&inner, "bbb").await;
    let store = DownFor {
        inner: Arc::clone(&inner),
        tenant: failing.id,
    };

    let round = jobs::purge_all(&store).await.unwrap();

    assert_eq!(
        round,
        PurgeRound {
            removed: 1,
            failed_tenants: 1
        }
    );
    assert_eq!(
        expired_entries_left(&inner, &healthy).await,
        0,
        "the tenant after the failing one was purged"
    );
    assert_eq!(expired_entries_left(&inner, &failing).await, 1);
}
