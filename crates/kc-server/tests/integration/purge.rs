//! The purge job over several tenants.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use kc_model::{
    Realm, RealmId, SingleUseEntry, Tenant, TenantContext, TenantId, TimeDelta, Timestamp,
};
use kc_server::jobs::{self, Permit, PurgeRound};
use kc_storage::{StorageError, StorageResult, Store, SystemTransaction, TenantTransaction};
use kc_storage_memory::MemoryStore;

const EXPIRED_KEY: &str = "expired";
/// More expired entries than two batches of the purge hold.
const BACKLOG: u64 = 2_500;
/// The kinds of entries a tenant's purge goes through, each at least one transaction.
const KINDS: u64 = 7;

/// Holds for the first `asked` times it is asked.
struct HoldsFor {
    left: AtomicU64,
}

#[async_trait]
impl Permit for HoldsFor {
    async fn holds(&self) -> bool {
        let left = self.left.load(Ordering::Relaxed);
        self.left.store(left.saturating_sub(1), Ordering::Relaxed);
        left > 0
    }
}

/// `acme` with `BACKLOG` single-use entries that expired a minute ago.
async fn tenant_with_a_backlog(store: &MemoryStore) -> Tenant {
    let tenant = tenant_with_an_expired_entry(store, "acme").await;
    let now = Timestamp::now();
    let tx = store.begin(tenant.context()).await.unwrap();
    let realm = tx.realms().list().await.unwrap().remove(0);
    for n in 1..BACKLOG {
        tx.single_use()
            .put_if_absent(
                SingleUseEntry::new(
                    realm.context(),
                    format!("{EXPIRED_KEY}-{n}"),
                    now - TimeDelta::minutes(1),
                ),
                now - TimeDelta::hours(1),
            )
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    tenant
}

/// Counts the tenant transactions begun.
#[derive(Debug)]
struct Counting {
    inner: Arc<MemoryStore>,
    begun: AtomicU64,
}

#[async_trait]
impl Store for Counting {
    async fn begin(&self, tenant: TenantContext) -> StorageResult<Box<dyn TenantTransaction>> {
        self.begun.fetch_add(1, Ordering::Relaxed);
        self.inner.begin(tenant).await
    }

    async fn begin_system(&self) -> StorageResult<Box<dyn SystemTransaction>> {
        self.inner.begin_system().await
    }
}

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
    let now = Timestamp::now();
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
    let left = tx
        .single_use()
        .purge(Timestamp::now(), u64::MAX)
        .await
        .unwrap();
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
            failed_tenants: 1,
            stopped: false
        }
    );
    assert_eq!(
        expired_entries_left(&inner, &healthy).await,
        0,
        "the tenant after the failing one was purged"
    );
    assert_eq!(expired_entries_left(&inner, &failing).await, 1);
}

#[tokio::test]
async fn a_backlog_is_removed_in_batches_each_in_a_transaction_of_its_own() {
    let inner = Arc::new(MemoryStore::new());
    let tenant = tenant_with_a_backlog(&inner).await;
    let store = Counting {
        inner: Arc::clone(&inner),
        begun: AtomicU64::new(0),
    };

    let round = jobs::purge_all(&store).await.unwrap();

    assert_eq!(round.removed, BACKLOG);
    assert_eq!(
        store.begun.load(Ordering::Relaxed),
        KINDS + 2,
        "the single-use entries take three batches, every other kind one"
    );
    assert_eq!(expired_entries_left(&inner, &tenant).await, 0);
}

#[tokio::test]
async fn a_purge_whose_lease_is_lost_between_batches_leaves_the_rest_to_the_next_round() {
    let inner = Arc::new(MemoryStore::new());
    let tenant = tenant_with_a_backlog(&inner).await;
    let after_one_more_batch = HoldsFor {
        left: AtomicU64::new(1),
    };

    let round = jobs::purge_while(inner.as_ref(), &after_one_more_batch)
        .await
        .unwrap();

    assert!(round.stopped);
    assert_eq!(round.removed, 2_000, "two batches, then the lease was gone");
    let next = jobs::purge_all(inner.as_ref()).await.unwrap();
    assert_eq!((next.removed, next.stopped), (BACKLOG - 2_000, false));
    assert_eq!(expired_entries_left(&inner, &tenant).await, 0);
}
