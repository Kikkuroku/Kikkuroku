use std::sync::Arc;

use async_trait::async_trait;
use chrono::{TimeZone, Utc};
use kc_cache::{CacheConfig, CachedStore};
use kc_model::{
    Client, ClientId, Realm, RealmContext, RealmId, Tenant, TenantContext, TenantId, Timestamp,
};
use kc_storage::{StorageResult, Store, SystemTransaction, TenantTransaction};
use kc_storage_memory::MemoryStore;
use tokio::sync::{Mutex, oneshot};

fn at() -> Timestamp {
    Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0)
        .single()
        .expect("valid timestamp")
}

async fn setup() -> (CachedStore<MemoryStore>, RealmContext) {
    setup_over(MemoryStore::new()).await
}

async fn setup_over<S: Store>(inner: S) -> (CachedStore<S>, RealmContext) {
    let store = CachedStore::new(inner, CacheConfig::default());
    let sys = store.begin_system().await.unwrap();
    let tenant = sys
        .tenants()
        .create(Tenant::new(
            TenantId::generate(),
            "acme".parse().unwrap(),
            at(),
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
    tx.clients()
        .create(Client::new(
            ClientId::generate(),
            realm.context(),
            "app".parse().unwrap(),
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    (store, realm.context())
}

async fn display_name<S: Store>(store: &CachedStore<S>, realm: RealmContext) -> Option<String> {
    let tx = store.begin(realm.tenant()).await.unwrap();
    tx.realms()
        .get(realm)
        .await
        .unwrap()
        .and_then(|r| r.display_name)
}

#[tokio::test]
async fn repeated_reads_are_served_from_the_cache() {
    let (store, realm) = setup().await;
    let client_id = "app".parse().unwrap();
    let read = || async {
        let tx = store.begin(realm.tenant()).await.unwrap();
        tx.clients()
            .get_by_client_id(realm, &client_id)
            .await
            .unwrap()
    };
    let first = read().await;
    let hits = store.stats().hits;
    assert_eq!(read().await, first);
    assert_eq!(store.stats().hits, hits + 1);
}

#[tokio::test]
async fn commits_invalidate_and_own_writes_are_visible() {
    let (store, realm) = setup().await;
    assert_eq!(display_name(&store, realm).await, None);

    let writer = store.begin(realm.tenant()).await.unwrap();
    let current = writer.realms().get(realm).await.unwrap().unwrap();
    writer
        .realms()
        .update(current.with_display_name("Main"))
        .await
        .unwrap();
    let own = writer
        .realms()
        .get(realm)
        .await
        .unwrap()
        .and_then(|r| r.display_name);
    assert_eq!(own.as_deref(), Some("Main"));
    assert_eq!(display_name(&store, realm).await, None);
    writer.commit().await.unwrap();

    assert_eq!(display_name(&store, realm).await.as_deref(), Some("Main"));
}

#[tokio::test]
async fn rolled_back_writes_leave_the_cache_untouched() {
    let (store, realm) = setup().await;
    let writer = store.begin(realm.tenant()).await.unwrap();
    let current = writer.realms().get(realm).await.unwrap().unwrap();
    writer
        .realms()
        .update(current.with_display_name("Draft"))
        .await
        .unwrap();
    writer.rollback().await.unwrap();
    assert_eq!(display_name(&store, realm).await, None);
}

#[tokio::test]
async fn transactions_older_than_a_commit_do_not_populate_the_cache() {
    let (store, realm) = setup().await;
    let old = store.begin(realm.tenant()).await.unwrap();
    let writer = store.begin(realm.tenant()).await.unwrap();
    let current = writer.realms().get(realm).await.unwrap().unwrap();
    writer
        .realms()
        .update(current.with_display_name("New"))
        .await
        .unwrap();
    writer.commit().await.unwrap();

    let seen_by_old = old
        .realms()
        .get(realm)
        .await
        .unwrap()
        .and_then(|r| r.display_name);
    assert_eq!(seen_by_old, None);
    assert_eq!(display_name(&store, realm).await.as_deref(), Some("New"));
}

async fn rename<S: Store>(store: &CachedStore<S>, realm: RealmContext, name: &str) {
    let writer = store.begin(realm.tenant()).await.unwrap();
    let current = writer.realms().get(realm).await.unwrap().unwrap();
    writer
        .realms()
        .update(current.with_display_name(name))
        .await
        .unwrap();
    writer.commit().await.unwrap();
}

/// Holds the next `begin` after the storage snapshot was taken.
#[derive(Debug)]
struct Gate {
    entered: oneshot::Sender<()>,
    resume: oneshot::Receiver<()>,
}

#[derive(Debug, Clone, Default)]
struct PausingStore {
    inner: MemoryStore,
    gate: Arc<Mutex<Option<Gate>>>,
}

impl PausingStore {
    /// Pauses the next `begin`; returns a receiver signalled once it paused and a sender that
    /// resumes it.
    async fn pause_next_begin(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (entered, has_entered) = oneshot::channel();
        let (resume, resumed) = oneshot::channel();
        self.gate.lock().await.replace(Gate {
            entered,
            resume: resumed,
        });
        (has_entered, resume)
    }
}

#[async_trait]
impl Store for PausingStore {
    async fn begin(&self, tenant: TenantContext) -> StorageResult<Box<dyn TenantTransaction>> {
        let tx = self.inner.begin(tenant).await?;
        let gate = self.gate.lock().await.take();
        if let Some(gate) = gate {
            gate.entered.send(()).unwrap();
            gate.resume.await.unwrap();
        }
        Ok(tx)
    }

    async fn begin_system(&self) -> StorageResult<Box<dyn SystemTransaction>> {
        self.inner.begin_system().await
    }
}

#[tokio::test]
async fn snapshots_taken_before_a_commit_do_not_populate_the_cache() {
    let pausing = PausingStore::default();
    let (store, realm) = setup_over(pausing.clone()).await;
    let (has_entered, resume) = pausing.pause_next_begin().await;
    let old = tokio::spawn({
        let store = store.clone();
        async move { store.begin(realm.tenant()).await.unwrap() }
    });
    has_entered.await.unwrap();
    rename(&store, realm, "New").await;
    resume.send(()).unwrap();

    let old = old.await.unwrap();
    let seen_by_old = old
        .realms()
        .get(realm)
        .await
        .unwrap()
        .and_then(|r| r.display_name);
    assert_eq!(seen_by_old, None);
    assert_eq!(display_name(&store, realm).await.as_deref(), Some("New"));
}

#[tokio::test]
async fn deleting_a_tenant_invalidates_its_entries() {
    let (store, realm) = setup().await;
    assert!(display_name(&store, realm).await.is_none());
    let sys = store.begin_system().await.unwrap();
    assert!(
        sys.tenants()
            .get(realm.tenant_id())
            .await
            .unwrap()
            .is_some()
    );
    assert!(sys.tenants().delete(realm.tenant_id()).await.unwrap());
    sys.commit().await.unwrap();

    let sys = store.begin_system().await.unwrap();
    assert!(
        sys.tenants()
            .get(realm.tenant_id())
            .await
            .unwrap()
            .is_none()
    );
    assert!(store.begin(realm.tenant()).await.is_err());
}
