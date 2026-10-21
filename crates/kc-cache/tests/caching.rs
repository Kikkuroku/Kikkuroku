use chrono::{TimeZone, Utc};
use kc_cache::{CacheConfig, CachedStore};
use kc_model::{Client, ClientId, Realm, RealmContext, RealmId, Tenant, TenantId, Timestamp};
use kc_storage::Store;
use kc_storage_memory::MemoryStore;

fn at() -> Timestamp {
    Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0)
        .single()
        .expect("valid timestamp")
}

async fn setup() -> (CachedStore<MemoryStore>, RealmContext) {
    let store = CachedStore::new(MemoryStore::new(), CacheConfig::default());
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

async fn display_name(store: &CachedStore<MemoryStore>, realm: RealmContext) -> Option<String> {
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
