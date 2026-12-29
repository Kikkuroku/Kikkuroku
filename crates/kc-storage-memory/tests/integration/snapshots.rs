use kc_model::{Client, ClientId, Realm, RealmContext, RealmId, Tenant, TenantId, Timestamp};
use kc_storage::{ErrorKind, Store};
use kc_storage_memory::MemoryStore;

async fn store_with_realm() -> (MemoryStore, Tenant, RealmContext) {
    let store = MemoryStore::new();
    let sys = store.begin_system().await.unwrap();
    let tenant = sys
        .tenants()
        .create(Tenant::new(
            TenantId::generate(),
            "acme".parse().unwrap(),
            Timestamp::UNIX_EPOCH,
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
    tx.commit().await.unwrap();
    (store, tenant, realm.context())
}

fn client(realm: RealmContext, client_id: &str) -> Client {
    Client::new(ClientId::generate(), realm, client_id.parse().unwrap())
}

#[tokio::test]
async fn transaction_of_a_deleted_tenant_cannot_commit() {
    let (store, tenant, realm) = store_with_realm().await;
    let orphan = store.begin(tenant.context()).await.unwrap();
    orphan.clients().create(client(realm, "app")).await.unwrap();

    let sys = store.begin_system().await.unwrap();
    assert!(sys.tenants().delete(tenant.id).await.unwrap());
    sys.commit().await.unwrap();

    let err = orphan.commit().await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Conflict);
    assert!(err.is_retryable());
}

#[tokio::test]
async fn transactions_without_changes_never_conflict() {
    let (store, tenant, realm) = store_with_realm().await;
    let reader = store.begin(tenant.context()).await.unwrap();
    assert!(
        reader
            .clients()
            .get_by_client_id(realm, &"app".parse().unwrap())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        !reader
            .clients()
            .delete(realm, ClientId::generate())
            .await
            .unwrap()
    );

    let writer = store.begin(tenant.context()).await.unwrap();
    writer.clients().create(client(realm, "app")).await.unwrap();
    writer.commit().await.unwrap();

    reader.commit().await.unwrap();
}

#[tokio::test]
async fn transactions_read_their_snapshot() {
    let (store, tenant, realm) = store_with_realm().await;
    let early = store.begin(tenant.context()).await.unwrap();

    let writer = store.begin(tenant.context()).await.unwrap();
    writer.clients().create(client(realm, "app")).await.unwrap();
    writer.commit().await.unwrap();

    assert!(
        early
            .clients()
            .get_by_client_id(realm, &"app".parse().unwrap())
            .await
            .unwrap()
            .is_none()
    );
    let late = store.begin(tenant.context()).await.unwrap();
    assert!(
        late.clients()
            .get_by_client_id(realm, &"app".parse().unwrap())
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn concurrent_system_transactions_conflict() {
    let store = MemoryStore::new();
    let first = store.begin_system().await.unwrap();
    let second = store.begin_system().await.unwrap();
    let tenant = |name: &str| {
        Tenant::new(
            TenantId::generate(),
            name.parse().unwrap(),
            Timestamp::UNIX_EPOCH,
        )
    };
    first.tenants().create(tenant("acme")).await.unwrap();
    second.tenants().create(tenant("globex")).await.unwrap();
    first.commit().await.unwrap();
    assert_eq!(
        second.commit().await.unwrap_err().kind(),
        ErrorKind::Conflict
    );
}
