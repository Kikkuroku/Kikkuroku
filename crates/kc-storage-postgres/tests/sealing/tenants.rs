//! Data keys come and go with their tenant.

use kc_model::{Realm, RealmId, Secret, Tenant};
use kc_storage::{ErrorKind, Store};

use super::rows::data_keys;
use super::secrets::{IDENTIFIER_SECRET, at, parse};
use super::seed::seed;
use super::{kind, sealed_store};
use crate::row_level_security::bind_tenant;
use crate::support::{TestKey, fresh_store};

#[tokio::test]
async fn deleting_a_tenant_deletes_its_data_keys() {
    let base = fresh_store().await;
    let store = sealed_store(&base, &TestKey::generate("current"));
    let seeded = seed(&store, "acme").await;
    let mut conn = base.pool().begin().await.unwrap();
    bind_tenant(&mut conn, seeded.tenant).await;
    assert_eq!(data_keys(&mut conn).await, 1);
    conn.rollback().await.unwrap();

    let sys = store.begin_system().await.unwrap();
    assert!(sys.tenants().delete(seeded.tenant).await.unwrap());
    sys.commit().await.unwrap();
    let mut conn = base.pool().begin().await.unwrap();
    bind_tenant(&mut conn, seeded.tenant).await;
    assert_eq!(data_keys(&mut conn).await, 0);
    let tx = store.begin(seeded.realm.tenant()).await.unwrap();
    assert_eq!(kind(tx.realms().list().await), Some(ErrorKind::NotFound));
}

#[tokio::test]
async fn a_tenant_created_anew_seals_with_a_data_key_of_its_own() {
    let base = fresh_store().await;
    let key = TestKey::generate("current");
    let store = sealed_store(&base, &key);
    let seeded = seed(&store, "acme").await;
    let sys = store.begin_system().await.unwrap();
    assert!(sys.tenants().delete(seeded.tenant).await.unwrap());
    let tenant = sys
        .tenants()
        .create(Tenant::new(seeded.tenant, parse("acme"), at()))
        .await
        .unwrap();
    sys.commit().await.unwrap();

    let tx = store.begin(tenant.context()).await.unwrap();
    let realm = tx
        .realms()
        .create(Realm {
            identifier_secret: Some(Secret::new(IDENTIFIER_SECRET)),
            ..Realm::new(RealmId::generate(), tenant.context(), parse("main"))
        })
        .await
        .unwrap()
        .context();
    tx.commit().await.unwrap();
    let restarted = sealed_store(&base, &key);
    let tx = restarted.begin(tenant.context()).await.unwrap();
    assert_eq!(
        tx.realms()
            .get(realm)
            .await
            .unwrap()
            .unwrap()
            .identifier_secret,
        Some(Secret::new(IDENTIFIER_SECRET)),
        "sealed with the data key the tenant has now"
    );
}
