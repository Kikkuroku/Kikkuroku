use kc_model::{Realm, RealmId, SingleUseEntry, Tenant, TenantId, TimeDelta, Timestamp};
use kc_storage::Store;

use crate::support::fresh_store;

mod client_sessions;
mod outbox;
mod trees;

fn at() -> Timestamp {
    "2026-01-01T00:00:00Z"
        .parse::<Timestamp>()
        .expect("valid timestamp")
}

#[tokio::test]
async fn taking_an_entry_consumed_by_a_committed_transaction_is_a_conflict() {
    let store = fresh_store().await;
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
        .unwrap()
        .context();
    tx.single_use()
        .put_if_absent(
            SingleUseEntry::new(realm, "code", at() + TimeDelta::hours(1)),
            at(),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let first = store.begin(tenant.context()).await.unwrap();
    let second = store.begin(tenant.context()).await.unwrap();
    second.realms().list().await.unwrap();
    assert!(
        first
            .single_use()
            .take(realm, "code", at())
            .await
            .unwrap()
            .is_some()
    );
    first.commit().await.unwrap();
    let error = second
        .single_use()
        .take(realm, "code", at())
        .await
        .unwrap_err();
    assert!(error.is_retryable(), "unexpected error: {error}");
}
