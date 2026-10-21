//! Two cached instances over one database, kept in step through `LISTEN/NOTIFY`.

use std::future::{self, Future};
use std::sync::Arc;
use std::time::Duration;

use chrono::{TimeZone, Utc};
use futures::stream::{self, StreamExt};
use kc_cache::{CacheConfig, CachedStore};
use kc_model::{Realm, RealmContext, RealmId, Tenant, TenantId, Timestamp};
use kc_storage::Store;
use kc_storage_postgres::vocabulary::channel;
use kc_storage_postgres::{PgInvalidationBus, PgStore};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

use crate::support::fresh_store;

const ATTEMPTS: u32 = 100;
const PAUSE: Duration = Duration::from_millis(100);
const INSTANCE_CONNECTIONS: u32 = 3;
const LISTENERS: &str = "SELECT count(*) FROM pg_stat_activity \
     WHERE datname = current_database() AND query LIKE 'LISTEN%'";
const TERMINATE_LISTENERS: &str = "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
     WHERE datname = current_database() AND query LIKE 'LISTEN%'";
const NOTIFY: &str = "SELECT pg_notify($1, $2)";
const UNREADABLE: &str = "{\"scope\":\"user\"}";
const RENAMED: &str = "Main";

fn at() -> Timestamp {
    Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0)
        .single()
        .expect("valid timestamp")
}

/// An instance with its own pool on the test database, applying invalidations in the
/// background.
async fn instance(database: &PgPool) -> CachedStore<PgStore> {
    let pool = PgPoolOptions::new()
        .max_connections(INSTANCE_CONNECTIONS)
        .connect_with(PgPool::connect_options(database).as_ref().clone())
        .await
        .expect("connect an instance");
    let store = CachedStore::with_bus(
        PgStore::new(pool.clone()),
        CacheConfig {
            time_to_live: None,
            ..CacheConfig::default()
        },
        Arc::new(PgInvalidationBus::new(pool)),
    );
    tokio::spawn(store.apply_invalidations());
    store
}

/// Whether `probe` yields `expected` within [`ATTEMPTS`] tries [`PAUSE`] apart.
async fn eventually<T: PartialEq, F: Future<Output = T>>(
    expected: &T,
    probe: impl Fn() -> F,
) -> bool {
    stream::iter(0..ATTEMPTS)
        .then(|_| async {
            tokio::time::sleep(PAUSE).await;
            probe().await
        })
        .any(|seen| future::ready(seen == *expected))
        .await
}

async fn listeners(pool: &PgPool) -> i64 {
    sqlx::query_scalar(LISTENERS)
        .fetch_one(pool)
        .await
        .expect("count listeners")
}

async fn seed(store: &dyn Store) -> RealmContext {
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
    tx.commit().await.unwrap();
    realm.context()
}

async fn display_name(store: &dyn Store, realm: RealmContext) -> Option<String> {
    let tx = store.begin(realm.tenant()).await.unwrap();
    tx.realms()
        .get(realm)
        .await
        .unwrap()
        .and_then(|r| r.display_name)
}

async fn rename(store: &dyn Store, realm: RealmContext, name: &str) {
    let tx = store.begin(realm.tenant()).await.unwrap();
    let current = tx.realms().get(realm).await.unwrap().unwrap();
    tx.realms()
        .update(current.with_display_name(name))
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

async fn served_from_cache(store: &CachedStore<PgStore>, realm: RealmContext) -> bool {
    let hits = store.stats().hits;
    display_name(store, realm).await;
    store.stats().hits > hits
}

#[tokio::test]
async fn writes_through_one_instance_become_visible_through_the_other() {
    let database = fresh_store().await;
    let first = instance(database.pool()).await;
    let second = instance(database.pool()).await;
    assert!(eventually(&2, || listeners(database.pool())).await);
    let realm = seed(&first).await;
    assert!(eventually(&true, || served_from_cache(&second, realm)).await);

    rename(&first, realm, RENAMED).await;
    assert!(eventually(&Some(RENAMED.to_owned()), || display_name(&second, realm)).await);
}

#[tokio::test]
async fn a_reconnect_flushes_what_was_missed_meanwhile() {
    let database = fresh_store().await;
    let cached = instance(database.pool()).await;
    assert!(eventually(&1, || listeners(database.pool())).await);
    let realm = seed(&database).await;
    assert!(eventually(&true, || served_from_cache(&cached, realm)).await);

    rename(&database, realm, RENAMED).await;
    assert_eq!(display_name(&cached, realm).await, None);
    sqlx::query(TERMINATE_LISTENERS)
        .execute(database.pool())
        .await
        .expect("terminate the listener");
    assert!(eventually(&Some(RENAMED.to_owned()), || display_name(&cached, realm)).await);
    assert!(eventually(&1, || listeners(database.pool())).await);
}

#[tokio::test]
async fn unreadable_notifications_flush_the_cache() {
    let database = fresh_store().await;
    let cached = instance(database.pool()).await;
    assert!(eventually(&1, || listeners(database.pool())).await);
    let realm = seed(&database).await;
    assert!(eventually(&true, || served_from_cache(&cached, realm)).await);

    rename(&database, realm, RENAMED).await;
    assert_eq!(display_name(&cached, realm).await, None);
    sqlx::query(NOTIFY)
        .bind(channel::CACHE_INVALIDATION)
        .bind(UNREADABLE)
        .execute(database.pool())
        .await
        .expect("notify");
    assert!(eventually(&Some(RENAMED.to_owned()), || display_name(&cached, realm)).await);
}
