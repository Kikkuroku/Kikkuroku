//! A fresh database per test: a throw-away PostgreSQL container, or a new database on the
//! server given by `KC_TEST_DATABASE_URL` (a superuser URL). The store connects as `kc_app`, a
//! non-superuser schema owner, so row-level security is in force.

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use kc_crypto::{SealingKey, Zeroizing};
use kc_model::TenantContext;
use kc_storage::{
    KeyEncryptionKey, KeyEncryptionKeys, PoolStats, StorageError, StorageObserver, StorageResult,
    Store, SystemTransaction, TenantTransaction,
};
use kc_storage_postgres::PgStore;
use sqlx::postgres::PgPoolOptions;
use sqlx::{AssertSqlSafe, PgPool};
use testcontainers_modules::postgres::Postgres;
use testcontainers_modules::testcontainers::runners::AsyncRunner;
use testcontainers_modules::testcontainers::{ContainerAsync, ImageExt};
use url::Url;
use uuid::Uuid;

/// Connections of a test store's pool at most.
pub(crate) const MAX_CONNECTIONS: u32 = 5;
/// The PostgreSQL image's tag test servers run.
pub(crate) const POSTGRES_TAG: &str = "17-alpine";
/// Names a shared server tests create their databases on instead of starting containers.
pub(crate) const SHARED_SERVER: &str = "KC_TEST_DATABASE_URL";

pub(crate) struct TestStore {
    store: PgStore,
    container: Option<ContainerAsync<Postgres>>,
}

impl TestStore {
    pub(crate) fn pool(&self) -> &PgPool {
        self.store.pool()
    }

    /// The container serving the database; none on a shared server (`KC_TEST_DATABASE_URL`).
    pub(crate) fn container(&self) -> Option<&ContainerAsync<Postgres>> {
        self.container.as_ref()
    }

    pub(crate) fn pool_stats(&self) -> PoolStats {
        self.store.pool_stats()
    }

    pub(crate) fn observed(self, observer: Arc<dyn StorageObserver>) -> Self {
        Self {
            store: self.store.with_observer(observer),
            ..self
        }
    }

    /// The store, sealing secrets with data keys `keys` wrap.
    pub(crate) fn sealed(self, keys: KeyEncryptionKeys) -> Self {
        Self {
            store: self.store.with_encryption(keys),
            ..self
        }
    }
}

/// A key encryption key held in memory, as a key file's would be.
pub(crate) struct TestKey {
    id: String,
    key: SealingKey,
}

impl TestKey {
    pub(crate) fn generate(id: &str) -> Arc<Self> {
        Arc::new(Self {
            id: id.to_owned(),
            key: SealingKey::generate().expect("randomness").0,
        })
    }
}

impl fmt::Debug for TestKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestKey")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl KeyEncryptionKey for TestKey {
    fn id(&self) -> &str {
        &self.id
    }

    async fn wrap(&self, data_key: &[u8], context: &[u8]) -> StorageResult<Vec<u8>> {
        self.key
            .seal(data_key, context)
            .map_err(StorageError::encryption)
    }

    async fn unwrap(&self, wrapped: &[u8], context: &[u8]) -> StorageResult<Zeroizing<Vec<u8>>> {
        self.key
            .open(wrapped, context)
            .map_err(StorageError::encryption)
    }
}

/// A fresh store sealing secrets with a key encryption key of its own.
pub(crate) async fn fresh_sealed_store() -> TestStore {
    fresh_store()
        .await
        .sealed(KeyEncryptionKeys::new(TestKey::generate("test")))
}

impl fmt::Debug for TestStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestStore")
            .field("store", &self.store)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl Store for TestStore {
    async fn begin(&self, tenant: TenantContext) -> StorageResult<Box<dyn TenantTransaction>> {
        self.store.begin(tenant).await
    }

    async fn begin_system(&self) -> StorageResult<Box<dyn SystemTransaction>> {
        self.store.begin_system().await
    }
}

async fn server() -> (Url, Option<ContainerAsync<Postgres>>) {
    if let Ok(url) = std::env::var(SHARED_SERVER) {
        return (Url::parse(&url).expect("valid KC_TEST_DATABASE_URL"), None);
    }
    let container = Postgres::default()
        .with_tag(POSTGRES_TAG)
        .start()
        .await
        .expect("start PostgreSQL");
    let host = container.get_host().await.expect("container host");
    let port = container
        .get_host_port_ipv4(5432)
        .await
        .expect("container port");
    let url = Url::parse(&format!(
        "postgres://postgres:postgres@{host}:{port}/postgres"
    ))
    .expect("valid URL");
    (url, Some(container))
}

/// A fresh database owned by `kc_app`: its URL, and the container serving it when there is one.
pub(crate) async fn fresh_database() -> (String, Option<ContainerAsync<Postgres>>) {
    let (admin_url, container) = server().await;
    (database_on(&admin_url).await, container)
}

/// A fresh database owned by `kc_app` on the server `admin_url` leads to, as a superuser: the
/// URL `kc_app` connects with.
#[expect(
    clippy::disallowed_methods,
    reason = "role and database setup is DDL that sea-query cannot build"
)]
pub(crate) async fn database_on(admin_url: &Url) -> String {
    let admin = PgPool::connect(admin_url.as_str())
        .await
        .expect("connect as admin");
    sqlx::query("DO $$ BEGIN CREATE ROLE kc_app LOGIN PASSWORD 'kc_app'; EXCEPTION WHEN duplicate_object THEN NULL; END $$")
        .execute(&admin)
        .await
        .ok();
    let database = format!("kc_test_{}", Uuid::now_v7().simple());
    sqlx::query(AssertSqlSafe(format!(
        "CREATE DATABASE {database} OWNER kc_app"
    )))
    .execute(&admin)
    .await
    .expect("create database");
    admin.close().await;
    format!(
        "postgres://kc_app:kc_app@{}:{}/{database}",
        admin_url.host_str().expect("server host"),
        admin_url.port().unwrap_or(5432)
    )
}

pub(crate) async fn fresh_store() -> TestStore {
    let (app_url, container) = fresh_database().await;
    let pool = PgPoolOptions::new()
        .max_connections(MAX_CONNECTIONS)
        .connect(&app_url)
        .await
        .expect("connect as kc_app");
    let store = PgStore::new(pool);
    store.migrate().await.expect("migrate");
    TestStore { store, container }
}
