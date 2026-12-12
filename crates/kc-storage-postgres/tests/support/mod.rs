//! A fresh database per test, on the PostgreSQL server the test process shares, or on the server
//! given by `KC_TEST_DATABASE_URL` (a superuser URL); tests that stop or pause their server get
//! one of their own. The store connects as `kc_app`, a non-superuser schema owner, so row-level
//! security is in force; a served store as `kc_server`, which only reads and writes the rows of
//! a schema `kc_migrator` owns. Every container the tests start is labelled `kikkuroku.tests`.

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use kc_crypto::{SealingKey, Zeroizing};
use kc_model::TenantContext;
use kc_storage::{
    KeyEncryptionKey, KeyEncryptionKeys, PoolStats, StorageError, StorageObserver, StorageResult,
    Store, SystemTransaction, TenantTransaction,
};
use kc_storage_postgres::{PgStore, UnsealedSecrets};
use sqlx::postgres::PgPoolOptions;
use sqlx::{AssertSqlSafe, PgPool};
use testcontainers_modules::postgres::Postgres;
use testcontainers_modules::testcontainers::runners::AsyncRunner;
use testcontainers_modules::testcontainers::{ContainerAsync, ImageExt};
use tokio::sync::OnceCell;
use url::Url;
use uuid::Uuid;

/// Connections of a test store's pool at most.
pub(crate) const MAX_CONNECTIONS: u32 = 5;
/// The PostgreSQL image's tag test servers run.
pub(crate) const POSTGRES_TAG: &str = "17-alpine";
/// Names a shared server tests create their databases on instead of starting containers.
pub(crate) const SHARED_SERVER: &str = "KC_TEST_DATABASE_URL";
/// The label of every container the tests start; `docker ps --filter label=kikkuroku.tests`
/// finds what a killed test process left.
pub(crate) const LABEL: &str = "kikkuroku.tests";
pub(crate) const LABEL_VALUE: &str = "kc-storage-postgres";
/// How long the shared server lives, far longer than the tests take.
const SHARED_LIFETIME_SECS: u32 = 1_200;
/// Connections the shared server takes: the pools of every test running at once.
const SHARED_CONNECTIONS: u32 = 500;
/// The schema's owner in the usual setup: it migrates and serves.
const APP_ROLE: &str = "kc_app";
/// The schema's owner when another role serves: it only migrates.
const MIGRATOR_ROLE: &str = "kc_migrator";
/// The role a served store connects as: it reads and writes rows, nothing more.
const SERVER_ROLE: &str = "kc_server";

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
            store: self.store.with_encryption(keys, UnsealedSecrets::Refused),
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

/// The server the test process shares. Statics are never dropped, so the container stops itself
/// after [`SHARED_LIFETIME_SECS`] and Docker removes it.
struct SharedServer {
    url: Url,
    _container: ContainerAsync<Postgres>,
}

static SHARED: OnceCell<SharedServer> = OnceCell::const_new();

/// The superuser URL of the server tests share.
async fn shared_server() -> Url {
    if let Ok(url) = std::env::var(SHARED_SERVER) {
        return Url::parse(&url).unwrap();
    }
    let shared = SHARED
        .get_or_init(|| async {
            let lifetime = format!(
                "(sleep {SHARED_LIFETIME_SECS}; kill -INT 1) & \
                 exec docker-entrypoint.sh postgres -c fsync=off \
                 -c max_connections={SHARED_CONNECTIONS}"
            );
            let container = Postgres::default()
                .with_tag(POSTGRES_TAG)
                .with_label(LABEL, LABEL_VALUE)
                .with_cmd(["sh", "-c", &lifetime])
                .with_host_config_modifier(|config| config.auto_remove = Some(true))
                .start()
                .await
                .unwrap();
            SharedServer {
                url: admin_url_of(&container).await,
                _container: container,
            }
        })
        .await;
    shared.url.clone()
}

/// A server of the caller's own, removed when the container is dropped.
pub(crate) async fn own_server() -> (Url, ContainerAsync<Postgres>) {
    let container = Postgres::default()
        .with_tag(POSTGRES_TAG)
        .with_label(LABEL, LABEL_VALUE)
        .start()
        .await
        .unwrap();
    (admin_url_of(&container).await, container)
}

pub(crate) async fn admin_url_of(container: &ContainerAsync<Postgres>) -> Url {
    let host = container.get_host().await.unwrap();
    let port = container.get_host_port_ipv4(5432).await.unwrap();
    Url::parse(&format!(
        "postgres://postgres:postgres@{host}:{port}/postgres"
    ))
    .unwrap()
}

/// A fresh database owned by `kc_app` on the shared server: the URL `kc_app` connects with.
pub(crate) async fn fresh_database() -> String {
    database_on(&shared_server().await).await
}

/// A fresh database owned by `kc_app` on the server `admin_url` leads to, as a superuser: the
/// URL `kc_app` connects with.
pub(crate) async fn database_on(admin_url: &Url) -> String {
    let database = database_owned_by(admin_url, APP_ROLE).await;
    role_url(admin_url, APP_ROLE, &database)
}

/// A fresh database on the server `admin_url` leads to, as a superuser, owned by `owner`: its
/// name. Roles are created as needed, their passwords their names.
#[expect(
    clippy::disallowed_methods,
    reason = "role and database setup is DDL that sea-query cannot build"
)]
pub(crate) async fn database_owned_by(admin_url: &Url, owner: &str) -> String {
    let admin = PgPool::connect(admin_url.as_str())
        .await
        .expect("connect as admin");
    for role in [owner, SERVER_ROLE] {
        sqlx::query(AssertSqlSafe(format!(
            "DO $$ BEGIN CREATE ROLE {role} LOGIN PASSWORD '{role}'; \
             EXCEPTION WHEN duplicate_object THEN NULL; END $$"
        )))
        .execute(&admin)
        .await
        .ok();
    }
    let database = format!("kc_test_{}", Uuid::now_v7().simple());
    sqlx::query(AssertSqlSafe(format!(
        "CREATE DATABASE {database} OWNER {owner}"
    )))
    .execute(&admin)
    .await
    .expect("create database");
    admin.close().await;
    database
}

fn role_url(admin_url: &Url, role: &str, database: &str) -> String {
    format!(
        "postgres://{role}:{role}@{}:{}/{database}",
        admin_url.host_str().expect("server host"),
        admin_url.port().unwrap_or(5432)
    )
}

pub(crate) async fn fresh_store() -> TestStore {
    store_at(&fresh_database().await, None).await
}

/// A fresh store in least privilege: `kc_migrator` owns and migrated the schema, and the store
/// connects as `kc_server`, which its default privileges let read and write rows.
#[expect(
    clippy::disallowed_methods,
    reason = "default privileges are DDL that sea-query cannot build"
)]
pub(crate) async fn served_store() -> TestStore {
    let admin_url = shared_server().await;
    let database = database_owned_by(&admin_url, MIGRATOR_ROLE).await;
    let owner = PgPool::connect(&role_url(&admin_url, MIGRATOR_ROLE, &database))
        .await
        .expect("connect as the owner");
    for grant in [
        format!(
            "ALTER DEFAULT PRIVILEGES GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {SERVER_ROLE}"
        ),
        format!("ALTER DEFAULT PRIVILEGES GRANT USAGE, SELECT ON SEQUENCES TO {SERVER_ROLE}"),
    ] {
        sqlx::query(AssertSqlSafe(grant))
            .execute(&owner)
            .await
            .expect("default privileges");
    }
    PgStore::new(owner.clone()).migrate().await.unwrap();
    owner.close().await;
    let pool = PgPoolOptions::new()
        .max_connections(MAX_CONNECTIONS)
        .connect(&role_url(&admin_url, SERVER_ROLE, &database))
        .await
        .unwrap();
    TestStore {
        store: PgStore::new(pool),
        container: None,
    }
}

/// A fresh store on a server of its own, for tests that stop or pause it.
pub(crate) async fn isolated_store() -> TestStore {
    let (admin_url, container) = own_server().await;
    store_at(&database_on(&admin_url).await, Some(container)).await
}

async fn store_at(app_url: &str, container: Option<ContainerAsync<Postgres>>) -> TestStore {
    let pool = PgPoolOptions::new()
        .max_connections(MAX_CONNECTIONS)
        .connect(app_url)
        .await
        .unwrap();
    let store = PgStore::new(pool);
    store.migrate().await.unwrap();
    TestStore { store, container }
}
