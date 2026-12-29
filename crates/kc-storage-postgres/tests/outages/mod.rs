//! The database dropping connections or failing over to a server that refuses writes: the work
//! in progress fails as `Unavailable`, which is retryable, and the store recovers by itself.

mod standby;

use kc_model::{Tenant, TenantId, Timestamp};
use kc_storage::{ErrorKind, StorageError, Store};
use sea_query::{Expr, ExprTrait, Func, Iden, PostgresQueryBuilder, Query};
use sea_query_sqlx::SqlxBinder;
use std::time::{Duration, Instant};

use kc_storage_postgres::{PgStore, PoolSettings};
use sqlx::{AssertSqlSafe, PgPool};

use crate::support::{database_on, fresh_database, fresh_store, own_server};

#[derive(Iden)]
enum PgStatActivity {
    Table,
    Pid,
    Datname,
}

#[derive(Iden)]
enum Function {
    CurrentDatabase,
    CurrentSetting,
    PgBackendPid,
    PgTerminateBackend,
}

/// Ends every other connection to the test database, as a restart or failover of the server
/// would.
async fn terminate_connections(pool: &PgPool) {
    let (sql, values) = Query::select()
        .expr(Func::cust(Function::PgTerminateBackend).arg(Expr::col(PgStatActivity::Pid)))
        .from(PgStatActivity::Table)
        .and_where(Expr::col(PgStatActivity::Datname).eq(Func::cust(Function::CurrentDatabase)))
        .and_where(Expr::col(PgStatActivity::Pid).ne(Func::cust(Function::PgBackendPid)))
        .build_sqlx(PostgresQueryBuilder);
    sqlx::query_with(AssertSqlSafe(sql), values)
        .execute(pool)
        .await
        .expect("terminate connections");
}

/// New connections to the test database accept only reads (`on`) or everything again.
#[expect(
    clippy::disallowed_methods,
    reason = "ALTER DATABASE is DDL that sea-query cannot build"
)]
async fn read_only(pool: &PgPool, on: bool) {
    let database: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(pool)
        .await
        .expect("database name");
    let setting = if on {
        "SET default_transaction_read_only = on"
    } else {
        "RESET default_transaction_read_only"
    };
    let mut conn = pool.acquire().await.expect("connection");
    sqlx::query("SET default_transaction_read_only = off")
        .execute(&mut *conn)
        .await
        .expect("writable session");
    sqlx::query(AssertSqlSafe(format!(
        "ALTER DATABASE {database} {setting}"
    )))
    .execute(&mut *conn)
    .await
    .expect("alter database");
}

async fn create_tenant(store: &dyn Store, name: &str) -> Result<Tenant, StorageError> {
    let sys = store.begin_system().await?;
    let tenant = sys
        .tenants()
        .create(Tenant::new(
            TenantId::generate(),
            name.parse().unwrap(),
            Timestamp::now(),
        ))
        .await?;
    sys.commit().await?;
    Ok(tenant)
}

fn assert_unavailable(error: &StorageError) {
    assert_eq!(error.kind(), ErrorKind::Unavailable, "{error}");
    assert!(error.is_retryable());
}

#[tokio::test]
async fn a_dropped_connection_fails_its_transaction_and_the_next_one_works() {
    let store = fresh_store().await;
    let tenant = create_tenant(&store, "acme").await.unwrap();
    let tx = store.begin(tenant.context()).await.unwrap();
    tx.realms().list().await.unwrap();

    terminate_connections(store.pool()).await;
    assert_unavailable(&tx.realms().list().await.unwrap_err());
    drop(tx);

    let tx = store.begin(tenant.context()).await.unwrap();
    assert_eq!(tx.realms().list().await.unwrap().len(), 0);
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn writes_to_a_server_that_turned_read_only_fail_as_unavailable() {
    let store = fresh_store().await;
    create_tenant(&store, "acme").await.unwrap();

    read_only(store.pool(), true).await;
    terminate_connections(store.pool()).await;
    assert_unavailable(&create_tenant(&store, "beta").await.unwrap_err());

    read_only(store.pool(), false).await;
    terminate_connections(store.pool()).await;
    create_tenant(&store, "beta").await.unwrap();
}

#[tokio::test]
async fn sessions_run_under_the_configured_limits() {
    let url = fresh_database().await;
    let settings = PoolSettings {
        statement_timeout: Duration::from_secs(2),
        lock_timeout: Duration::from_millis(1500),
        ..PoolSettings::default()
    };
    let store = PgStore::connect(&url, &settings).await.unwrap();
    let show = |setting: &'static str| {
        let pool = store.pool().clone();
        async move {
            let (sql, values) = Query::select()
                .expr(Func::cust(Function::CurrentSetting).arg(setting))
                .build_sqlx(PostgresQueryBuilder);
            sqlx::query_scalar_with::<_, String, _>(AssertSqlSafe(sql), values)
                .fetch_one(&pool)
                .await
                .expect("setting")
        }
    };
    assert_eq!(show("statement_timeout").await, "2s");
    assert_eq!(show("lock_timeout").await, "1500ms");
    assert_eq!(show("idle_in_transaction_session_timeout").await, "1min");
    assert_eq!(show("application_name").await, "kikkuroku");
}

/// How much longer than its acquire timeout a request on a frozen server may take: the work
/// that fails, not a second wait.
const FROZEN_MARGIN: Duration = Duration::from_millis(1500);

#[tokio::test]
async fn a_frozen_server_fails_work_as_unavailable_within_the_acquire_timeout() {
    if std::env::var(crate::support::SHARED_SERVER).is_ok() {
        return;
    }
    let (admin_url, server) = own_server().await;
    let settings = PoolSettings {
        acquire_timeout: Duration::from_secs(2),
        ..PoolSettings::default()
    };
    let store = PgStore::connect(&database_on(&admin_url).await, &settings)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let tenant = create_tenant(&store, "acme").await.unwrap();

    assert!(server.pause().await.is_ok(), "freeze the server");
    let started = Instant::now();
    let failed = async {
        let tx = store.begin(tenant.context()).await?;
        tx.realms().list().await
    }
    .await;
    let elapsed = started.elapsed();
    assert!(server.unpause().await.is_ok(), "thaw the server");

    assert_unavailable(&failed.unwrap_err());
    assert!(
        elapsed < settings.acquire_timeout + FROZEN_MARGIN,
        "failed after {elapsed:?}"
    );
}
