//! Job leases are system data: tenants' transactions neither see nor write them.

use chrono::{TimeDelta, Utc};
use kc_model::{InstanceId, JobLease, JobName};
use kc_storage::Store;
use sea_query::{Alias, PostgresQueryBuilder, Query};
use sea_query_sqlx::SqlxBinder;
use sqlx::AssertSqlSafe;
use sqlx::error::DatabaseError;
use uuid::Uuid;

use super::{INSUFFICIENT_PRIVILEGE_CODE, JOB_LEASES_TABLE, bind_system, bind_tenant, count, seed};
use crate::support::fresh_store;

const JOB: &str = "job";
const HOLDER: &str = "holder";
const EXPIRES_AT: &str = "expires_at";

#[tokio::test]
async fn job_leases_are_seen_and_written_by_system_transactions_only() {
    let store = fresh_store().await;
    let tenant = seed(&store, "tenant-a").await;
    let now = Utc::now();
    let sys = store.begin_system().await.unwrap();
    assert!(
        sys.job_leases()
            .acquire(
                JobLease::new(
                    JobName::parse("purge").unwrap(),
                    InstanceId::generate(),
                    now + TimeDelta::minutes(5),
                ),
                now,
            )
            .await
            .unwrap()
    );
    sys.commit().await.unwrap();

    let mut tx = store.pool().begin().await.unwrap();
    bind_tenant(&mut tx, tenant).await;
    assert_eq!(count(&mut tx, JOB_LEASES_TABLE).await, 0);
    let (sql, values) = Query::insert()
        .into_table(Alias::new(JOB_LEASES_TABLE))
        .columns([Alias::new(JOB), Alias::new(HOLDER), Alias::new(EXPIRES_AT)])
        .values_panic(["sync".into(), Uuid::now_v7().into(), now.into()])
        .build_sqlx(PostgresQueryBuilder);
    let refused = sqlx::query_with(AssertSqlSafe(sql), values)
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert_eq!(
        refused
            .as_database_error()
            .and_then(DatabaseError::code)
            .as_deref(),
        Some(INSUFFICIENT_PRIVILEGE_CODE)
    );
    tx.rollback().await.unwrap();

    let mut tx = store.pool().begin().await.unwrap();
    bind_system(&mut tx).await;
    assert_eq!(count(&mut tx, JOB_LEASES_TABLE).await, 1);
}
