//! Migrations across releases: one release's instances run on the schema the next one expanded,
//! and an instance that only verifies the schema refuses one that lacks its migrations.

use kc_storage_postgres::{PgStore, PoolSettings};
use sea_query::{Alias, Expr, ExprTrait, PostgresQueryBuilder, Query};
use sea_query_sqlx::SqlxBinder;
use sqlx::{AssertSqlSafe, PgPool};

use crate::support::{fresh_database, fresh_store};

mod policy;

const MIGRATIONS_TABLE: &str = "_sqlx_migrations";
/// A migration of a release after this build.
const NEWER_VERSION: i64 = 99_999;

async fn execute(pool: &PgPool, (sql, values): (String, sea_query_sqlx::SqlxValues)) {
    sqlx::query_with(AssertSqlSafe(sql), values)
        .execute(pool)
        .await
        .expect("statement");
}

fn column(name: &str) -> Alias {
    Alias::new(name)
}

#[tokio::test]
async fn a_schema_behind_the_build_is_refused_until_migrated() {
    let (url, _container) = fresh_database().await;
    let store = PgStore::connect(&url, &PoolSettings::default())
        .await
        .unwrap();
    let refused = store.verify_schema().await.unwrap_err();
    assert!(
        refused.to_string().contains("lacks migrations"),
        "{refused}"
    );

    store.migrate().await.unwrap();
    store.verify_schema().await.unwrap();
    store.migrate().await.unwrap();
}

#[tokio::test]
async fn migrations_of_newer_releases_are_tolerated() {
    let store = fresh_store().await;
    execute(
        store.pool(),
        Query::insert()
            .into_table(Alias::new(MIGRATIONS_TABLE))
            .columns([
                column("version"),
                column("description"),
                column("success"),
                column("checksum"),
                column("execution_time"),
            ])
            .values_panic([
                NEWER_VERSION.into(),
                "a newer release".into(),
                true.into(),
                vec![0_u8; 48].into(),
                0_i64.into(),
            ])
            .build_sqlx(PostgresQueryBuilder),
    )
    .await;
    let store = PgStore::new(store.pool().clone());
    store.migrate().await.unwrap();
    store.verify_schema().await.unwrap();
}

#[tokio::test]
async fn migrations_applied_with_other_contents_are_refused() {
    let store = fresh_store().await;
    execute(
        store.pool(),
        Query::update()
            .table(Alias::new(MIGRATIONS_TABLE))
            .value(column("checksum"), vec![0_u8; 48])
            .and_where(Expr::col(column("version")).eq(1_i64))
            .build_sqlx(PostgresQueryBuilder),
    )
    .await;
    let refused = PgStore::new(store.pool().clone())
        .verify_schema()
        .await
        .unwrap_err();
    assert!(refused.to_string().contains("other contents"), "{refused}");
}
