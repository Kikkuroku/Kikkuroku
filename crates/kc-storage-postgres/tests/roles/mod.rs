//! Least privilege: the schema's owner migrates, and the server's role reads and writes rows.
//! The storage contract under that role is `crate::least_privilege`.

use std::borrow::Cow;

use kc_storage_postgres::PgStore;
use sea_query::{Alias, ColumnDef, PostgresQueryBuilder, Table};
use sqlx::AssertSqlSafe;
use sqlx::error::DatabaseError;
use sqlx::postgres::PgArguments;

use crate::support::{TestStore, served_store};

/// SQLSTATE `insufficient_privilege`.
const INSUFFICIENT_PRIVILEGE: &str = "42501";
const USERS: &str = "users";
const INTRUDERS: &str = "intruders";
const ID: &str = "id";

async fn refused(store: &TestStore, statement: String) -> Option<String> {
    sqlx::query_with(AssertSqlSafe(statement), PgArguments::default())
        .execute(store.pool())
        .await
        .err()
        .and_then(|error| {
            error
                .as_database_error()
                .and_then(DatabaseError::code)
                .map(Cow::into_owned)
        })
}

#[tokio::test]
async fn the_server_role_verifies_the_schema_and_cannot_change_it() {
    let store = served_store().await;
    PgStore::new(store.pool().clone())
        .verify_schema()
        .await
        .unwrap();

    let create = Table::create()
        .table(Alias::new(INTRUDERS))
        .col(ColumnDef::new(Alias::new(ID)).integer())
        .to_string(PostgresQueryBuilder);
    let drop = Table::drop()
        .table(Alias::new(USERS))
        .to_string(PostgresQueryBuilder);
    let truncate = Table::truncate()
        .table(Alias::new(USERS))
        .to_string(PostgresQueryBuilder);
    for statement in [create, drop, truncate] {
        assert_eq!(
            refused(&store, statement.clone()).await.as_deref(),
            Some(INSUFFICIENT_PRIVILEGE),
            "{statement}"
        );
    }
}
