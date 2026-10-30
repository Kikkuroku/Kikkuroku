//! Rows as the database holds them, read past the store.

use kc_model::TenantId;
use sea_query::{Alias as Name, Expr, ExprTrait, Func, Iden, Query};
use sqlx::PgConnection;

use super::secrets::{DATA_KEYS, SEALED};
use crate::row_level_security::{bind_tenant, scalars, tenant_tables};

#[derive(Iden)]
enum Function {
    RowToJson,
}

/// Every row of every tenant table bound to `tenant`, as JSON text.
pub(super) async fn rows_of(conn: &mut PgConnection, tenant: TenantId) -> Vec<String> {
    bind_tenant(conn, tenant).await;
    let mut rows = Vec::new();
    for table in tenant_tables(conn).await {
        let statement = Query::select()
            .expr(Func::cust(Function::RowToJson).arg(Expr::col(Name::new(&table))))
            .from(Name::new(&table))
            .to_owned();
        rows.extend(
            scalars::<serde_json::Value>(conn, &statement)
                .await
                .iter()
                .map(ToString::to_string),
        );
    }
    rows
}

/// The sealed values among `rows`.
pub(super) fn sealed_values(rows: &[String]) -> Vec<String> {
    rows.iter()
        .flat_map(|row| row.match_indices(SEALED).map(move |(at, _)| &row[at..]))
        .map(|from| from.split('"').next().unwrap_or_default().to_owned())
        .collect()
}

pub(super) async fn data_keys(conn: &mut PgConnection) -> i64 {
    scalars::<i64>(
        conn,
        &Query::select()
            .expr(Expr::col(sea_query::Asterisk).count())
            .from(Name::new(DATA_KEYS))
            .to_owned(),
    )
    .await
    .remove(0)
}
