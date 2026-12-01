use kc_model::EntityKind;
use kc_storage::{GuardKey, StorageResult, TenantTransaction};
use sea_query::{Expr, ExprTrait, OnConflict};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::error::OpResult;
use crate::schema::TransactionGuards as Guards;
use crate::sql::{Run, col, insert};
use crate::tx::PgTenantTransaction;

const KIND: EntityKind = EntityKind::TransactionGuard;
const TURN: i64 = 1;

/// Inserts the row of `key` or adds a turn to it. A concurrent transaction that updated the
/// row first makes this one fail with a serialization failure, a retryable `Conflict`.
pub(super) async fn take_turn_on(
    conn: &mut PgConnection,
    tenant: Uuid,
    key: GuardKey,
) -> OpResult<()> {
    insert([
        (Guards::TenantId, Expr::val(tenant)),
        (Guards::Key, Expr::val(key.name())),
    ])?
    .on_conflict(
        OnConflict::columns([Guards::TenantId, Guards::Key])
            .value(Guards::Turns, col(Guards::Turns).add(TURN))
            .to_owned(),
    )
    .run(conn)
    .await?;
    Ok(())
}

impl PgTenantTransaction {
    pub(crate) async fn take_turn(&self, key: GuardKey) -> StorageResult<()> {
        let tenant = Uuid::from(TenantTransaction::tenant(self).tenant_id());
        self.write(KIND, async move |conn| {
            take_turn_on(conn, tenant, key).await
        })
        .await
    }
}
