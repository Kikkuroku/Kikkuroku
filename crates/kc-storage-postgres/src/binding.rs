//! Transactions bound to a tenant, as row-level security asks.

use kc_model::TenantId;
use kc_storage::{StorageError, StorageResult};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::set_local;
use crate::sql::Run;
use crate::vocabulary::{setting, transaction};

/// A `READ COMMITTED` transaction on `pool` bound to `tenant`.
pub(crate) async fn bound(
    pool: &PgPool,
    tenant: TenantId,
) -> StorageResult<Transaction<'static, Postgres>> {
    bind(pool.begin().await.map_err(StorageError::backend)?, tenant).await
}

/// A `REPEATABLE READ` transaction on `pool` bound to `tenant`.
pub(crate) async fn bound_repeatable(
    pool: &PgPool,
    tenant: TenantId,
) -> StorageResult<Transaction<'static, Postgres>> {
    let tx = pool
        .begin_with(transaction::BEGIN_REPEATABLE_READ)
        .await
        .map_err(StorageError::backend)?;
    bind(tx, tenant).await
}

async fn bind(
    mut tx: Transaction<'static, Postgres>,
    tenant: TenantId,
) -> StorageResult<Transaction<'static, Postgres>> {
    set_local(setting::TENANT_ID, &Uuid::from(tenant).to_string())
        .run(&mut tx)
        .await
        .map_err(StorageError::backend)?;
    Ok(tx)
}
