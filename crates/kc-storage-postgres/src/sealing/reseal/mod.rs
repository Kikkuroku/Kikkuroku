//! Sealing anew the secrets stored in the open or sealed with an older data key, a page of rows
//! per transaction.

mod column;
mod survey;

use std::sync::Arc;

use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{EntityKind, SecretSealing, TenantId};
use kc_storage::{Access, ErrorKind, StorageError, StorageResult};
use sqlx::PgPool;
use sqlx::postgres::PgRow;

use self::column::position;
pub(crate) use self::column::{JsonColumn, SecretColumn, TextColumn};
pub(crate) use self::survey::Surveying;
use super::data_keys::Encryption;
use super::sealed_by;
use crate::binding::bound_repeatable;
use crate::error::{Failure, OpResult};
use crate::vocabulary::sealing::{RESEAL_ATTEMPTS, RESEAL_PAGE};

/// Why a page of rows is tried again: the data keys changed after it began.
const DATA_KEYS_CHANGED: &str = "the tenant's data keys changed meanwhile";

/// Where a pass over a column's rows is.
enum Cursor {
    Start,
    After(String),
    Done,
}

impl Cursor {
    fn after(&self) -> Option<&str> {
        match self {
            Self::After(position) => Some(position),
            Self::Start | Self::Done => None,
        }
    }
}

impl Encryption {
    /// Seals anew the secrets in `columns` of `tenant`'s rows stored in the open or sealed with
    /// an older data key; returns how many values.
    pub(crate) async fn reseal(
        &self,
        pool: &PgPool,
        tenant: TenantId,
        columns: &[Box<dyn SecretColumn>],
    ) -> StorageResult<u64> {
        stream::iter(columns)
            .then(|column| self.reseal_column(pool, tenant, column.as_ref()))
            .try_fold(0_u64, |total, resealed| async move {
                Ok(total.saturating_add(resealed))
            })
            .await
    }

    async fn reseal_column(
        &self,
        pool: &PgPool,
        tenant: TenantId,
        column: &dyn SecretColumn,
    ) -> StorageResult<u64> {
        stream::try_unfold(Cursor::Start, |cursor| async move {
            match cursor {
                Cursor::Done => Ok(None),
                cursor => self
                    .reseal_page(pool, tenant, column, &cursor, RESEAL_ATTEMPTS)
                    .await
                    .map(Some),
            }
        })
        .try_fold(0_u64, |total, resealed| async move {
            Ok(total.saturating_add(resealed))
        })
        .await
    }

    /// One page of rows after `cursor`, tried `attempts` times while concurrent transactions
    /// conflict; how many values it sealed anew, and where the pass goes on.
    async fn reseal_page(
        &self,
        pool: &PgPool,
        tenant: TenantId,
        column: &dyn SecretColumn,
        cursor: &Cursor,
        attempts: u32,
    ) -> StorageResult<(u64, Cursor)> {
        match self.reseal_page_once(pool, tenant, column, cursor).await {
            Err(error) if error.kind() == ErrorKind::Conflict && attempts > 1 => {
                Box::pin(self.reseal_page(pool, tenant, column, cursor, attempts.saturating_sub(1)))
                    .await
            }
            done => done,
        }
    }

    async fn reseal_page_once(
        &self,
        pool: &PgPool,
        tenant: TenantId,
        column: &dyn SecretColumn,
        cursor: &Cursor,
    ) -> StorageResult<(u64, Cursor)> {
        let sealing = self.tenant_sealing(pool, tenant).await?;
        let mut tx = bound_repeatable(pool, tenant).await?;
        if !self.holds_newest(&mut tx, &sealing).await? {
            self.forget(tenant);
            return Err(StorageError::conflict(DATA_KEYS_CHANGED));
        }
        let rows = column
            .page(&mut tx, cursor.after(), RESEAL_PAGE)
            .await
            .map_err(failed)?;
        let mut resealed = 0_u64;
        for row in &rows {
            let survey = Arc::new(Surveying::new(Arc::clone(&sealing)));
            let sealing: Arc<dyn SecretSealing> = Arc::clone(&survey) as Arc<dyn SecretSealing>;
            let value = sealed_by(sealing, async { column.resealed(row, &survey) })
                .await
                .map_err(failed)?;
            if let Some(value) = value {
                column
                    .write(&mut tx, &position(row).map_err(failed)?, value)
                    .await
                    .map_err(failed)?;
                resealed = resealed.saturating_add(1);
            }
        }
        tx.commit()
            .await
            .map_err(|error| failed(Failure::Sql(error)))?;
        Ok((resealed, next(&rows).map_err(failed)?))
    }
}

/// Where the pass goes on after `rows`, the last page when there were none.
fn next(rows: &[PgRow]) -> OpResult<Cursor> {
    rows.last()
        .map_or(Ok(Cursor::Done), |row| position(row).map(Cursor::After))
}

fn failed(failure: Failure) -> StorageError {
    failure.into_storage(EntityKind::Tenant, Access::Write)
}
