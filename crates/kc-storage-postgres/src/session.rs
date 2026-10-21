use kc_model::EntityKind;
use kc_storage::{StorageError, StorageResult};
use sqlx::{Connection, PgConnection, Postgres, Transaction};
use tokio::sync::Mutex;

use crate::error::{OpResult, Operation, from_sql};

/// One database transaction shared by all repositories of a storage transaction.
#[derive(Debug)]
pub(crate) struct Session {
    tx: Mutex<Transaction<'static, Postgres>>,
}

impl Session {
    pub(crate) fn new(tx: Transaction<'static, Postgres>) -> Self {
        Self { tx: Mutex::new(tx) }
    }

    pub(crate) async fn read<T>(
        &self,
        entity: EntityKind,
        op: impl AsyncFnOnce(&mut PgConnection) -> OpResult<T>,
    ) -> StorageResult<T> {
        let mut tx = self.tx.lock().await;
        op(&mut tx)
            .await
            .map_err(|failure| failure.into_storage(entity, Operation::Read))
    }

    /// Runs `op` in a nested transaction (a savepoint), so a failed operation leaves the
    /// transaction usable and unchanged.
    pub(crate) async fn write<T>(
        &self,
        entity: EntityKind,
        operation: Operation,
        op: impl AsyncFnOnce(&mut PgConnection) -> OpResult<T>,
    ) -> StorageResult<T> {
        let mut tx = self.tx.lock().await;
        let mut savepoint = tx.begin().await.map_err(StorageError::backend)?;
        match op(&mut savepoint).await {
            Ok(value) => savepoint
                .commit()
                .await
                .map(|()| value)
                .map_err(StorageError::backend),
            Err(failure) => savepoint
                .rollback()
                .await
                .map_err(StorageError::backend)
                .and(Err(failure.into_storage(entity, operation))),
        }
    }

    pub(crate) async fn commit(self) -> StorageResult<()> {
        self.tx
            .into_inner()
            .commit()
            .await
            .map_err(|error| from_sql(error, EntityKind::Tenant, Operation::Write))
    }

    pub(crate) async fn rollback(self) -> StorageResult<()> {
        self.tx
            .into_inner()
            .rollback()
            .await
            .map_err(StorageError::backend)
    }
}
