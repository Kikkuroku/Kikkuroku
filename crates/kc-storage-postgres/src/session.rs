use kc_model::EntityKind;
use kc_storage::{StorageError, StorageResult};
use sqlx::{PgConnection, Postgres, Transaction};
use tokio::sync::Mutex;

use crate::error::{OpResult, Operation, from_sql};

macro_rules! savepoint {
    () => {
        "kc_operation"
    };
}

const SAVEPOINT: &str = concat!("SAVEPOINT ", savepoint!());
const RELEASE_SAVEPOINT: &str = concat!("RELEASE SAVEPOINT ", savepoint!());
const ROLLBACK_TO_SAVEPOINT: &str = concat!("ROLLBACK TO SAVEPOINT ", savepoint!());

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

    /// Runs `op` inside a savepoint, so a failed operation leaves the transaction usable and
    /// unchanged.
    pub(crate) async fn write<T>(
        &self,
        entity: EntityKind,
        operation: Operation,
        op: impl AsyncFnOnce(&mut PgConnection) -> OpResult<T>,
    ) -> StorageResult<T> {
        let mut tx = self.tx.lock().await;
        let conn: &mut PgConnection = &mut tx;
        execute(conn, SAVEPOINT).await?;
        let outcome = op(&mut *conn).await;
        let finish = if outcome.is_ok() {
            RELEASE_SAVEPOINT
        } else {
            ROLLBACK_TO_SAVEPOINT
        };
        execute(conn, finish).await?;
        outcome.map_err(|failure| failure.into_storage(entity, operation))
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

async fn execute(conn: &mut PgConnection, statement: &'static str) -> StorageResult<()> {
    sqlx::query(statement)
        .execute(conn)
        .await
        .map(drop)
        .map_err(StorageError::backend)
}
