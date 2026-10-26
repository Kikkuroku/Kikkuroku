use std::future::Future;
use std::sync::Arc;
use std::time::Instant;

use kc_model::EntityKind;
use kc_storage::{Access, StorageError, StorageObserver, StorageResult, Work};
use sqlx::{Connection, PgConnection, Postgres, Transaction};
use tokio::sync::Mutex;

use crate::error::{OpResult, from_sql};

/// One database transaction shared by all repositories of a storage transaction.
#[derive(Debug)]
pub(crate) struct Session {
    tx: Mutex<Transaction<'static, Postgres>>,
    observer: Arc<dyn StorageObserver>,
}

impl Session {
    pub(crate) fn new(
        tx: Transaction<'static, Postgres>,
        observer: Arc<dyn StorageObserver>,
    ) -> Self {
        Self {
            tx: Mutex::new(tx),
            observer,
        }
    }

    pub(crate) async fn read<T>(
        &self,
        entity: EntityKind,
        op: impl AsyncFnOnce(&mut PgConnection) -> OpResult<T>,
    ) -> StorageResult<T> {
        let mut tx = self.tx.lock().await;
        timed(
            self.observer.as_ref(),
            Work::Operation(entity, Access::Read),
            async {
                op(&mut tx)
                    .await
                    .map_err(|failure| failure.into_storage(entity, Access::Read))
            },
        )
        .await
    }

    /// Runs `op` in a nested transaction (a savepoint), so a failed operation leaves the
    /// transaction usable and unchanged.
    pub(crate) async fn write<T>(
        &self,
        entity: EntityKind,
        access: Access,
        op: impl AsyncFnOnce(&mut PgConnection) -> OpResult<T>,
    ) -> StorageResult<T> {
        let mut tx = self.tx.lock().await;
        timed(
            self.observer.as_ref(),
            Work::Operation(entity, access),
            async {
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
                        .and(Err(failure.into_storage(entity, access))),
                }
            },
        )
        .await
    }

    pub(crate) async fn commit(self) -> StorageResult<()> {
        timed(self.observer.as_ref(), Work::Commit, async {
            self.tx
                .into_inner()
                .commit()
                .await
                .map_err(|error| from_sql(error, EntityKind::Tenant, Access::Write))
        })
        .await
    }

    pub(crate) async fn rollback(self) -> StorageResult<()> {
        self.tx
            .into_inner()
            .rollback()
            .await
            .map_err(StorageError::backend)
    }
}

/// Runs `work`, then tells `observer` how long it took and how it ended.
pub(crate) async fn timed<T>(
    observer: &dyn StorageObserver,
    work: Work,
    run: impl Future<Output = StorageResult<T>>,
) -> StorageResult<T> {
    let started = Instant::now();
    let result = run.await;
    observer.observe(work, started.elapsed(), result.as_ref().err());
    result
}
