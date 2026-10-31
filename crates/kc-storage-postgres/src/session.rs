use std::future::Future;
use std::sync::Arc;
use std::time::Instant;

use kc_model::{EntityKind, SecretSealing, TenantId};
use kc_storage::{Access, StorageError, StorageObserver, StorageResult, Work};
use sqlx::{Connection, PgConnection, Postgres, Transaction};
use tokio::sync::Mutex;
use tracing::field::Empty;
use tracing::{Instrument, Span};

use crate::error::{OpResult, from_sql};
use crate::sealing::sealed_by;
use crate::vocabulary::span::{self, field, value};

/// One database transaction shared by all repositories of a storage transaction.
#[derive(Debug)]
pub(crate) struct Session {
    tx: Mutex<Transaction<'static, Postgres>>,
    observer: Arc<dyn StorageObserver>,
    /// The tenant the transaction is bound to; none for system transactions.
    tenant: Option<TenantId>,
    /// Seals and opens the secrets the transaction's rows hold.
    sealing: Arc<dyn SecretSealing>,
}

impl Session {
    pub(crate) fn new(
        tx: Transaction<'static, Postgres>,
        observer: Arc<dyn StorageObserver>,
        tenant: Option<TenantId>,
        sealing: Arc<dyn SecretSealing>,
    ) -> Self {
        Self {
            tx: Mutex::new(tx),
            observer,
            tenant,
            sealing,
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
            self.tenant,
            Work::Operation(entity, Access::Read),
            sealed_by(Arc::clone(&self.sealing), async {
                op(&mut tx)
                    .await
                    .map_err(|failure| failure.into_storage(entity, Access::Read))
            }),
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
            self.tenant,
            Work::Operation(entity, access),
            sealed_by(Arc::clone(&self.sealing), async {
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
            }),
        )
        .await
    }

    pub(crate) async fn commit(self) -> StorageResult<()> {
        timed(self.observer.as_ref(), self.tenant, Work::Commit, async {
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

/// Runs `work` of `tenant` in a span of its own, then tells `observer` how long it took and
/// how it ended.
pub(crate) async fn timed<T>(
    observer: &dyn StorageObserver,
    tenant: Option<TenantId>,
    work: Work,
    run: impl Future<Output = StorageResult<T>>,
) -> StorageResult<T> {
    let span = span_of(work, tenant);
    let started = Instant::now();
    let result = run.instrument(span.clone()).await;
    if result.is_err() {
        span.record(field::OTEL_STATUS, value::ERROR);
    }
    observer.observe(work, started.elapsed(), result.as_ref().err());
    result
}

/// The span of `work`, named by its operation and entity, as `read user`.
fn span_of(work: Work, tenant: Option<TenantId>) -> Span {
    let (operation, collection) = match work {
        Work::Begin => (value::BEGIN, None),
        Work::Operation(entity, access) => (access.as_str(), Some(entity.as_str())),
        Work::Commit => (value::COMMIT, None),
    };
    let name = collection.map_or_else(
        || operation.to_owned(),
        |collection| [operation, span::NAME_SEPARATOR, collection].concat(),
    );
    tracing::info_span!(
        span::STORAGE,
        { field::SYSTEM } = value::POSTGRESQL,
        { field::OPERATION } = operation,
        { field::COLLECTION } = collection,
        { field::TENANT } = tenant.map(tracing::field::display),
        { field::OTEL_NAME } = name,
        { field::OTEL_KIND } = value::CLIENT,
        { field::OTEL_STATUS } = Empty,
    )
}
