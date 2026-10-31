use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::time::Instant;

use futures::future::BoxFuture;
use kc_model::{EntityKind, SecretSealing, TenantId};
use kc_storage::{Access, StorageObserver, StorageResult, Work};
use sqlx::{Connection, PgConnection, Postgres, Transaction};
use tokio::sync::{Mutex, OnceCell};
use tracing::field::Empty;
use tracing::{Instrument, Span};

use crate::error::{OpResult, backend, from_sql};
use crate::sealing::sealed_by;
use crate::vocabulary::span::{self, field, value};

pub(crate) struct Opened {
    tx: Mutex<Transaction<'static, Postgres>>,
    sealing: Arc<dyn SecretSealing>,
}

impl Opened {
    pub(crate) fn new(tx: Transaction<'static, Postgres>, sealing: Arc<dyn SecretSealing>) -> Self {
        Self {
            tx: Mutex::new(tx),
            sealing,
        }
    }
}

pub(crate) type Opener = Box<dyn Fn() -> BoxFuture<'static, StorageResult<Opened>> + Send + Sync>;

pub(crate) struct Session {
    opened: OnceCell<Opened>,
    opener: Opener,
    observer: Arc<dyn StorageObserver>,
    /// The tenant the transaction is bound to; none for system transactions.
    tenant: Option<TenantId>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("opened", &self.opened.initialized())
            .field("tenant", &self.tenant)
            .finish_non_exhaustive()
    }
}

impl Session {
    pub(crate) fn new(
        opener: Opener,
        observer: Arc<dyn StorageObserver>,
        tenant: Option<TenantId>,
    ) -> Self {
        Self {
            opened: OnceCell::new(),
            opener,
            observer,
            tenant,
        }
    }

    async fn opened(&self) -> StorageResult<&Opened> {
        self.opened
            .get_or_try_init(|| {
                Box::pin(timed(
                    self.observer.as_ref(),
                    self.tenant,
                    Work::Begin,
                    (self.opener)(),
                ))
            })
            .await
    }

    pub(crate) async fn read<T>(
        &self,
        entity: EntityKind,
        op: impl AsyncFnOnce(&mut PgConnection) -> OpResult<T>,
    ) -> StorageResult<T> {
        let opened = self.opened().await?;
        let mut tx = opened.tx.lock().await;
        timed(
            self.observer.as_ref(),
            self.tenant,
            Work::Operation(entity, Access::Read),
            sealed_by(Arc::clone(&opened.sealing), async {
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
        let opened = self.opened().await?;
        let mut tx = opened.tx.lock().await;
        Box::pin(timed(
            self.observer.as_ref(),
            self.tenant,
            Work::Operation(entity, access),
            sealed_by(Arc::clone(&opened.sealing), async {
                let mut savepoint = tx.begin().await.map_err(backend)?;
                match op(&mut savepoint).await {
                    Ok(value) => savepoint.commit().await.map(|()| value).map_err(backend),
                    Err(failure) => savepoint
                        .rollback()
                        .await
                        .map_err(backend)
                        .and(Err(failure.into_storage(entity, access))),
                }
            }),
        ))
        .await
    }

    pub(crate) async fn commit(self) -> StorageResult<()> {
        let Some(opened) = self.opened.into_inner() else {
            return Ok(());
        };
        timed(self.observer.as_ref(), self.tenant, Work::Commit, async {
            opened
                .tx
                .into_inner()
                .commit()
                .await
                .map_err(|error| from_sql(error, EntityKind::Tenant, Access::Write))
        })
        .await
    }

    pub(crate) async fn rollback(self) -> StorageResult<()> {
        match self.opened.into_inner() {
            Some(opened) => opened.tx.into_inner().rollback().await.map_err(backend),
            None => Ok(()),
        }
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
