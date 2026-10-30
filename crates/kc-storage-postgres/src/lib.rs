mod error;
mod invalidation;
mod repos;
mod rows;
mod schema;
mod session;
mod sql;
mod tx;
pub mod vocabulary;

use std::sync::Arc;

use async_trait::async_trait;
use kc_model::{EntityKind, TenantContext};
use kc_storage::{
    Access, PoolStats, StorageError, StorageObserver, StorageResult, Store, SystemTransaction,
    TenantTransaction, Unobserved, Work,
};
use sea_query::{Condition, ExprTrait, Func, Query, SelectStatement};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::schema::{Function, Tenants};
use crate::session::{Session, timed};
use crate::sql::{Run, col, has_rows};
use crate::tx::{PgSystemTransaction, PgTenantTransaction};
use crate::vocabulary::{setting, transaction};

pub use crate::invalidation::PgInvalidationBus;

/// `set_config(name, value, true)`: a setting that ends with the transaction.
fn set_local(name: &str, value: &str) -> SelectStatement {
    Query::select()
        .expr(
            Func::cust(Function::SetConfig)
                .arg(name)
                .arg(value)
                .arg(setting::TRANSACTION_LOCAL),
        )
        .to_owned()
}

/// PostgreSQL [`Store`]. Connect as a role that owns the schema but is neither superuser nor
/// `BYPASSRLS`, otherwise row-level security does not apply.
#[derive(Debug, Clone)]
pub struct PgStore {
    pool: PgPool,
    observer: Arc<dyn StorageObserver>,
}

impl PgStore {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            observer: Arc::new(Unobserved),
        }
    }

    /// The store, reporting the time of every transaction begin, operation and commit to
    /// `observer`.
    #[must_use]
    pub fn with_observer(self, observer: Arc<dyn StorageObserver>) -> Self {
        Self { observer, ..self }
    }

    pub async fn connect(url: &str) -> StorageResult<Self> {
        PgPool::connect(url)
            .await
            .map(Self::new)
            .map_err(StorageError::backend)
    }

    pub async fn migrate(&self) -> StorageResult<()> {
        sqlx::migrate!("./migrations")
            .run(&self.pool)
            .await
            .map_err(StorageError::backend)
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub fn pool_stats(&self) -> PoolStats {
        PoolStats {
            open: self.pool.size(),
            idle: u32::try_from(self.pool.num_idle()).unwrap_or(u32::MAX),
            max: self.pool.options().get_max_connections(),
        }
    }

    async fn begin_tenant(&self, tenant: TenantContext) -> StorageResult<PgTenantTransaction> {
        let tenant_id = Uuid::from(tenant.tenant_id());
        let mut tx = self
            .pool
            .begin_with(transaction::BEGIN_REPEATABLE_READ)
            .await
            .map_err(StorageError::backend)?;
        set_local(setting::TENANT_ID, &tenant_id.to_string())
            .run(&mut tx)
            .await
            .map_err(StorageError::backend)?;
        has_rows::<Tenants>(
            &mut tx,
            Condition::all().add(col(Tenants::Id).eq(tenant_id)),
        )
        .await
        .map_err(|failure| failure.into_storage(EntityKind::Tenant, Access::Read))?
        .then(|| PgTenantTransaction::new(tenant, self.session(tx, Some(tenant.tenant_id()))))
        .ok_or_else(|| StorageError::not_found(EntityKind::Tenant, tenant_id))
    }

    async fn begin_system_session(&self) -> StorageResult<Session> {
        let mut tx = self.pool.begin().await.map_err(StorageError::backend)?;
        set_local(setting::SYSTEM, setting::ON)
            .run(&mut tx)
            .await
            .map_err(StorageError::backend)?;
        Ok(self.session(tx, None))
    }

    fn session(
        &self,
        tx: Transaction<'static, Postgres>,
        tenant: Option<kc_model::TenantId>,
    ) -> Session {
        Session::new(tx, Arc::clone(&self.observer), tenant)
    }
}

#[async_trait]
impl Store for PgStore {
    async fn begin(&self, tenant: TenantContext) -> StorageResult<Box<dyn TenantTransaction>> {
        timed(
            self.observer.as_ref(),
            Some(tenant.tenant_id()),
            Work::Begin,
            self.begin_tenant(tenant),
        )
        .await
        .map(|tx| Box::new(tx) as Box<dyn TenantTransaction>)
    }

    async fn begin_system(&self) -> StorageResult<Box<dyn SystemTransaction>> {
        timed(
            self.observer.as_ref(),
            None,
            Work::Begin,
            self.begin_system_session(),
        )
        .await
        .map(|session| Box::new(PgSystemTransaction { session }) as Box<dyn SystemTransaction>)
    }
}
