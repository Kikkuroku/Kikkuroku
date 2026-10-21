mod error;
mod invalidation;
mod repos;
mod rows;
mod schema;
mod session;
mod sql;
mod tx;
pub mod vocabulary;

use async_trait::async_trait;
use kc_model::{EntityKind, TenantContext};
use kc_storage::{StorageError, StorageResult, Store, SystemTransaction, TenantTransaction};
use sea_query::{Condition, ExprTrait, Func, Query, SelectStatement};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::Operation;
use crate::schema::{Function, Tenants};
use crate::session::Session;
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
}

impl PgStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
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
}

#[async_trait]
impl Store for PgStore {
    async fn begin(&self, tenant: TenantContext) -> StorageResult<Box<dyn TenantTransaction>> {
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
        .map_err(|failure| failure.into_storage(EntityKind::Tenant, Operation::Read))?
        .then(|| {
            Box::new(PgTenantTransaction::new(tenant, Session::new(tx)))
                as Box<dyn TenantTransaction>
        })
        .ok_or_else(|| StorageError::not_found(EntityKind::Tenant, tenant_id))
    }

    async fn begin_system(&self) -> StorageResult<Box<dyn SystemTransaction>> {
        let mut tx = self.pool.begin().await.map_err(StorageError::backend)?;
        set_local(setting::SYSTEM, setting::ON)
            .run(&mut tx)
            .await
            .map_err(StorageError::backend)?;
        Ok(Box::new(PgSystemTransaction {
            session: Session::new(tx),
        }))
    }
}
