mod error;
mod repos;
mod rows;
mod session;
mod tx;

use async_trait::async_trait;
use kc_model::{EntityKind, TenantContext};
use kc_storage::{StorageError, StorageResult, Store, SystemTransaction, TenantTransaction};
use sqlx::PgPool;
use uuid::Uuid;

use crate::session::Session;
use crate::tx::{PgSystemTransaction, PgTenantTransaction};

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
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ")
            .await
            .map_err(StorageError::backend)?;
        sqlx::query("SELECT set_config('kc.tenant_id', $1, true)")
            .bind(tenant_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(StorageError::backend)?;
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM tenants WHERE id = $1)")
                .bind(tenant_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(StorageError::backend)?;
        exists
            .then(|| {
                Box::new(PgTenantTransaction::new(tenant, Session::new(tx)))
                    as Box<dyn TenantTransaction>
            })
            .ok_or_else(|| StorageError::not_found(EntityKind::Tenant, tenant_id))
    }

    async fn begin_system(&self) -> StorageResult<Box<dyn SystemTransaction>> {
        let mut tx = self.pool.begin().await.map_err(StorageError::backend)?;
        sqlx::query("SELECT set_config('kc.system', 'on', true)")
            .execute(&mut *tx)
            .await
            .map_err(StorageError::backend)?;
        Ok(Box::new(PgSystemTransaction {
            session: Session::new(tx),
        }))
    }
}
