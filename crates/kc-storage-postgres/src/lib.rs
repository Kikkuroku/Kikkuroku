#![cfg_attr(
    test,
    allow(clippy::arithmetic_side_effects, reason = "tests fail by panicking")
)]

mod binding;
mod error;
mod instant;
mod invalidation;
mod isolation;
mod migrations;
mod pool;
mod rekeying;
mod repos;
mod rows;
mod schema;
mod sealing;
mod session;
mod sql;
mod tx;
pub mod vocabulary;

use std::sync::Arc;

use async_trait::async_trait;
use kc_model::{EntityKind, SecretSealing, TenantContext, TenantId};
use kc_storage::{
    Access, KeyEncryptionKeys, PoolStats, StorageError, StorageObserver, StorageResult, Store,
    SystemTransaction, TenantTransaction, Unobserved,
};
use sea_query::{Condition, ExprTrait, Func, Query, SelectStatement};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::binding::bound_repeatable;
use crate::error::backend;
use crate::schema::{Function, Tenants};
use crate::sealing::{Encryption, NO_TENANT, Refusing, Unsealed};
use crate::session::{Opened, Opener, Session};
use crate::sql::{Run, col, has_rows};
use crate::tx::{PgSystemTransaction, PgTenantTransaction};
use crate::vocabulary::setting;

pub use crate::invalidation::{Liveness, PgInvalidationBus};
pub use crate::isolation::IsolationBypassed;
pub use crate::migrations::SchemaMismatch;
pub use crate::pool::PoolSettings;
pub use crate::sealing::UnsealedSecrets;

/// `set_config(name, value, true)`: a setting that ends with the transaction.
pub(crate) fn set_local(name: &str, value: &str) -> SelectStatement {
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
    encryption: Option<Arc<Encryption>>,
}

impl PgStore {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            observer: Arc::new(Unobserved),
            encryption: None,
        }
    }

    /// The store, sealing the secrets of each tenant's rows with the tenant's data keys, which
    /// `keys` wrap. Without, secrets are stored as they are, and sealed ones do not open. With,
    /// a stored secret that is not sealed is read as `unsealed` says.
    #[must_use]
    pub fn with_encryption(self, keys: KeyEncryptionKeys, unsealed: UnsealedSecrets) -> Self {
        Self {
            encryption: Some(Arc::new(Encryption::new(keys, unsealed))),
            ..self
        }
    }

    /// The store, reporting the time of every transaction begin, operation and commit to
    /// `observer`.
    #[must_use]
    pub fn with_observer(self, observer: Arc<dyn StorageObserver>) -> Self {
        Self { observer, ..self }
    }

    /// A store over a new pool of connections to `url`; a database that cannot be reached
    /// now is `Unavailable`.
    pub async fn connect(url: &str, settings: &PoolSettings) -> StorageResult<Self> {
        pool::connect(url, settings).await.map(Self::new)
    }

    /// Applies the migrations of this build that are not applied yet, one instance at a time;
    /// migrations of newer builds already applied are tolerated (expand and contract).
    pub async fn migrate(&self) -> StorageResult<()> {
        migrations::apply(&self.pool).await
    }

    /// Fails unless every migration of this build is applied with the contents it has here
    /// ([`SchemaMismatch`]); writes nothing.
    pub async fn verify_schema(&self) -> StorageResult<()> {
        migrations::verify(&self.pool).await
    }

    /// Fails when the connected role bypasses row-level security ([`IsolationBypassed`]): a
    /// superuser or a `BYPASSRLS` role. Needs the migrated schema; writes nothing.
    pub async fn verify_isolation(&self) -> StorageResult<()> {
        isolation::verify(&self.pool).await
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

    async fn open_tenant(&self, tenant: TenantId) -> StorageResult<Opened> {
        let (tx, sealing) = match &self.encryption {
            Some(encryption) => self.begin_sealed(encryption, tenant).await?,
            None => (
                self.begin_existing(tenant).await?,
                Arc::new(Unsealed) as Arc<dyn SecretSealing>,
            ),
        };
        Ok(Opened::new(tx, sealing))
    }

    /// A transaction bound to `tenant`, when it exists.
    async fn begin_existing(
        &self,
        tenant: TenantId,
    ) -> StorageResult<Transaction<'static, Postgres>> {
        let mut tx = bound_repeatable(&self.pool, tenant).await?;
        has_rows::<Tenants>(
            &mut tx,
            Condition::all().add(col(Tenants::Id).eq(Uuid::from(tenant))),
        )
        .await
        .map_err(|failure| failure.into_storage(EntityKind::Tenant, Access::Read))?
        .then_some(tx)
        .ok_or_else(|| StorageError::not_found(EntityKind::Tenant, tenant))
    }

    /// A transaction bound to `tenant`, with the sealing of its newest data key. A data key
    /// exists only while its tenant does, so the tenant exists when the data key does.
    async fn begin_sealed(
        &self,
        encryption: &Encryption,
        tenant: TenantId,
    ) -> StorageResult<(Transaction<'static, Postgres>, Arc<dyn SecretSealing>)> {
        if let Some(began) = self.begin_with_newest(encryption, tenant).await? {
            return Ok(began);
        }
        encryption.forget(tenant);
        self.begin_with_newest(encryption, tenant)
            .await?
            .ok_or_else(|| StorageError::conflict("the tenant's data keys changed meanwhile"))
    }

    /// A transaction bound to `tenant` with the sealing of its data keys, unless the sealing
    /// holds no longer the newest one.
    async fn begin_with_newest(
        &self,
        encryption: &Encryption,
        tenant: TenantId,
    ) -> StorageResult<Option<(Transaction<'static, Postgres>, Arc<dyn SecretSealing>)>> {
        let sealing = encryption.tenant_sealing(&self.pool, tenant).await?;
        let mut tx = bound_repeatable(&self.pool, tenant).await?;
        if encryption.holds_newest(&mut tx, &sealing).await? {
            return Ok(Some((tx, sealing)));
        }
        tx.rollback().await.map_err(backend)?;
        Ok(None)
    }

    async fn open_system(&self) -> StorageResult<Opened> {
        let mut tx = self.pool.begin().await.map_err(backend)?;
        set_local(setting::SYSTEM, setting::ON)
            .run(&mut tx)
            .await
            .map_err(backend)?;
        let sealing: Arc<dyn SecretSealing> = match &self.encryption {
            Some(_) => Arc::new(Refusing(NO_TENANT)),
            None => Arc::new(Unsealed),
        };
        Ok(Opened::new(tx, sealing))
    }

    fn session(&self, tenant: Option<TenantId>) -> Session {
        let store = self.clone();
        let opener: Opener = Box::new(move || {
            let store = store.clone();
            Box::pin(async move {
                match tenant {
                    Some(tenant) => store.open_tenant(tenant).await,
                    None => store.open_system().await,
                }
            })
        });
        Session::new(opener, Arc::clone(&self.observer), tenant)
    }
}

#[async_trait]
impl Store for PgStore {
    async fn begin(&self, tenant: TenantContext) -> StorageResult<Box<dyn TenantTransaction>> {
        Ok(Box::new(PgTenantTransaction::new(
            tenant,
            self.session(Some(tenant.tenant_id())),
        )))
    }

    async fn begin_system(&self) -> StorageResult<Box<dyn SystemTransaction>> {
        Ok(Box::new(PgSystemTransaction {
            session: self.session(None),
        }))
    }
}
