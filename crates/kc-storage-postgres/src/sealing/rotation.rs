use futures::{StreamExt, TryStreamExt, stream};
use kc_model::TenantId;
use kc_storage::{StorageError, StorageResult};
use sea_query::{Condition, Expr, ExprTrait};
use sqlx::PgPool;
use uuid::Uuid;

use super::data_keys::{Encryption, StoredDataKey, stored_data_keys, unknown_key};
use super::tenant::data_key_context;
use crate::binding::bound;
use crate::error::backend;
use crate::schema::DataKeys;
use crate::sql::{Run, col, update};
use crate::vocabulary::sealing::FIRST_DATA_KEY;

impl Encryption {
    /// Wraps `tenant`'s data keys that another key encryption key wrapped with the current
    /// one; returns how many.
    pub(crate) async fn rewrap(&self, pool: &PgPool, tenant: TenantId) -> StorageResult<u64> {
        let current = self.keys.current();
        let rewrapped: Vec<(StoredDataKey, Vec<u8>)> = stream::iter(
            stored_data_keys(pool, tenant)
                .await?
                .into_iter()
                .filter(|data_key| data_key.kek_id != current.id()),
        )
        .then(|data_key| async move {
            let context = data_key_context(tenant, data_key.version);
            let bytes = self
                .keys
                .named(&data_key.kek_id)
                .ok_or_else(|| unknown_key(&data_key))?
                .unwrap(&data_key.wrapped, &context)
                .await?;
            let wrapped = current.wrap(&bytes, &context).await?;
            Ok::<_, StorageError>((data_key, wrapped))
        })
        .try_collect()
        .await?;
        let mut tx = bound(pool, tenant).await?;
        let mut stored = 0_u64;
        for (data_key, wrapped) in rewrapped {
            let updated = update(
                vec![
                    (DataKeys::KekId, Expr::val(current.id())),
                    (DataKeys::Wrapped, Expr::val(wrapped)),
                ],
                Condition::all()
                    .add(col(DataKeys::TenantId).eq(Uuid::from(tenant)))
                    .add(col(DataKeys::Version).eq(data_key.version))
                    .add(col(DataKeys::KekId).eq(data_key.kek_id)),
            )
            .run(&mut tx)
            .await
            .map_err(backend)?
            .rows_affected();
            stored = stored.saturating_add(updated);
        }
        tx.commit().await.map_err(backend)?;
        self.forget(tenant);
        Ok(stored)
    }

    /// Adds a data key to `tenant`'s, newer than the others, so it seals from now on; returns
    /// its version.
    pub(crate) async fn add_data_key(&self, pool: &PgPool, tenant: TenantId) -> StorageResult<i32> {
        let version = stored_data_keys(pool, tenant)
            .await?
            .iter()
            .map(|data_key| data_key.version)
            .max()
            .map_or(FIRST_DATA_KEY, |newest| newest.saturating_add(1));
        let stored = self.store_new_data_key(pool, tenant, version).await?;
        self.forget(tenant);
        stored
            .then_some(version)
            .ok_or_else(|| StorageError::conflict(ADDED_MEANWHILE))
    }
}

/// Why adding a data key failed when another instance added the same version.
const ADDED_MEANWHILE: &str = "another data key was added meanwhile";
