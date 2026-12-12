use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use kc_crypto::SealingKey;
use kc_model::{EntityKind, TenantId};
use kc_storage::{KeyEncryptionKeys, StorageError, StorageResult};
use sea_query::{Condition, Expr, ExprTrait};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use super::tenant::{TenantSealing, data_key_context};
use super::unsealed::UnsealedSecrets;
use crate::binding::bound;
use crate::error::OpResult;
use crate::error::backend;
use crate::rows::value;
use crate::schema::DataKeys;
use crate::sql::{Run, col, insert_new, select};
use crate::vocabulary::sealing::{FIRST_DATA_KEY, UNWRAPPED_SECS, UNWRAPPED_TENANTS};

/// The key encryption keys, and the tenants' data keys, unwrapped for a while.
pub(crate) struct Encryption {
    pub(super) keys: KeyEncryptionKeys,
    unsealed: UnsealedSecrets,
    unwrapped: moka::sync::Cache<TenantId, Arc<TenantSealing>>,
}

impl fmt::Debug for Encryption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Encryption")
            .field("keys", &self.keys)
            .finish_non_exhaustive()
    }
}

/// A data key as stored: its version, the key encryption key that wrapped it, and its wrapped
/// bytes.
pub(super) struct StoredDataKey {
    pub(super) version: i32,
    pub(super) kek_id: String,
    pub(super) wrapped: Vec<u8>,
}

impl Encryption {
    pub(crate) fn new(keys: KeyEncryptionKeys, unsealed: UnsealedSecrets) -> Self {
        Self {
            keys,
            unsealed,
            unwrapped: moka::sync::Cache::builder()
                .max_capacity(UNWRAPPED_TENANTS)
                .time_to_live(Duration::from_secs(UNWRAPPED_SECS))
                .build(),
        }
    }

    /// The sealing of `tenant`'s secrets: its data keys, its first one made when it has none.
    /// Runs its own short transactions on `pool`, outside the one the sealing is for, so the
    /// sealing may be stale by the time that one begins: check it with [`Self::holds_newest`].
    pub(crate) async fn tenant_sealing(
        &self,
        pool: &PgPool,
        tenant: TenantId,
    ) -> StorageResult<Arc<TenantSealing>> {
        if let Some(sealing) = self.unwrapped.get(&tenant) {
            return Ok(sealing);
        }
        let stored = match stored_data_keys(pool, tenant).await? {
            stored if stored.is_empty() => {
                self.store_new_data_key(pool, tenant, FIRST_DATA_KEY)
                    .await?;
                stored_data_keys(pool, tenant).await?
            }
            stored => stored,
        };
        let sealing = Arc::new(self.unwrapped(tenant, stored).await?);
        self.unwrapped.insert(tenant, Arc::clone(&sealing));
        Ok(sealing)
    }

    /// Whether `sealing` seals with the newest data key of its tenant as `tx` sees the stored
    /// ones: none was added since, and the newest was not replaced, as by deleting the tenant
    /// and creating it anew.
    pub(crate) async fn holds_newest(
        &self,
        tx: &mut PgConnection,
        sealing: &TenantSealing,
    ) -> StorageResult<bool> {
        let rows = select(&[DataKeys::Version, DataKeys::Wrapped])
            .cond_where(
                Condition::all()
                    .add(col(DataKeys::TenantId).eq(Uuid::from(sealing.tenant)))
                    .add(col(DataKeys::Version).gte(sealing.newest)),
            )
            .to_owned()
            .fetch_all(tx)
            .await
            .map_err(backend)?;
        let newest = rows
            .iter()
            .map(|row| {
                Ok((
                    value::<i32>(row, DataKeys::Version)?,
                    value::<Vec<u8>>(row, DataKeys::Wrapped)?,
                ))
            })
            .collect::<OpResult<Vec<_>>>()
            .map_err(|failure| {
                failure.into_storage(EntityKind::Tenant, kc_storage::Access::Read)
            })?;
        Ok(matches!(
            newest.as_slice(),
            [(version, wrapped)] if *version == sealing.newest && *wrapped == sealing.newest_wrapped
        ))
    }

    /// Drops the data keys of `tenant` unwrapped so far: the next sealing reads them anew.
    pub(crate) fn forget(&self, tenant: TenantId) {
        self.unwrapped.invalidate(&tenant);
    }

    /// Wraps a new data key with the current key encryption key and stores it as `tenant`'s
    /// data key `version`; `false` when another instance stored that version first.
    pub(super) async fn store_new_data_key(
        &self,
        pool: &PgPool,
        tenant: TenantId,
        version: i32,
    ) -> StorageResult<bool> {
        let (_, bytes) = SealingKey::generate().map_err(StorageError::encryption)?;
        let current = self.keys.current();
        let wrapped = current
            .wrap(&bytes, &data_key_context(tenant, version))
            .await?;
        let mut tx = bound(pool, tenant).await?;
        let stored = insert_new([
            (DataKeys::TenantId, Expr::val(Uuid::from(tenant))),
            (DataKeys::Version, Expr::val(version)),
            (DataKeys::KekId, Expr::val(current.id())),
            (DataKeys::Wrapped, Expr::val(wrapped)),
        ])
        .map_err(|failure| failure.into_storage(EntityKind::Tenant, kc_storage::Access::Write))?
        .run(&mut tx)
        .await
        .map_err(|error| {
            if error
                .as_database_error()
                .is_some_and(sqlx::error::DatabaseError::is_foreign_key_violation)
            {
                StorageError::not_found(EntityKind::Tenant, tenant)
            } else {
                backend(error)
            }
        })?
        .rows_affected();
        tx.commit().await.map_err(backend)?;
        Ok(stored > 0)
    }

    /// `stored` unwrapped by the key encryption keys that wrapped them.
    async fn unwrapped(
        &self,
        tenant: TenantId,
        stored: Vec<StoredDataKey>,
    ) -> StorageResult<TenantSealing> {
        let mut keys = BTreeMap::new();
        let mut newest = None;
        for data_key in stored {
            let wrapping = self
                .keys
                .named(&data_key.kek_id)
                .ok_or_else(|| unknown_key(&data_key))?;
            let bytes = wrapping
                .unwrap(
                    &data_key.wrapped,
                    &data_key_context(tenant, data_key.version),
                )
                .await?;
            let key = SealingKey::from_bytes(&bytes).map_err(StorageError::encryption)?;
            keys.insert(data_key.version, key);
            newest = newest
                .filter(|(version, _)| *version > data_key.version)
                .or(Some((data_key.version, data_key.wrapped)));
        }
        let (newest, newest_wrapped) =
            newest.ok_or_else(|| StorageError::encryption("the tenant has no data key"))?;
        Ok(TenantSealing {
            tenant,
            newest,
            newest_wrapped,
            keys,
            unsealed: self.unsealed,
        })
    }
}

/// `data_key` is wrapped with a key encryption key that is not configured.
pub(super) fn unknown_key(data_key: &StoredDataKey) -> StorageError {
    StorageError::encryption(format!(
        "data key {} is wrapped with the key encryption key {}, which is not configured",
        data_key.version, data_key.kek_id
    ))
}

pub(super) async fn stored_data_keys(
    pool: &PgPool,
    tenant: TenantId,
) -> StorageResult<Vec<StoredDataKey>> {
    let mut tx = bound(pool, tenant).await?;
    let rows = select(&[DataKeys::Version, DataKeys::KekId, DataKeys::Wrapped])
        .cond_where(Condition::all().add(col(DataKeys::TenantId).eq(Uuid::from(tenant))))
        .to_owned()
        .fetch_all(&mut tx)
        .await
        .map_err(backend)?;
    tx.commit().await.map_err(backend)?;
    rows.iter()
        .map(|row| {
            Ok(StoredDataKey {
                version: value(row, DataKeys::Version)?,
                kek_id: value(row, DataKeys::KekId)?,
                wrapped: value(row, DataKeys::Wrapped)?,
            })
        })
        .collect::<OpResult<Vec<_>>>()
        .map_err(|failure| failure.into_storage(EntityKind::Tenant, kc_storage::Access::Read))
}
