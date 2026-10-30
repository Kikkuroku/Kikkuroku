//! Secrets at rest: a tenant's data keys seal the secrets its rows hold, and are stored only
//! wrapped by a key encryption key kept outside the database. Each storage operation runs with
//! the sealing of its transaction; the JSON its rows hold is (de)serialized within it.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use kc_crypto::{SealingKey, base64url, from_base64url};
use kc_model::{EntityKind, SealingError, Secret, SecretSealing, TenantId};
use kc_storage::{KeyEncryptionKeys, StorageError, StorageResult};
use sea_query::{Condition, Expr, ExprTrait};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::error::{Failure, OpResult};
use crate::rows::value;
use crate::schema::DataKeys;
use crate::set_local;
use crate::sql::{Run, col, insert_new, select};
use crate::vocabulary::sealing::{
    DATA_KEY_CONTEXT, FIRST_DATA_KEY, FORMAT, PREFIX, SEALED_CONTEXT, SEPARATOR, UNWRAPPED_SECS,
    UNWRAPPED_TENANTS,
};
use crate::vocabulary::setting;

tokio::task_local! {
    /// The sealing of the storage operation running.
    static SEALING: Arc<dyn SecretSealing>;
}

/// Runs `operation` with `sealing` for the secrets its rows hold.
pub(crate) async fn sealed_by<T>(
    sealing: Arc<dyn SecretSealing>,
    operation: impl Future<Output = T>,
) -> T {
    SEALING.scope(sealing, operation).await
}

/// Runs `serde` with the sealing of the storage operation running. A secret that does not seal
/// or open fails it as an encryption error, other failures as `failed` says. Outside a storage
/// operation no secret seals or opens, so none is stored unsealed by mistake; values without
/// secrets, such as query parameters, pass.
pub(crate) fn sealed_serde<T, E>(
    failed: fn(Box<dyn std::error::Error + Send + Sync>) -> sqlx::Error,
    serde: impl FnOnce() -> Result<T, E>,
) -> OpResult<T>
where
    E: std::error::Error + Send + Sync + 'static,
{
    let sealing = SEALING
        .try_with(Arc::clone)
        .unwrap_or_else(|_| Arc::new(Refusing(OUTSIDE_OPERATIONS)));
    let recording = Arc::new(Recording {
        sealing,
        failure: OnceLock::new(),
    });
    let result = kc_model::with_sealing(Arc::clone(&recording) as Arc<dyn SecretSealing>, serde);
    match (result, recording.failure.get()) {
        (Ok(value), _) => Ok(value),
        (Err(_), Some(failure)) => Err(Failure::Storage(StorageError::encryption(failure))),
        (Err(error), None) => Err(Failure::Sql(failed(Box::new(error)))),
    }
}

/// `secret` as a text column keeps it: sealed for the storage operation running.
pub(crate) fn sealed_text(secret: &Secret) -> OpResult<String> {
    match sealed_serde(sqlx::Error::Encode, || serde_json::to_value(secret))? {
        serde_json::Value::String(text) => Ok(text),
        _ => Err(Failure::Storage(StorageError::encryption(
            "a secret is stored as text",
        ))),
    }
}

/// The secret a text column keeps as `stored`, opened for the storage operation running.
pub(crate) fn opened_text(stored: String) -> OpResult<Secret> {
    sealed_serde(sqlx::Error::Decode, || {
        serde_json::from_value(serde_json::Value::String(stored))
    })
}

/// Passes on to `sealing`, keeping its first failure.
#[derive(Debug)]
struct Recording {
    sealing: Arc<dyn SecretSealing>,
    failure: OnceLock<SealingError>,
}

impl Recording {
    fn kept<T>(&self, result: Result<T, SealingError>) -> Result<T, SealingError> {
        result.inspect_err(|failure| {
            let _ = self.failure.set(failure.clone());
        })
    }
}

impl SecretSealing for Recording {
    fn seal(&self, secret: &str) -> Result<String, SealingError> {
        self.kept(self.sealing.seal(secret))
    }

    fn open(&self, stored: &str) -> Option<Result<String, SealingError>> {
        self.sealing.open(stored).map(|opened| self.kept(opened))
    }
}

/// Storage without key encryption keys: secrets are stored as they are, and sealed ones do not
/// open.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Unsealed;

impl SecretSealing for Unsealed {
    /// Refuses secrets that read as sealed ones, which would not open once read back.
    fn seal(&self, secret: &str) -> Result<String, SealingError> {
        if secret.starts_with(PREFIX) {
            return Err(SealingError::new(
                "a secret that reads as a sealed one is stored only sealed",
            ));
        }
        Ok(secret.to_owned())
    }

    fn open(&self, stored: &str) -> Option<Result<String, SealingError>> {
        stored.starts_with(PREFIX).then(|| {
            Err(SealingError::new(
                "the secret is sealed, but the storage has no key encryption key",
            ))
        })
    }
}

/// Where no secrets belong, for the reason it holds: no secret is stored, and a sealed one
/// does not open.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Refusing(pub(crate) &'static str);

/// Why transactions bound to no tenant refuse secrets.
pub(crate) const NO_TENANT: &str = "transactions bound to no tenant hold no secrets";
/// Why serialization outside storage operations refuses secrets.
const OUTSIDE_OPERATIONS: &str = "secrets are sealed within storage operations only";

impl SecretSealing for Refusing {
    fn seal(&self, _: &str) -> Result<String, SealingError> {
        Err(SealingError::new(self.0))
    }

    fn open(&self, stored: &str) -> Option<Result<String, SealingError>> {
        stored
            .starts_with(PREFIX)
            .then(|| Err(SealingError::new(self.0)))
    }
}

/// The data keys of one tenant: the newest seals, each opens what it sealed.
pub(crate) struct TenantSealing {
    tenant: TenantId,
    newest: i32,
    /// The newest data key as stored, which tells it from a data key replacing it.
    newest_wrapped: Vec<u8>,
    keys: BTreeMap<i32, SealingKey>,
}

impl fmt::Debug for TenantSealing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TenantSealing")
            .field("tenant", &self.tenant)
            .field("newest", &self.newest)
            .field("versions", &self.keys.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl SecretSealing for TenantSealing {
    fn seal(&self, secret: &str) -> Result<String, SealingError> {
        let key = self
            .keys
            .get(&self.newest)
            .ok_or_else(|| SealingError::new("the tenant has no data key"))?;
        let sealed = key
            .seal(secret.as_bytes(), &sealed_context(self.tenant, self.newest))
            .map_err(|error| SealingError::new(error.to_string()))?;
        Ok([
            PREFIX,
            FORMAT,
            SEPARATOR,
            &self.newest.to_string(),
            SEPARATOR,
            &base64url(&sealed),
        ]
        .concat())
    }

    fn open(&self, stored: &str) -> Option<Result<String, SealingError>> {
        stored
            .strip_prefix(PREFIX)
            .map(|sealed| self.opened(sealed))
    }
}

impl TenantSealing {
    /// The secret `sealed`, the part after the prefix, holds.
    fn opened(&self, sealed: &str) -> Result<String, SealingError> {
        let mut parts = sealed.splitn(3, SEPARATOR);
        let (Some(format), Some(version), Some(payload)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return Err(SealingError::new("the sealed secret is malformed"));
        };
        if format != FORMAT {
            return Err(SealingError::new(format!(
                "the secret is sealed in the unknown format {format}"
            )));
        }
        let version: i32 = version
            .parse()
            .map_err(|_| SealingError::new("the sealed secret names no data key"))?;
        let key = self.keys.get(&version).ok_or_else(|| {
            SealingError::new(format!(
                "the secret is sealed with data key {version}, which the tenant does not have"
            ))
        })?;
        let sealed = from_base64url(payload)
            .map_err(|_| SealingError::new("the sealed secret is malformed"))?;
        let opened = key
            .open(&sealed, &sealed_context(self.tenant, version))
            .map_err(|_| {
                SealingError::new("the sealed secret does not open: another tenant's, or changed")
            })?;
        String::from_utf8(opened.to_vec())
            .map_err(|_| SealingError::new("the sealed secret is no text"))
    }
}

/// What a secret of `tenant` sealed with its data key `version` is bound to.
fn sealed_context(tenant: TenantId, version: i32) -> Vec<u8> {
    [
        SEALED_CONTEXT,
        SEPARATOR,
        FORMAT,
        SEPARATOR,
        &tenant.to_string(),
        SEPARATOR,
        &version.to_string(),
    ]
    .concat()
    .into_bytes()
}

/// What `tenant`'s data key `version` is wrapped for.
fn data_key_context(tenant: TenantId, version: i32) -> Vec<u8> {
    [
        DATA_KEY_CONTEXT,
        SEPARATOR,
        FORMAT,
        SEPARATOR,
        &tenant.to_string(),
        SEPARATOR,
        &version.to_string(),
    ]
    .concat()
    .into_bytes()
}

/// The key encryption keys, and the tenants' data keys, unwrapped for a while.
pub(crate) struct Encryption {
    keys: KeyEncryptionKeys,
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
struct StoredDataKey {
    version: i32,
    kek_id: String,
    wrapped: Vec<u8>,
}

impl Encryption {
    pub(crate) fn new(keys: KeyEncryptionKeys) -> Self {
        Self {
            keys,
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
                self.add_first_data_key(pool, tenant).await?;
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
            .map_err(StorageError::backend)?;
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
    /// first, unless another instance stored one first.
    async fn add_first_data_key(&self, pool: &PgPool, tenant: TenantId) -> StorageResult<()> {
        let (_, bytes) = SealingKey::generate().map_err(StorageError::encryption)?;
        let current = self.keys.current();
        let wrapped = current
            .wrap(&bytes, &data_key_context(tenant, FIRST_DATA_KEY))
            .await?;
        let mut tx = tenant_bound(pool, tenant).await?;
        insert_new([
            (DataKeys::TenantId, Expr::val(Uuid::from(tenant))),
            (DataKeys::Version, Expr::val(FIRST_DATA_KEY)),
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
                StorageError::backend(error)
            }
        })?;
        tx.commit().await.map_err(StorageError::backend)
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
            let wrapping = self.keys.named(&data_key.kek_id).ok_or_else(|| {
                StorageError::encryption(format!(
                    "data key {} is wrapped with the key encryption key {}, which is not configured",
                    data_key.version, data_key.kek_id
                ))
            })?;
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
        })
    }
}

/// A transaction on `pool` bound to `tenant`, as row-level security asks.
async fn tenant_bound(
    pool: &PgPool,
    tenant: TenantId,
) -> StorageResult<sqlx::Transaction<'static, sqlx::Postgres>> {
    let mut tx = pool.begin().await.map_err(StorageError::backend)?;
    set_local(setting::TENANT_ID, &Uuid::from(tenant).to_string())
        .run(&mut tx)
        .await
        .map_err(StorageError::backend)?;
    Ok(tx)
}

async fn stored_data_keys(pool: &PgPool, tenant: TenantId) -> StorageResult<Vec<StoredDataKey>> {
    let mut tx = tenant_bound(pool, tenant).await?;
    let rows = select(&[DataKeys::Version, DataKeys::KekId, DataKeys::Wrapped])
        .cond_where(Condition::all().add(col(DataKeys::TenantId).eq(Uuid::from(tenant))))
        .to_owned()
        .fetch_all(&mut tx)
        .await
        .map_err(StorageError::backend)?;
    tx.commit().await.map_err(StorageError::backend)?;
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

#[cfg(test)]
mod tests {
    use kc_storage::ErrorKind;

    use super::*;

    fn kind<T>(result: OpResult<T>) -> Option<ErrorKind> {
        result.err().map(|failure| {
            failure
                .into_storage(EntityKind::Realm, kc_storage::Access::Read)
                .kind()
        })
    }

    fn written(value: &impl serde::Serialize) -> OpResult<serde_json::Value> {
        sealed_serde(sqlx::Error::Encode, || serde_json::to_value(value))
    }

    #[test]
    fn outside_storage_operations_only_values_without_secrets_pass() {
        assert!(written(&["a kind"]).is_ok());
        assert_eq!(
            kind(written(&Secret::new("hunter2"))),
            Some(ErrorKind::Encryption)
        );
    }

    #[tokio::test]
    async fn storage_without_keys_keeps_secrets_open_and_refuses_sealed_ones() {
        let sealing: Arc<dyn SecretSealing> = Arc::new(Unsealed);
        sealed_by(sealing, async {
            assert_eq!(
                written(&Secret::new("hunter2")).unwrap(),
                serde_json::json!("hunter2")
            );
            let read = sealed_serde(sqlx::Error::Decode, || {
                serde_json::from_value::<Secret>(serde_json::json!("$kc-sealed$v1$1$AAAA"))
            });
            assert_eq!(kind(read), Some(ErrorKind::Encryption));
            assert_eq!(
                kind(written(&Secret::new("$kc-sealed$v1$1$AAAA"))),
                Some(ErrorKind::Encryption),
                "a secret reading as a sealed one would not open again"
            );
        })
        .await;
    }
}
