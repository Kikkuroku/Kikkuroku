//! Secrets at rest: a tenant's data keys seal the secrets its rows hold, and are stored only
//! wrapped by a key encryption key kept outside the database. Each storage operation runs with
//! the sealing of its transaction; the JSON its rows hold is (de)serialized within it.

mod data_keys;
mod keyless;
mod purpose;
mod reseal;
mod rotation;
mod tenant;
mod unsealed;

use std::sync::{Arc, OnceLock};

use kc_model::{SealingError, Secret, SecretSealing};
use kc_storage::StorageError;

use crate::error::{Failure, OpResult};

pub(crate) use self::data_keys::Encryption;
use self::keyless::OUTSIDE_OPERATIONS;
pub(crate) use self::keyless::{NO_TENANT, Refusing, Unsealed};
pub(crate) use self::purpose::{Purpose, RowKey};
pub(crate) use self::reseal::{JsonColumn, SecretColumn, TextColumn};
pub use self::unsealed::UnsealedSecrets;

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

/// [`sealed_serde`] for the secrets of the column `purpose` names: they are sealed for it and
/// open only there.
pub(crate) fn sealed_serde_for<T, E>(
    purpose: Purpose,
    failed: fn(Box<dyn std::error::Error + Send + Sync>) -> sqlx::Error,
    serde: impl FnOnce() -> Result<T, E>,
) -> OpResult<T>
where
    E: std::error::Error + Send + Sync + 'static,
{
    purpose.scope(|| sealed_serde(failed, serde))
}

/// `secret` as the text column of `purpose` keeps it: sealed for the storage operation running.
pub(crate) fn sealed_text(purpose: Purpose, secret: &Secret) -> OpResult<String> {
    match sealed_serde_for(purpose, sqlx::Error::Encode, || {
        serde_json::to_value(secret)
    })? {
        serde_json::Value::String(text) => Ok(text),
        _ => Err(Failure::Storage(StorageError::encryption(
            "a secret is stored as text",
        ))),
    }
}

/// The secret the text column of `purpose` keeps as `stored`, opened for the storage operation
/// running.
pub(crate) fn opened_text(purpose: Purpose, stored: String) -> OpResult<Secret> {
    sealed_serde_for(purpose, sqlx::Error::Decode, || {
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

#[cfg(test)]
mod tests {
    use kc_model::EntityKind;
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
