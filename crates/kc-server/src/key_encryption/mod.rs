//! The key encryption keys the configuration names: key files, and keys of Transit engines, AWS
//! KMS, Google Cloud KMS and Azure Key Vault.

mod answer;
mod aws;
mod azure;
mod failure;
mod file;
mod gcp;
mod tokens;
mod transit;
mod trust;

use std::collections::BTreeSet;
use std::sync::Arc;

use futures::future::try_join_all;
use kc_crypto::random_bytes;
use kc_storage::{KeyEncryptionKey, KeyEncryptionKeys, StorageError, StorageResult};

use self::aws::AwsKmsKey;
use self::azure::AzureKeyVaultKey;
use self::file::FileKey;
use self::gcp::GcpKmsKey;
use self::transit::TransitKey;
use crate::config::{EncryptionConfig, KeyConfig, KeySource};

/// What the current key wraps and unwraps at startup to show it works.
const PROBE_CONTEXT: &[u8] = b"kc-key-encryption-probe";
const PROBE_BYTES: usize = 32;

/// The key encryption keys `config` names, once the current one wrapped and unwrapped a random
/// key.
pub async fn key_encryption_keys(config: &EncryptionConfig) -> StorageResult<KeyEncryptionKeys> {
    let mut seen = BTreeSet::new();
    if let Some(repeated) = [&config.key]
        .into_iter()
        .chain(&config.previous)
        .find(|key| !seen.insert(&key.id))
    {
        return Err(StorageError::encryption(format!(
            "the key encryption key {} is configured twice",
            repeated.id
        )));
    }
    let current = probed(key(&config.key).await?).await?;
    let previous = try_join_all(config.previous.iter().map(key)).await?;
    Ok(previous.into_iter().fold(
        KeyEncryptionKeys::new(current),
        KeyEncryptionKeys::with_previous,
    ))
}

async fn key(config: &KeyConfig) -> StorageResult<Arc<dyn KeyEncryptionKey>> {
    Ok(match &config.source {
        KeySource::File { file } => Arc::new(FileKey::read(&config.id, file).await?),
        KeySource::Transit { transit } => Arc::new(TransitKey::new(&config.id, transit).await?),
        KeySource::AwsKms { aws_kms } => Arc::new(AwsKmsKey::new(&config.id, aws_kms).await?),
        KeySource::GcpKms { gcp_kms } => Arc::new(GcpKmsKey::new(&config.id, gcp_kms).await?),
        KeySource::AzureKeyVault { azure_key_vault } => {
            Arc::new(AzureKeyVaultKey::new(&config.id, azure_key_vault).await?)
        }
    })
}

/// `key`, once it wrapped a random key and unwrapped it again.
async fn probed(key: Arc<dyn KeyEncryptionKey>) -> StorageResult<Arc<dyn KeyEncryptionKey>> {
    let probe = random_bytes(PROBE_BYTES).map_err(StorageError::encryption)?;
    let wrapped = key.wrap(&probe, PROBE_CONTEXT).await?;
    let unwrapped = key.unwrap(&wrapped, PROBE_CONTEXT).await?;
    if unwrapped.as_slice() == probe.as_slice() {
        Ok(key)
    } else {
        Err(StorageError::encryption(format!(
            "the key encryption key {} unwrapped another key than it wrapped",
            key.id()
        )))
    }
}
