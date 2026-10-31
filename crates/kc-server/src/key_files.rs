//! Key encryption keys read from files.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use futures::future::try_join_all;
use kc_crypto::{SealingKey, Zeroizing, from_base64};
use kc_storage::{KeyEncryptionKey, KeyEncryptionKeys, StorageError, StorageResult};

use crate::config::{EncryptionConfig, KeyFileConfig, KeyId};

/// The permission bits of a file's mode.
#[cfg(unix)]
const PERMISSIONS: u32 = 0o777;
/// The permission bits granting access to the file's group.
#[cfg(unix)]
const GROUP_ACCESS: u32 = 0o070;
/// The permission bits granting access to everyone else.
#[cfg(unix)]
const OTHERS_ACCESS: u32 = 0o007;
#[cfg(unix)]
const ROOT: u32 = 0;

/// The key encryption keys `config` names, read from their files.
pub(crate) async fn key_encryption_keys(
    config: &EncryptionConfig,
) -> StorageResult<KeyEncryptionKeys> {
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
    let current = FileKey::read(&config.key).await?;
    let previous = try_join_all(config.previous.iter().map(FileKey::read)).await?;
    Ok(previous
        .into_iter()
        .fold(KeyEncryptionKeys::new(Arc::new(current)), |keys, key| {
            keys.with_previous(Arc::new(key))
        }))
}

/// A key encryption key from a file holding the base64 of its bytes. Wraps data keys with
/// AES-256-GCM-SIV, bound to the context they are wrapped for.
struct FileKey {
    id: KeyId,
    key: SealingKey,
}

impl FileKey {
    /// The key `config` names; warns when others than the file's owner may access the file.
    async fn read(config: &KeyFileConfig) -> StorageResult<Self> {
        let unreadable = |reason: &dyn fmt::Display| {
            StorageError::encryption(format!(
                "the key encryption key {} in {}: {reason}",
                config.id,
                config.file.display()
            ))
        };
        warn_when_shared(config).await;
        let text = Zeroizing::new(
            tokio::fs::read_to_string(&config.file)
                .await
                .map_err(|error| unreadable(&error))?,
        );
        let bytes = Zeroizing::new(from_base64(text.trim()).map_err(|error| unreadable(&error))?);
        let key = SealingKey::from_bytes(&bytes).map_err(|error| unreadable(&error))?;
        Ok(Self {
            id: config.id.clone(),
            key,
        })
    }
}

#[cfg(unix)]
async fn warn_when_shared(config: &KeyFileConfig) {
    use std::os::unix::fs::PermissionsExt;

    use std::os::unix::fs::MetadataExt;

    let shared = tokio::fs::metadata(&config.file)
        .await
        .ok()
        .map(|metadata| (metadata.permissions().mode() & PERMISSIONS, metadata.uid()))
        .filter(|(mode, owner)| shared(*mode, *owner))
        .map(|(mode, _)| mode);
    if let Some(mode) = shared {
        tracing::warn!(
            key = %config.id,
            file = %config.file.display(),
            mode = format_args!("{mode:o}"),
            "others than its owner may access the key encryption key file"
        );
    }
}

/// Whether a file with `mode` owned by `owner` grants access beyond its owner: to everyone, or
/// to its group unless root owns it.
#[cfg(unix)]
fn shared(mode: u32, owner: u32) -> bool {
    mode & OTHERS_ACCESS != 0 || (mode & GROUP_ACCESS != 0 && owner != ROOT)
}

#[cfg(not(unix))]
async fn warn_when_shared(_: &KeyFileConfig) {}

impl fmt::Debug for FileKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileKey")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl KeyEncryptionKey for FileKey {
    fn id(&self) -> &str {
        self.id.as_str()
    }

    async fn wrap(&self, data_key: &[u8], context: &[u8]) -> StorageResult<Vec<u8>> {
        self.key
            .seal(data_key, context)
            .map_err(StorageError::encryption)
    }

    async fn unwrap(&self, wrapped: &[u8], context: &[u8]) -> StorageResult<Zeroizing<Vec<u8>>> {
        self.key
            .open(wrapped, context)
            .map_err(StorageError::encryption)
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use kc_storage::ErrorKind;
    use uuid::Uuid;

    use super::*;

    const CONTEXT: &[u8] = b"kc-data-key$v1$tenant$1";
    const DATA_KEY: &[u8] = &[7; 32];
    /// The base64 of 32 bytes, as `openssl rand -base64 32` writes it.
    const KEY_FILE: &str = "q83vASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4k=\n";
    const OTHER_KEY_FILE: &str = "ASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8=";

    /// A directory of its own for each test.
    async fn directory() -> PathBuf {
        let directory = std::env::temp_dir().join(Uuid::now_v7().to_string());
        tokio::fs::create_dir(&directory).await.unwrap();
        directory
    }

    async fn key_file(directory: &Path, id: &str, text: &str) -> KeyFileConfig {
        let file = directory.join(id);
        tokio::fs::write(&file, text).await.unwrap();
        KeyFileConfig {
            id: KeyId::try_from(id.to_owned()).unwrap(),
            file,
        }
    }

    #[cfg(unix)]
    #[test]
    fn group_access_is_shared_unless_root_owns_the_file() {
        const OWNER: u32 = 1000;
        assert!(!shared(0o600, OWNER));
        assert!(!shared(0o400, OWNER));
        assert!(shared(0o640, OWNER));
        assert!(shared(0o604, OWNER));
        assert!(!shared(0o440, ROOT), "a secret mounted for the pod's group");
        assert!(shared(0o444, ROOT));
    }

    fn refusal(result: StorageResult<KeyEncryptionKeys>) -> String {
        let error = result.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Encryption);
        error.to_string()
    }

    #[tokio::test]
    async fn keys_wrap_and_unwrap_data_keys_for_their_context() {
        let directory = directory().await;
        let config = EncryptionConfig {
            key: key_file(&directory, "current", KEY_FILE).await,
            previous: vec![key_file(&directory, "before", OTHER_KEY_FILE).await],
        };
        let keys = key_encryption_keys(&config).await.unwrap();
        assert_eq!(keys.current().id(), "current");
        let wrapped = keys.current().wrap(DATA_KEY, CONTEXT).await.unwrap();
        assert_eq!(
            keys.current()
                .unwrap(&wrapped, CONTEXT)
                .await
                .unwrap()
                .as_slice(),
            DATA_KEY
        );
        assert!(
            keys.current().unwrap(&wrapped, b"another").await.is_err(),
            "another context"
        );
        let before = keys.named("before").unwrap();
        assert!(
            before.unwrap(&wrapped, CONTEXT).await.is_err(),
            "another key"
        );

        let reread = key_encryption_keys(&config).await.unwrap();
        assert_eq!(
            reread
                .current()
                .unwrap(&wrapped, CONTEXT)
                .await
                .unwrap()
                .as_slice(),
            DATA_KEY,
            "the same file, the same key"
        );
        tokio::fs::remove_dir_all(directory).await.unwrap();
    }

    #[tokio::test]
    async fn unusable_key_files_and_repeated_ids_are_refused() {
        let directory = directory().await;
        let keyed = |key| EncryptionConfig {
            key,
            previous: Vec::new(),
        };
        let short = key_file(&directory, "short", "AAECAwQFBgcICQoLDA0ODw==").await;
        assert!(refusal(key_encryption_keys(&keyed(short)).await).contains("short"));
        let garbled = key_file(&directory, "garbled", "not base64!").await;
        assert!(!refusal(key_encryption_keys(&keyed(garbled)).await).contains("not base64"));
        let missing = KeyFileConfig {
            file: directory.join("missing"),
            ..key_file(&directory, "missing-key", KEY_FILE).await
        };
        refusal(key_encryption_keys(&keyed(missing)).await);

        let current = key_file(&directory, "current", KEY_FILE).await;
        let repeated = EncryptionConfig {
            previous: vec![KeyFileConfig {
                file: directory.join("other"),
                ..current.clone()
            }],
            key: current,
        };
        assert!(refusal(key_encryption_keys(&repeated).await).contains("twice"));
        tokio::fs::remove_dir_all(directory).await.unwrap();
    }
}
