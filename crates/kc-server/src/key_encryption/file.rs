//! Key encryption keys read from files.

use std::fmt;
use std::path::Path;

use async_trait::async_trait;
use kc_crypto::{SealingKey, Zeroizing, from_base64};
use kc_storage::{KeyEncryptionKey, StorageError, StorageResult};

use crate::config::KeyId;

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

/// A key encryption key from a file holding the base64 of its bytes. Wraps data keys with
/// AES-256-GCM-SIV, bound to the context they are wrapped for.
pub(super) struct FileKey {
    id: KeyId,
    key: SealingKey,
}

impl FileKey {
    /// The key `id` in `file`; warns when others than the file's owner may access the file.
    pub(super) async fn read(id: &KeyId, file: &Path) -> StorageResult<Self> {
        let unreadable = |reason: &dyn fmt::Display| {
            StorageError::encryption(format!(
                "the key encryption key {id} in {}: {reason}",
                file.display()
            ))
        };
        warn_when_shared(id, file).await;
        let text = Zeroizing::new(
            tokio::fs::read_to_string(file)
                .await
                .map_err(|error| unreadable(&error))?,
        );
        let bytes = Zeroizing::new(from_base64(text.trim()).map_err(|error| unreadable(&error))?);
        let key = SealingKey::from_bytes(&bytes).map_err(|error| unreadable(&error))?;
        Ok(Self {
            id: id.clone(),
            key,
        })
    }
}

#[cfg(unix)]
async fn warn_when_shared(id: &KeyId, file: &Path) {
    use std::os::unix::fs::PermissionsExt;

    use std::os::unix::fs::MetadataExt;

    let shared = tokio::fs::metadata(file)
        .await
        .ok()
        .map(|metadata| (metadata.permissions().mode() & PERMISSIONS, metadata.uid()))
        .filter(|(mode, owner)| shared(*mode, *owner))
        .map(|(mode, _)| mode);
    if let Some(mode) = shared {
        tracing::warn!(
            key = %id,
            file = %file.display(),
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
async fn warn_when_shared(_: &KeyId, _: &Path) {}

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
    use std::path::PathBuf;

    use kc_storage::{ErrorKind, KeyEncryptionKeys};
    use uuid::Uuid;

    use super::*;
    use crate::config::{EncryptionConfig, KeyConfig, KeySource};
    use crate::key_encryption::key_encryption_keys;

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

    fn key(id: &str, file: PathBuf) -> KeyConfig {
        KeyConfig {
            id: KeyId::try_from(id.to_owned()).unwrap(),
            source: KeySource::File { file },
        }
    }

    async fn key_file(directory: &Path, id: &str, text: &str) -> KeyConfig {
        let file = directory.join(id);
        tokio::fs::write(&file, text).await.unwrap();
        key(id, file)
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
            accept_unsealed: false,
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
            accept_unsealed: false,
        };
        let short = key_file(&directory, "short", "AAECAwQFBgcICQoLDA0ODw==").await;
        assert!(refusal(key_encryption_keys(&keyed(short)).await).contains("short"));
        let garbled = key_file(&directory, "garbled", "not base64!").await;
        assert!(!refusal(key_encryption_keys(&keyed(garbled)).await).contains("not base64"));
        let missing = key("missing-key", directory.join("missing"));
        refusal(key_encryption_keys(&keyed(missing)).await);

        let current = key_file(&directory, "current", KEY_FILE).await;
        let repeated = EncryptionConfig {
            previous: vec![key("current", directory.join("other"))],
            accept_unsealed: false,
            key: current,
        };
        assert!(refusal(key_encryption_keys(&repeated).await).contains("twice"));
        tokio::fs::remove_dir_all(directory).await.unwrap();
    }
}
