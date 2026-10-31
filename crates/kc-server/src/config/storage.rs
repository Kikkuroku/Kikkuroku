use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use kc_model::Secret;
use serde::{Deserialize, Serialize};

use super::{defaults, reference};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StorageConfig {
    Memory,
    Postgres {
        #[serde(deserialize_with = "reference::secret")]
        url: Secret,
        /// Sealing the secrets rows hold; `None` stores them as they are.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        encryption: Option<EncryptionConfig>,
    },
}

/// The key encryption keys wrapping the data keys that seal secrets at rest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptionConfig {
    /// Wraps new data keys.
    pub key: KeyFileConfig,
    /// Keys that wrapped data keys before `key`, unwrapping those still.
    #[serde(default)]
    pub previous: Vec<KeyFileConfig>,
}

/// A key encryption key read at startup from a file holding the base64 of its 32 bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyFileConfig {
    pub id: KeyId,
    pub file: PathBuf,
}

/// Names a key encryption key next to every data key it wraps, so a key keeps its id: up to
/// [`MAX_KEY_ID_CHARS`] printable ASCII characters other than space.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct KeyId(String);

impl KeyId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for KeyId {
    type Error = String;

    fn try_from(id: String) -> Result<Self, Self::Error> {
        let printable = !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_graphic());
        if !printable {
            return Err(UNPRINTABLE_KEY_ID.to_owned());
        }
        if id.len() > MAX_KEY_ID_CHARS {
            return Err(format!("{LONG_KEY_ID} {MAX_KEY_ID_CHARS} characters"));
        }
        Ok(Self(id))
    }
}

impl From<KeyId> for String {
    fn from(id: KeyId) -> Self {
        id.0
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The most characters of a [`KeyId`].
pub const MAX_KEY_ID_CHARS: usize = 128;
const UNPRINTABLE_KEY_ID: &str =
    "a key id is printable ASCII characters other than space, at least one";
const LONG_KEY_ID: &str = "a key id has at most";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheConfig {
    pub max_entries: u64,
    /// Upper bound for staleness when an invalidation from another instance is lost.
    pub ttl_secs: u64,
    /// Unset: the storage's own (see [`StorageConfig::invalidation`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalidation: Option<CacheInvalidation>,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            max_entries: defaults::CACHE_MAX_ENTRIES,
            ttl_secs: defaults::CACHE_TTL_SECS,
            invalidation: None,
        }
    }
}

/// How the instances sharing a storage tell each other about committed configuration changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheInvalidation {
    /// Within this process only: a single instance.
    Local,
    /// PostgreSQL `LISTEN/NOTIFY` on the storage database; needs the `postgres` storage.
    Postgres,
}

impl StorageConfig {
    /// How caches over this storage are invalidated unless configured otherwise: through
    /// PostgreSQL, which several instances share, and within the process for the memory
    /// storage, which serves only its own.
    pub const fn invalidation(&self) -> CacheInvalidation {
        match self {
            Self::Memory => CacheInvalidation::Local,
            Self::Postgres { .. } => CacheInvalidation::Postgres,
        }
    }
}

impl From<CacheConfig> for kc_cache::CacheConfig {
    fn from(config: CacheConfig) -> Self {
        Self {
            max_entries: config.max_entries,
            time_to_live: Some(Duration::from_secs(config.ttl_secs)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caches_follow_the_instances_their_storage_is_shared_by() {
        assert_eq!(
            StorageConfig::Memory.invalidation(),
            CacheInvalidation::Local
        );
        let postgres = StorageConfig::Postgres {
            url: kc_model::Secret::new("postgres://db"),
            encryption: None,
        };
        assert_eq!(postgres.invalidation(), CacheInvalidation::Postgres);
    }

    #[test]
    fn key_ids_are_printable_and_short() {
        assert!(KeyId::try_from("kms:eu-1/2026-10".to_owned()).is_ok());
        assert!(KeyId::try_from(String::new()).is_err());
        assert!(KeyId::try_from("2026 10".to_owned()).is_err());
        assert!(KeyId::try_from("k\u{e9}y".to_owned()).is_err());
        assert!(KeyId::try_from("k".repeat(MAX_KEY_ID_CHARS)).is_ok());
        assert!(KeyId::try_from("k".repeat(MAX_KEY_ID_CHARS + 1)).is_err());
    }
}
