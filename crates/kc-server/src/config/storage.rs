use std::fmt;
use std::num::{NonZeroU32, NonZeroU64};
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
        #[serde(default)]
        pool: PoolConfig,
        #[serde(default)]
        migrations: Migrations,
    },
}

/// What startup does with the database schema.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Migrations {
    /// Applies the migrations of this build that are missing, one instance at a time.
    #[default]
    Apply,
    /// Waits, up to `pool.startup_timeout_secs`, until every migration of this build is applied
    /// by `kc-server migrate` (e.g. a Kubernetes job of the same rollout), and refuses to start
    /// on one applied with other contents; changes nothing.
    Verify,
}

/// The connections to PostgreSQL and the limits of their sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PoolConfig {
    pub max_connections: NonZeroU32,
    /// Connections kept open while idle.
    pub min_connections: u32,
    /// Seconds a request waits for a connection before it is answered as unavailable (503).
    pub acquire_timeout_secs: NonZeroU64,
    pub idle_timeout_secs: NonZeroU64,
    /// Seconds a connection lives at most, so the pool follows a failover.
    pub max_lifetime_secs: NonZeroU64,
    /// Seconds a statement may run before the database cancels it.
    pub statement_timeout_secs: NonZeroU64,
    /// Seconds a statement waits for a lock before it fails as a conflict.
    pub lock_timeout_secs: NonZeroU64,
    /// Seconds a transaction may wait between statements before the database ends its session.
    pub idle_in_transaction_timeout_secs: NonZeroU64,
    /// Seconds startup waits for the database to answer; 0 tries once.
    pub startup_timeout_secs: u64,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_connections: defaults::POOL_MAX_CONNECTIONS,
            min_connections: 0,
            acquire_timeout_secs: defaults::POOL_ACQUIRE_TIMEOUT_SECS,
            idle_timeout_secs: defaults::POOL_IDLE_TIMEOUT_SECS,
            max_lifetime_secs: defaults::POOL_MAX_LIFETIME_SECS,
            statement_timeout_secs: defaults::STATEMENT_TIMEOUT_SECS,
            lock_timeout_secs: defaults::LOCK_TIMEOUT_SECS,
            idle_in_transaction_timeout_secs: defaults::IDLE_IN_TRANSACTION_TIMEOUT_SECS,
            startup_timeout_secs: defaults::STARTUP_TIMEOUT_SECS,
        }
    }
}

#[cfg(feature = "postgres")]
impl PoolConfig {
    /// The settings of the store's pool.
    pub fn settings(&self) -> kc_storage_postgres::PoolSettings {
        let secs = |seconds: NonZeroU64| Duration::from_secs(seconds.get());
        kc_storage_postgres::PoolSettings {
            max_connections: self.max_connections.get(),
            min_connections: self.min_connections,
            acquire_timeout: secs(self.acquire_timeout_secs),
            idle_timeout: secs(self.idle_timeout_secs),
            max_lifetime: secs(self.max_lifetime_secs),
            statement_timeout: secs(self.statement_timeout_secs),
            lock_timeout: secs(self.lock_timeout_secs),
            idle_in_transaction_timeout: secs(self.idle_in_transaction_timeout_secs),
            ..kc_storage_postgres::PoolSettings::default()
        }
    }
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
#[serde(default)]
pub struct CacheConfig {
    pub max_entries: u64,
    /// Upper bound for staleness when an invalidation from another instance is lost.
    pub ttl_secs: u64,
    /// The same bound for users, their memberships and revocations.
    pub user_ttl_secs: u64,
    /// Unset: the storage's own (see [`StorageConfig::invalidation`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalidation: Option<CacheInvalidation>,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            max_entries: defaults::CACHE_MAX_ENTRIES,
            ttl_secs: defaults::CACHE_TTL_SECS,
            user_ttl_secs: defaults::CACHE_USER_TTL_SECS,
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
            user_time_to_live: Some(Duration::from_secs(config.user_ttl_secs)),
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
            pool: PoolConfig::default(),
            migrations: Migrations::default(),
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
