use std::num::{NonZeroU32, NonZeroU64};
use std::time::Duration;

use kc_model::Secret;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::encryption::EncryptionConfig;
use super::{defaults, reference};

/// Where the server keeps its data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StorageConfig {
    /// In this process's memory, lost when it stops: for development and tests. Needs the
    /// `memory` feature.
    Memory,
    /// PostgreSQL, which any number of instances share. Needs the `postgres` feature.
    Postgres {
        /// The connection URL, e.g.
        /// `postgres://kikkuroku@db.example.com/kikkuroku?sslmode=verify-full`.
        #[serde(deserialize_with = "reference::secret")]
        #[schemars(extend("x-secret" = true))]
        url: Secret,
        /// Sealing the secrets rows hold; without it, they are stored as they are.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        encryption: Option<EncryptionConfig>,
        /// The connections to the database.
        #[serde(default)]
        pool: PoolConfig,
        /// What startup does with the database schema.
        #[serde(default)]
        migrations: Migrations,
        /// What startup does when the database role bypasses row-level security.
        #[serde(default)]
        privileged_role: PrivilegedRole,
    },
}

/// What startup does when the database role is a superuser or has `BYPASSRLS`. PostgreSQL
/// applies no row-level security to such a role, so the database no longer keeps tenants
/// apart and only the queries' own conditions do.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegedRole {
    /// Refuses to start.
    #[default]
    Refuse,
    /// Starts with a warning. For development only: never set it where tenants share a
    /// database.
    Warn,
}

/// What startup does with the database schema.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct PoolConfig {
    /// Connections at most. Keep instances × (this + 1) below the database's
    /// `max_connections`: each instance also holds one to hear cache invalidations.
    pub max_connections: NonZeroU32,
    /// Connections kept open while idle.
    pub min_connections: u32,
    /// Seconds a request waits for a connection before it is answered as unavailable (503).
    pub acquire_timeout_secs: NonZeroU64,
    /// Seconds an idle connection is kept open.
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

/// The cache each instance keeps of configuration and users, emptied wherever another
/// instance changed them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct CacheConfig {
    /// Entries kept; the least recently used go first.
    pub max_entries: u64,
    /// About how many bytes the entries hold together, measured by their JSON form. An entry
    /// larger than its share (`max_bytes / max_entries`) counts as that many entries.
    pub max_bytes: u64,
    /// Upper bound for staleness when an invalidation from another instance is lost.
    pub ttl_secs: u64,
    /// The same bound for users, their memberships and revocations.
    pub user_ttl_secs: u64,
    /// Unset: `postgres` with the PostgreSQL storage, `local` with the memory storage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalidation: Option<CacheInvalidation>,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            max_entries: defaults::CACHE_MAX_ENTRIES,
            max_bytes: defaults::CACHE_MAX_BYTES,
            ttl_secs: defaults::CACHE_TTL_SECS,
            user_ttl_secs: defaults::CACHE_USER_TTL_SECS,
            invalidation: None,
        }
    }
}

/// How the instances sharing a storage tell each other about committed configuration changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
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
            max_bytes: config.max_bytes,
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
            privileged_role: PrivilegedRole::default(),
        };
        assert_eq!(postgres.invalidation(), CacheInvalidation::Postgres);
    }
}
