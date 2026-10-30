//! Bringing the database schema up to this build ahead of a rolling update.

use std::fmt;

use super::BoxError;
use crate::config::{Migrations, StorageConfig};
use crate::{ServerConfig, open_storage};

/// Applies the migrations of this build that the database lacks, without the cache and without
/// the key encryption keys, which migrations do not need; instances verifying the schema
/// (`storage.migrations = "verify"`) start once it ran.
pub(super) async fn migrate(config: ServerConfig) -> Result<(), BoxError> {
    let storage = match config.storage {
        StorageConfig::Memory => return Err(Box::new(NothingToMigrate)),
        StorageConfig::Postgres { url, pool, .. } => StorageConfig::Postgres {
            url,
            encryption: None,
            pool,
            migrations: Migrations::Apply,
        },
    };
    open_storage(&storage, None).await?;
    tracing::info!("the database schema is up to date");
    Ok(())
}

/// `kc-server migrate` with the memory storage, which has no schema.
#[derive(Debug)]
struct NothingToMigrate;

impl fmt::Display for NothingToMigrate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the memory storage has no schema to migrate")
    }
}

impl std::error::Error for NothingToMigrate {}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_memory_storage_has_nothing_to_migrate() {
        let refused = migrate(ServerConfig::default()).await.unwrap_err();
        assert_eq!(refused.to_string(), NothingToMigrate.to_string());
    }
}
