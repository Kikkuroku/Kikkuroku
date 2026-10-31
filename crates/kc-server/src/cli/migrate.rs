//! Bringing the database schema up to this build ahead of a rolling update.

use std::fmt;

use super::BoxError;
use crate::ServerConfig;
use crate::config::StorageConfig;
use crate::storage::migrate_database;

/// Applies the migrations of this build that the database lacks, with the database settings
/// only; instances verifying the schema (`storage.migrations = "verify"`) start once it ran.
pub(super) async fn migrate(config: ServerConfig) -> Result<(), BoxError> {
    match config.storage {
        StorageConfig::Memory => Err(Box::new(NothingToMigrate)),
        StorageConfig::Postgres { url, pool, .. } => {
            migrate_database(&url, &pool).await?;
            tracing::info!("the database schema is up to date");
            Ok(())
        }
    }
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
