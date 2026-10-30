//! The migrations of this build and the schema of the database.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use kc_storage::{StorageError, StorageResult};
use sea_query::{Expr, ExprTrait, Iden, Query};
use sqlx::migrate::Migrator;
use sqlx::{PgPool, Row};

use crate::error::{backend, migration};
use crate::schema::SqlxMigrations;
use crate::sql::Run;
use crate::vocabulary::sqlstate::UNDEFINED_TABLE;

/// The migrations of this build. Migrations of newer builds that are applied already are
/// tolerated: during a rolling upgrade this build runs on the schema a newer one expanded.
fn migrator() -> Migrator {
    let mut migrator = sqlx::migrate!("./migrations");
    migrator.set_ignore_missing(true);
    migrator
}

/// Applies the migrations of this build that are not applied yet, one instance at a time.
pub(crate) async fn apply(pool: &PgPool) -> StorageResult<()> {
    migrator().run(pool).await.map_err(migration)
}

/// Fails unless every migration of this build is applied, with the contents it has here;
/// writes nothing.
pub(crate) async fn verify(pool: &PgPool) -> StorageResult<()> {
    let applied = applied(pool).await.map_err(backend)?;
    let ours = migrator();
    let ours = || {
        ours.iter()
            .filter(|migration| !migration.migration_type.is_down_migration())
    };
    let mismatch = SchemaMismatch {
        missing: ours()
            .filter(|migration| !applied.contains_key(&migration.version))
            .map(|migration| migration.version)
            .collect(),
        changed: ours()
            .filter(|migration| {
                applied
                    .get(&migration.version)
                    .is_some_and(|checksum| checksum.as_slice() != migration.checksum.as_ref())
            })
            .map(|migration| migration.version)
            .collect(),
    };
    if mismatch.missing.is_empty() && mismatch.changed.is_empty() {
        Ok(())
    } else {
        Err(StorageError::backend(mismatch))
    }
}

/// The checksums of the migrations applied successfully, by version; none before the first.
async fn applied(pool: &PgPool) -> Result<BTreeMap<i64, Vec<u8>>, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    let rows = Query::select()
        .columns([SqlxMigrations::Version, SqlxMigrations::Checksum])
        .from(SqlxMigrations::Table)
        .and_where(Expr::col(SqlxMigrations::Success).eq(true))
        .to_owned()
        .fetch_all(&mut conn)
        .await;
    match rows {
        Ok(rows) => rows
            .iter()
            .map(|row| {
                Ok((
                    row.try_get(SqlxMigrations::Version.to_string().as_str())?,
                    row.try_get(SqlxMigrations::Checksum.to_string().as_str())?,
                ))
            })
            .collect(),
        Err(error)
            if error
                .as_database_error()
                .and_then(sqlx::error::DatabaseError::code)
                .is_some_and(|code| code == UNDEFINED_TABLE) =>
        {
            Ok(BTreeMap::new())
        }
        Err(error) => Err(error),
    }
}

/// The database schema lacks migrations of this build, or applied them with other contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaMismatch {
    pub missing: Vec<i64>,
    pub changed: Vec<i64>,
}

impl fmt::Display for SchemaMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let versions = |versions: &[i64]| {
            versions
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        match (self.missing.as_slice(), self.changed.as_slice()) {
            (missing, []) => write!(
                f,
                "the database schema lacks migrations {}",
                versions(missing)
            ),
            ([], changed) => write!(
                f,
                "the database applied migrations {} with other contents",
                versions(changed)
            ),
            (missing, changed) => write!(
                f,
                "the database schema lacks migrations {} and applied {} with other contents",
                versions(missing),
                versions(changed)
            ),
        }
    }
}

impl Error for SchemaMismatch {}
