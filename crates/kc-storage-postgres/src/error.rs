use kc_model::EntityKind;
use kc_storage::vocabulary::field;
use kc_storage::{Access, StorageError};
use sqlx::postgres::PgDatabaseError;

use crate::vocabulary::sqlstate::{
    ADMIN_SHUTDOWN, CANNOT_CONNECT_NOW, CHECK_VIOLATION, CONNECTION_EXCEPTION_CLASS,
    CRASH_SHUTDOWN, DEADLOCK_DETECTED, FOREIGN_KEY_VIOLATION, INSUFFICIENT_RESOURCES_CLASS,
    LOCK_NOT_AVAILABLE, QUERY_CANCELED, READ_ONLY_SQL_TRANSACTION, SERIALIZATION_FAILURE,
    TOO_MANY_CONNECTIONS, UNIQUE_VIOLATION,
};
use crate::vocabulary::{constraint, detail, message, referenced};

/// Failure inside a repository operation, mapped to a [`StorageError`] once the entity and the
/// kind of operation are known.
#[derive(Debug)]
pub(crate) enum Failure {
    Storage(StorageError),
    Sql(sqlx::Error),
}

pub(crate) type OpResult<T> = Result<T, Failure>;

impl From<StorageError> for Failure {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

impl From<sqlx::Error> for Failure {
    fn from(error: sqlx::Error) -> Self {
        Self::Sql(error)
    }
}

impl From<sea_query::error::Error> for Failure {
    fn from(error: sea_query::error::Error) -> Self {
        Self::Sql(sqlx::Error::Encode(Box::new(error)))
    }
}

impl Failure {
    pub(crate) fn into_storage(self, entity: EntityKind, operation: Access) -> StorageError {
        match self {
            Self::Storage(error) => error,
            Self::Sql(error) => from_sql(error, entity, operation),
        }
    }
}

pub(crate) fn from_sql(error: sqlx::Error, entity: EntityKind, operation: Access) -> StorageError {
    error
        .as_database_error()
        .and_then(|db| {
            let label = db
                .constraint()
                .and_then(|name| name.rsplit_once(constraint::LABEL_SEPARATOR))
                .map_or(field::ID, |(_, label)| label);
            let pg = db.try_downcast_ref::<PgDatabaseError>();
            match (db.code()?.as_ref(), operation) {
                (UNIQUE_VIOLATION, _) => Some(StorageError::duplicate(
                    entity,
                    label,
                    pg.and_then(conflicting_value).unwrap_or_default(),
                )),
                (FOREIGN_KEY_VIOLATION, Access::Delete) => Some(StorageError::constraint(
                    entity,
                    format!(
                        "{}{}",
                        message::STILL_REFERENCED_FROM,
                        db.table().unwrap_or(message::ANOTHER_TABLE)
                    ),
                )),
                (FOREIGN_KEY_VIOLATION, _) => Some(StorageError::invalid_reference(
                    entity,
                    referenced_kind(label).unwrap_or(entity),
                    pg.and_then(PgDatabaseError::detail).unwrap_or_default(),
                )),
                (CHECK_VIOLATION, _) => Some(StorageError::constraint(
                    entity,
                    label.replace(
                        constraint::LABEL_WORD_SEPARATOR,
                        constraint::MESSAGE_WORD_SEPARATOR,
                    ),
                )),
                (SERIALIZATION_FAILURE | DEADLOCK_DETECTED | LOCK_NOT_AVAILABLE, _) => {
                    Some(StorageError::conflict(db.message()))
                }
                _ => None,
            }
        })
        .unwrap_or_else(|| backend(error))
}

/// `error` as a storage error: `Unavailable` when the database cannot do the work now, a
/// backend failure otherwise.
pub(crate) fn backend(error: sqlx::Error) -> StorageError {
    if transient(&error) {
        StorageError::unavailable(error)
    } else {
        StorageError::backend(error)
    }
}

/// `error` of running the migrations, classified like [`backend`].
pub(crate) fn migration(error: sqlx::migrate::MigrateError) -> StorageError {
    use sqlx::migrate::MigrateError;
    match &error {
        MigrateError::Execute(cause) | MigrateError::ExecuteMigration(cause, _)
            if transient(cause) =>
        {
            StorageError::unavailable(error)
        }
        _ => StorageError::backend(error),
    }
}

/// Whether `error` says the database cannot do the work now (unreachable, restarting, failing
/// over, out of connections or resources, too slow) rather than that the work is wrong.
fn transient(error: &sqlx::Error) -> bool {
    match error {
        sqlx::Error::Io(_)
        | sqlx::Error::PoolTimedOut
        | sqlx::Error::PoolClosed
        | sqlx::Error::WorkerCrashed => true,
        sqlx::Error::Database(database) => database.code().is_some_and(|code| {
            code.starts_with(CONNECTION_EXCEPTION_CLASS)
                || code.starts_with(INSUFFICIENT_RESOURCES_CLASS)
                || [
                    ADMIN_SHUTDOWN,
                    CRASH_SHUTDOWN,
                    CANNOT_CONNECT_NOW,
                    READ_ONLY_SQL_TRANSACTION,
                    TOO_MANY_CONNECTIONS,
                    QUERY_CANCELED,
                ]
                .contains(&code.as_ref())
        }),
        _ => false,
    }
}

/// The last value of `Key (a, b)=(x, y) already exists.`
fn conflicting_value(error: &PgDatabaseError) -> Option<&str> {
    let (_, values) = error.detail()?.split_once(detail::VALUES_START)?;
    let (values, _) = values.rsplit_once(detail::VALUES_END)?;
    values.rsplit(detail::VALUE_SEPARATOR).next()
}

fn referenced_kind(label: &str) -> Option<EntityKind> {
    referenced::LABELS
        .iter()
        .find(|(name, _)| *name == label)
        .map(|(_, kind)| *kind)
}
