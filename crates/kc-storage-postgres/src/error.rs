use kc_model::EntityKind;
use kc_storage::StorageError;
use sqlx::postgres::PgDatabaseError;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operation {
    Read,
    Write,
    Delete,
}

impl Failure {
    pub(crate) fn into_storage(self, entity: EntityKind, operation: Operation) -> StorageError {
        match self {
            Self::Storage(error) => error,
            Self::Sql(error) => from_sql(error, entity, operation),
        }
    }
}

pub(crate) fn from_sql(
    error: sqlx::Error,
    entity: EntityKind,
    operation: Operation,
) -> StorageError {
    error
        .as_database_error()
        .and_then(|db| {
            let label = db
                .constraint()
                .and_then(|name| name.rsplit_once("__"))
                .map_or("id", |(_, label)| label);
            let pg = db.try_downcast_ref::<PgDatabaseError>();
            match (db.code()?.as_ref(), operation) {
                ("23505", _) => Some(StorageError::duplicate(
                    entity,
                    label,
                    pg.and_then(conflicting_value).unwrap_or_default(),
                )),
                ("23503", Operation::Delete) => Some(StorageError::constraint(
                    entity,
                    format!(
                        "still referenced from {}",
                        db.table().unwrap_or("another entity")
                    ),
                )),
                ("23503", _) => Some(StorageError::invalid_reference(
                    entity,
                    referenced_kind(label).unwrap_or(entity),
                    pg.and_then(PgDatabaseError::detail).unwrap_or_default(),
                )),
                ("23514", _) => Some(StorageError::constraint(entity, label.replace('_', " "))),
                ("40001" | "40P01" | "55P03", _) => Some(StorageError::conflict(db.message())),
                _ => None,
            }
        })
        .unwrap_or_else(|| StorageError::backend(error))
}

/// The last value of `Key (a, b)=(x, y) already exists.`
fn conflicting_value(error: &PgDatabaseError) -> Option<&str> {
    let (_, values) = error.detail()?.split_once(")=(")?;
    let (values, _) = values.rsplit_once(')')?;
    values.rsplit(", ").next()
}

fn referenced_kind(label: &str) -> Option<EntityKind> {
    Some(match label {
        "tenant" => EntityKind::Tenant,
        "realm" => EntityKind::Realm,
        "client" => EntityKind::Client,
        "client_scope" => EntityKind::ClientScope,
        "role" => EntityKind::Role,
        "group" => EntityKind::Group,
        "user" => EntityKind::User,
        "user_consent" => EntityKind::UserConsent,
        "identity_provider" => EntityKind::IdentityProvider,
        "organization" => EntityKind::Organization,
        "authentication_flow" => EntityKind::AuthenticationFlow,
        "component" => EntityKind::Component,
        "user_session" => EntityKind::UserSession,
        _ => return None,
    })
}
