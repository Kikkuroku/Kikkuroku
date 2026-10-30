use std::error::Error;
use std::fmt::{self, Display};

use kc_model::{EntityKind, TenantId};

pub type StorageResult<T> = Result<T, StorageError>;

#[derive(Debug)]
pub struct StorageError(Box<Repr>);

#[derive(Debug)]
struct Repr {
    kind: ErrorKind,
    entity: Option<EntityKind>,
    referenced: Option<EntityKind>,
    message: String,
    source: Option<Box<dyn Error + Send + Sync>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    NotFound,
    /// A uniqueness rule was violated.
    Duplicate,
    /// The entity or context belongs to another tenant than the transaction. Always a bug.
    TenantMismatch,
    /// A referenced entity does not exist in the same realm.
    InvalidReference,
    /// Another integrity rule was violated (cycles, entity in use, immutable field changed).
    Constraint,
    /// Optimistic locking failed; reload and retry.
    StaleVersion,
    /// A concurrent transaction committed conflicting changes; retry the unit of work.
    Conflict,
    /// Stored data could not be sealed or opened: a key is missing or wrong, or the stored
    /// value was changed.
    Encryption,
    /// The storage cannot do the work now: it is unreachable, restarting, failing over or
    /// overloaded; retrying it later may succeed. A unit of work that failed so before its
    /// commit did not take effect; when the commit itself failed so, it may have.
    Unavailable,
    Backend,
}

impl StorageError {
    fn new(kind: ErrorKind, entity: Option<EntityKind>, message: String) -> Self {
        Self(Box::new(Repr {
            kind,
            entity,
            referenced: None,
            message,
            source: None,
        }))
    }

    pub fn not_found(entity: EntityKind, id: impl Display) -> Self {
        Self::new(
            ErrorKind::NotFound,
            Some(entity),
            format!("{entity} {id} not found"),
        )
    }

    pub fn duplicate(entity: EntityKind, field: &str, value: impl Display) -> Self {
        Self::new(
            ErrorKind::Duplicate,
            Some(entity),
            format!("{entity} with {field} '{value}' already exists"),
        )
    }

    pub fn tenant_mismatch(entity: EntityKind, expected: TenantId, actual: TenantId) -> Self {
        Self::new(
            ErrorKind::TenantMismatch,
            Some(entity),
            format!("{entity} belongs to tenant {actual}, the transaction to tenant {expected}"),
        )
    }

    pub fn invalid_reference(entity: EntityKind, referenced: EntityKind, id: impl Display) -> Self {
        let error = Self::new(
            ErrorKind::InvalidReference,
            Some(entity),
            format!("{entity} references missing {referenced} {id}"),
        );
        Self(Box::new(Repr {
            referenced: Some(referenced),
            ..*error.0
        }))
    }

    pub fn constraint(entity: EntityKind, message: impl Display) -> Self {
        Self::new(
            ErrorKind::Constraint,
            Some(entity),
            format!("{entity}: {message}"),
        )
    }

    pub fn stale_version(entity: EntityKind, id: impl Display) -> Self {
        Self::new(
            ErrorKind::StaleVersion,
            Some(entity),
            format!("{entity} {id} was modified concurrently"),
        )
    }

    pub fn conflict(message: impl Display) -> Self {
        Self::new(
            ErrorKind::Conflict,
            None,
            format!("transaction conflict: {message}"),
        )
    }

    pub fn encryption(message: impl Display) -> Self {
        Self::new(
            ErrorKind::Encryption,
            None,
            format!("storage encryption error: {message}"),
        )
    }

    pub fn unavailable(source: impl Error + Send + Sync + 'static) -> Self {
        let message = format!("storage unavailable: {source}");
        Self(Box::new(Repr {
            source: Some(Box::new(source)),
            ..*Self::new(ErrorKind::Unavailable, None, message).0
        }))
    }

    pub fn backend(source: impl Error + Send + Sync + 'static) -> Self {
        let message = format!("storage backend error: {source}");
        Self(Box::new(Repr {
            source: Some(Box::new(source)),
            ..*Self::new(ErrorKind::Backend, None, message).0
        }))
    }

    pub fn kind(&self) -> ErrorKind {
        self.0.kind
    }

    pub fn entity(&self) -> Option<EntityKind> {
        self.0.entity
    }

    /// For [`ErrorKind::InvalidReference`]: the kind of the missing entity.
    pub fn referenced(&self) -> Option<EntityKind> {
        self.0.referenced
    }

    /// Whether the storage could not do the work now ([`ErrorKind::Unavailable`]).
    pub fn is_unavailable(&self) -> bool {
        self.0.kind == ErrorKind::Unavailable
    }

    /// Whether the unit of work may succeed when done again: after a conflict at once, while
    /// the storage is unavailable later.
    pub fn is_retryable(&self) -> bool {
        matches!(
            self.0.kind,
            ErrorKind::Conflict | ErrorKind::StaleVersion | ErrorKind::Unavailable
        )
    }
}

impl Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.message)
    }
}

impl Error for StorageError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.0
            .source
            .as_deref()
            .map(|source| source as &(dyn Error + 'static))
    }
}
