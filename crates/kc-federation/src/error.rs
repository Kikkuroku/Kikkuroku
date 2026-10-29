use std::error::Error;
use std::fmt;

use kc_storage::{ErrorKind, StorageError};

/// Why a federation provider's users could not be looked up, imported or checked.
#[derive(Debug)]
pub struct FederationError {
    kind: FederationErrorKind,
    source: Box<dyn Error + Send + Sync>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FederationErrorKind {
    /// The provider could not be reached or did not answer in time.
    Unavailable,
    /// The provider's settings are unusable, e.g. its own credentials are refused.
    Misconfigured,
    /// The provider answered with an error.
    Refused,
    /// The provider's user clashes with another user of the realm, e.g. by username.
    Conflict,
    Storage,
}

impl FederationError {
    pub fn new(kind: FederationErrorKind, source: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self {
            kind,
            source: source.into(),
        }
    }

    pub fn kind(&self) -> FederationErrorKind {
        self.kind
    }
}

impl fmt::Display for FederationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.source)
    }
}

impl Error for FederationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.source.as_ref())
    }
}

impl From<StorageError> for FederationError {
    fn from(err: StorageError) -> Self {
        let kind = match err.kind() {
            ErrorKind::Duplicate => FederationErrorKind::Conflict,
            _ => FederationErrorKind::Storage,
        };
        Self::new(kind, err)
    }
}

pub type FederationResult<T> = Result<T, FederationError>;
