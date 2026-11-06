use std::error::Error;
use std::fmt;

use kc_crypto::CryptoError;
use kc_federation::FederationError;
use kc_storage::StorageError;

use crate::config::ConfigError;

/// An infrastructure failure while running a flow; authentication failures are outcomes, not
/// errors.
#[derive(Debug)]
pub struct AuthError {
    kind: AuthErrorKind,
    source: Box<dyn Error + Send + Sync>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AuthErrorKind {
    Storage,
    Crypto,
    /// A flow step names a provider that is not registered.
    UnknownProvider,
    /// A flow step's configuration cannot be read by its provider.
    InvalidConfig,
    /// A user federation provider failed in a way a login does not pass over.
    Federation,
    /// A step component failed to decide.
    Component,
    Internal,
}

impl AuthError {
    pub fn kind(&self) -> AuthErrorKind {
        self.kind
    }

    pub fn new(kind: AuthErrorKind, source: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self {
            kind,
            source: source.into(),
        }
    }
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.source.fmt(f)
    }
}

impl Error for AuthError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.source.as_ref())
    }
}

impl From<FederationError> for AuthError {
    fn from(err: FederationError) -> Self {
        Self::new(AuthErrorKind::Federation, err)
    }
}

impl From<StorageError> for AuthError {
    fn from(err: StorageError) -> Self {
        Self::new(AuthErrorKind::Storage, err)
    }
}

impl From<ConfigError> for AuthError {
    fn from(err: ConfigError) -> Self {
        Self::new(AuthErrorKind::InvalidConfig, err)
    }
}

impl From<CryptoError> for AuthError {
    fn from(err: CryptoError) -> Self {
        Self::new(AuthErrorKind::Crypto, err)
    }
}

pub type AuthResult<T> = Result<T, AuthError>;
