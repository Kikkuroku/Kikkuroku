use std::error::Error;
use std::fmt;

use kc_authn::{AuthError, AuthErrorKind};
use kc_crypto::CryptoError;
use kc_oidc::OAuthError;
use kc_storage::StorageError;

/// A brokered login that cannot go on. Only [`BrokerError::is_infrastructure`] errors are the
/// server's fault; the others are shown to the user as a failed login.
#[derive(Debug)]
pub struct BrokerError {
    kind: BrokerErrorKind,
    source: Box<dyn Error + Send + Sync>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BrokerErrorKind {
    /// The provider cannot be reached, or answered with a server error.
    Unavailable,
    /// The provider refused the login (an `error` in its answer).
    Denied,
    /// The provider's answer is malformed or does not verify.
    InvalidResponse,
    /// The answer does not belong to a login this browser started.
    InvalidState,
    /// The provider sent something the realm does not take from it.
    InvalidRequest,
    /// The provider's configuration cannot be used.
    Misconfigured,
    Storage,
    Internal,
}

impl BrokerError {
    pub fn kind(&self) -> BrokerErrorKind {
        self.kind
    }

    /// The server failed, not the provider or the browser.
    pub fn is_infrastructure(&self) -> bool {
        matches!(
            self.kind,
            BrokerErrorKind::Storage | BrokerErrorKind::Internal
        )
    }

    pub(crate) fn new(
        kind: BrokerErrorKind,
        source: impl Into<Box<dyn Error + Send + Sync>>,
    ) -> Self {
        Self {
            kind,
            source: source.into(),
        }
    }

    /// For [`HttpClient`](crate::HttpClient) adapters: no answer arrived.
    pub fn unavailable(source: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self::new(BrokerErrorKind::Unavailable, source)
    }

    pub(crate) fn denied(source: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self::new(BrokerErrorKind::Denied, source)
    }

    pub(crate) fn invalid_response(source: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self::new(BrokerErrorKind::InvalidResponse, source)
    }

    pub(crate) fn invalid_state(source: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self::new(BrokerErrorKind::InvalidState, source)
    }

    pub(crate) fn invalid_request(source: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self::new(BrokerErrorKind::InvalidRequest, source)
    }

    /// Also for custom mappers and connectors whose configuration cannot be used.
    pub fn misconfigured(source: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self::new(BrokerErrorKind::Misconfigured, source)
    }

    pub(crate) fn internal(source: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self::new(BrokerErrorKind::Internal, source)
    }
}

impl fmt::Display for BrokerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.source.fmt(f)
    }
}

impl Error for BrokerError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.source.as_ref())
    }
}

impl From<StorageError> for BrokerError {
    fn from(err: StorageError) -> Self {
        Self::new(BrokerErrorKind::Storage, err)
    }
}

impl From<CryptoError> for BrokerError {
    fn from(err: CryptoError) -> Self {
        Self::internal(err)
    }
}

/// Fetching the provider's keys failed.
impl From<OAuthError> for BrokerError {
    fn from(err: OAuthError) -> Self {
        Self::unavailable(err)
    }
}

/// Flow steps fail on storage failures; anything else is the server's fault there.
impl From<BrokerError> for AuthError {
    fn from(err: BrokerError) -> Self {
        let kind = match err.kind {
            BrokerErrorKind::Storage => AuthErrorKind::Storage,
            _ => AuthErrorKind::Internal,
        };
        Self::new(kind, err)
    }
}

pub type BrokerResult<T> = Result<T, BrokerError>;
