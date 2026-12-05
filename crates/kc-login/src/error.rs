use std::error::Error;
use std::fmt;

use kc_authn::AuthError;
use kc_broker::BrokerError;
use kc_crypto::{CryptoError, CryptoErrorKind};
use kc_oidc::{OAuthError, Reason};
use kc_storage::StorageError;

/// An infrastructure failure during a login; what the user did wrong is an outcome instead.
#[derive(Debug)]
pub struct LoginError {
    kind: LoginErrorKind,
    source: Box<dyn Error + Send + Sync>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LoginErrorKind {
    Storage,
    Protocol,
    Authentication,
    /// Brokering failed on the server's side.
    Brokering,
    Crypto,
    Internal,
}

/// How the storage failed behind a login error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StorageFailure {
    Unavailable,
    Conflict,
    Other,
}

impl LoginError {
    pub fn kind(&self) -> LoginErrorKind {
        self.kind
    }

    pub(crate) fn internal(message: &'static str) -> Self {
        Self {
            kind: LoginErrorKind::Internal,
            source: message.into(),
        }
    }

    fn new(kind: LoginErrorKind, source: impl Error + Send + Sync + 'static) -> Self {
        Self {
            kind,
            source: Box::new(source),
        }
    }

    /// Retrying the request may succeed: after a concurrent modification at once, while the
    /// storage is unavailable later.
    pub fn is_retryable(&self) -> bool {
        matches!(
            self.storage(),
            Some(StorageFailure::Unavailable | StorageFailure::Conflict)
        )
    }

    /// Whether the storage could not do the work now.
    pub fn is_unavailable(&self) -> bool {
        self.storage() == Some(StorageFailure::Unavailable)
    }

    /// Whether the work was refused because too many password hashes run and wait; trying
    /// again later may succeed.
    pub fn is_busy(&self) -> bool {
        let first: &(dyn Error + 'static) = self.source.as_ref();
        std::iter::successors(Some(first), |&error| error.source())
            .filter_map(|error| error.downcast_ref::<CryptoError>())
            .any(|err| err.kind() == CryptoErrorKind::Busy)
    }

    /// The storage failure behind this error, also through the errors of flow steps,
    /// brokering and federation that carry one, and as protocol errors classify it.
    fn storage(&self) -> Option<StorageFailure> {
        let first: &(dyn Error + 'static) = self.source.as_ref();
        std::iter::successors(Some(first), |&error| error.source()).find_map(|error| {
            error
                .downcast_ref::<StorageError>()
                .map(|err| {
                    if err.is_unavailable() {
                        StorageFailure::Unavailable
                    } else if err.is_retryable() {
                        StorageFailure::Conflict
                    } else {
                        StorageFailure::Other
                    }
                })
                .or_else(|| {
                    error
                        .downcast_ref::<OAuthError>()
                        .and_then(|err| match err.reason() {
                            Reason::StorageUnavailable => Some(StorageFailure::Unavailable),
                            Reason::ConcurrentRequest => Some(StorageFailure::Conflict),
                            _ => None,
                        })
                })
        })
    }
}

impl fmt::Display for LoginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.source.fmt(f)
    }
}

impl Error for LoginError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.source.as_ref())
    }
}

impl From<StorageError> for LoginError {
    fn from(err: StorageError) -> Self {
        Self::new(LoginErrorKind::Storage, err)
    }
}

impl From<OAuthError> for LoginError {
    fn from(err: OAuthError) -> Self {
        Self::new(LoginErrorKind::Protocol, err)
    }
}

impl From<AuthError> for LoginError {
    fn from(err: AuthError) -> Self {
        Self::new(LoginErrorKind::Authentication, err)
    }
}

impl From<BrokerError> for LoginError {
    fn from(err: BrokerError) -> Self {
        Self::new(LoginErrorKind::Brokering, err)
    }
}

impl From<CryptoError> for LoginError {
    fn from(err: CryptoError) -> Self {
        Self::new(LoginErrorKind::Crypto, err)
    }
}

pub type LoginResult<T> = Result<T, LoginError>;

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    #[test]
    fn a_refused_password_hash_is_busy_through_a_flow_step_s_error() {
        let busy = LoginError::from(AuthError::from(CryptoError::busy("line full")));
        assert!(busy.is_busy());
        assert!(!busy.is_unavailable());
        let failed = LoginError::from(AuthError::from(CryptoError::internal("no randomness")));
        assert!(!failed.is_busy());
    }

    #[test]
    fn protocol_errors_keep_the_storage_s_failure() {
        let outage = LoginError::from(OAuthError::from(Reason::StorageUnavailable));
        assert!(outage.is_unavailable() && outage.is_retryable());
        let conflict = LoginError::from(OAuthError::from(Reason::ConcurrentRequest));
        assert!(!conflict.is_unavailable() && conflict.is_retryable());
        let refused = LoginError::from(OAuthError::from(Reason::Internal));
        assert!(!refused.is_unavailable() && !refused.is_retryable());
        let stored = LoginError::from(StorageError::unavailable(io::Error::from(
            io::ErrorKind::ConnectionReset,
        )));
        assert!(stored.is_unavailable());
        let broken = LoginError::from(StorageError::backend(io::Error::other("broken")));
        assert!(!broken.is_retryable());
    }
}
