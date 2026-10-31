use std::error::Error;
use std::fmt;

use kc_authn::AuthError;
use kc_broker::BrokerError;
use kc_crypto::CryptoError;
use kc_oidc::OAuthError;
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
        self.storage().is_some_and(StorageError::is_retryable)
    }

    /// Whether the storage could not do the work now.
    pub fn is_unavailable(&self) -> bool {
        self.storage().is_some_and(StorageError::is_unavailable)
    }

    /// The storage failure behind this error, also through the errors of flow steps,
    /// brokering and federation that carry one.
    fn storage(&self) -> Option<&StorageError> {
        let first: &(dyn Error + 'static) = self.source.as_ref();
        std::iter::successors(Some(first), |&error| error.source())
            .find_map(|error| error.downcast_ref::<StorageError>())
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
