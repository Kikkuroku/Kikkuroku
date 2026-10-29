use std::error::Error;
use std::fmt;

/// Why a directory operation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdapError {
    kind: LdapErrorKind,
    message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LdapErrorKind {
    /// No server could be reached, the TLS handshake failed, or a server did not answer in
    /// time.
    Unavailable,
    /// The directory refused the bind the realm's own operations use.
    Credentials,
    /// The directory answered an operation with an error.
    Refused,
    /// The connection settings are unusable, e.g. a trusted certificate that does not parse.
    Configuration,
}

impl LdapError {
    pub(crate) fn unavailable(message: impl Into<String>) -> Self {
        Self::new(LdapErrorKind::Unavailable, message)
    }

    pub(crate) fn credentials(message: impl Into<String>) -> Self {
        Self::new(LdapErrorKind::Credentials, message)
    }

    pub(crate) fn refused(message: impl Into<String>) -> Self {
        Self::new(LdapErrorKind::Refused, message)
    }

    pub(crate) fn configuration(message: impl Into<String>) -> Self {
        Self::new(LdapErrorKind::Configuration, message)
    }

    fn new(kind: LdapErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub fn kind(&self) -> LdapErrorKind {
        self.kind
    }
}

impl fmt::Display for LdapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for LdapError {}

pub type LdapResult<T> = Result<T, LdapError>;
