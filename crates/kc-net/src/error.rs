use std::{error, fmt, io};

/// Why a host is not connected to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnreachableKind {
    /// The name does not resolve.
    Unresolved,
    /// It resolves only to addresses the server may not reach.
    Refused,
    /// The connection would not be encrypted, which the server refuses.
    Unencrypted,
}

/// A host the server does not connect to.
#[derive(Debug)]
pub struct Unreachable {
    host: String,
    cause: Cause,
}

#[derive(Debug)]
enum Cause {
    Unresolved(io::Error),
    Refused,
    Unencrypted,
}

impl Unreachable {
    pub(crate) fn unresolved(host: &str, error: io::Error) -> Self {
        Self {
            host: host.to_owned(),
            cause: Cause::Unresolved(error),
        }
    }

    pub(crate) fn refused(host: &str) -> Self {
        Self {
            host: host.to_owned(),
            cause: Cause::Refused,
        }
    }

    pub(crate) fn unencrypted(host: &str) -> Self {
        Self {
            host: host.to_owned(),
            cause: Cause::Unencrypted,
        }
    }

    #[must_use]
    pub fn kind(&self) -> UnreachableKind {
        match self.cause {
            Cause::Unresolved(_) => UnreachableKind::Unresolved,
            Cause::Refused => UnreachableKind::Refused,
            Cause::Unencrypted => UnreachableKind::Unencrypted,
        }
    }
}

impl fmt::Display for Unreachable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.cause {
            Cause::Unresolved(error) => write!(f, "{} does not resolve: {error}", self.host),
            Cause::Refused => write!(
                f,
                "{} resolves to no address the server may reach",
                self.host
            ),
            Cause::Unencrypted => write!(
                f,
                "{} would be reached without encryption, which the server refuses",
                self.host
            ),
        }
    }
}

impl error::Error for Unreachable {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match &self.cause {
            Cause::Unresolved(error) => Some(error),
            Cause::Refused | Cause::Unencrypted => None,
        }
    }
}
