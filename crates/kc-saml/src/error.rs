use std::error::Error;
use std::fmt;

/// Why a SAML document was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SamlError {
    kind: SamlErrorKind,
    message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SamlErrorKind {
    /// Not the document expected, or without what it must hold.
    Malformed,
    /// Asking for what the realm does not support, such as only the artifact binding.
    Unsupported,
    /// A signature that does not verify with any trusted key, or none where one is needed.
    Signature,
    /// The cryptographic library failed, e.g. without randomness.
    Internal,
    /// The other party answered that the request failed.
    Denied,
}

impl SamlError {
    pub(crate) fn malformed(message: impl Into<String>) -> Self {
        Self {
            kind: SamlErrorKind::Malformed,
            message: message.into(),
        }
    }

    pub(crate) fn unsupported(message: impl Into<String>) -> Self {
        Self {
            kind: SamlErrorKind::Unsupported,
            message: message.into(),
        }
    }

    pub(crate) fn signature(message: impl Into<String>) -> Self {
        Self {
            kind: SamlErrorKind::Signature,
            message: message.into(),
        }
    }

    pub(crate) fn internal(message: impl Into<String>) -> Self {
        Self {
            kind: SamlErrorKind::Internal,
            message: message.into(),
        }
    }

    pub(crate) fn denied(message: impl Into<String>) -> Self {
        Self {
            kind: SamlErrorKind::Denied,
            message: message.into(),
        }
    }

    pub fn kind(&self) -> SamlErrorKind {
        self.kind
    }
}

impl fmt::Display for SamlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for SamlError {}

pub type SamlResult<T> = Result<T, SamlError>;
