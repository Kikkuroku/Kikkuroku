use std::error::Error;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoError {
    kind: CryptoErrorKind,
    message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CryptoErrorKind {
    /// Key material cannot be parsed or does not fit the algorithm.
    InvalidKey,
    InvalidSignature,
    /// Input (token, encoding, parameters) is malformed.
    Malformed,
    /// The key cannot be used with the requested algorithm.
    AlgorithmMismatch,
    /// The underlying library failed (e.g. no randomness available).
    Internal,
    /// The work was not started because too much of it is running and waiting; trying again
    /// later may succeed.
    Busy,
}

impl CryptoError {
    pub(crate) fn new(kind: CryptoErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub(crate) fn invalid_key(message: impl Into<String>) -> Self {
        Self::new(CryptoErrorKind::InvalidKey, message)
    }

    pub(crate) fn malformed(message: impl Into<String>) -> Self {
        Self::new(CryptoErrorKind::Malformed, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(CryptoErrorKind::Internal, message)
    }

    pub fn busy(message: impl Into<String>) -> Self {
        Self::new(CryptoErrorKind::Busy, message)
    }

    pub(crate) fn invalid_signature() -> Self {
        Self::new(
            CryptoErrorKind::InvalidSignature,
            "signature does not verify",
        )
    }

    pub(crate) fn algorithm_mismatch(message: impl Into<String>) -> Self {
        Self::new(CryptoErrorKind::AlgorithmMismatch, message)
    }

    pub fn kind(&self) -> CryptoErrorKind {
        self.kind
    }
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for CryptoError {}

pub type CryptoResult<T> = Result<T, CryptoError>;
