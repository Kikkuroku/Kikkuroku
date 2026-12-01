use std::error::Error;
use std::fmt;

use kc_crypto::CryptoError;
use kc_storage::StorageError;

#[derive(Debug)]
pub struct BootstrapError(pub(super) Box<dyn Error + Send + Sync>);

impl fmt::Display for BootstrapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "bootstrap failed: {}", self.0)
    }
}

impl Error for BootstrapError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.0.as_ref())
    }
}

impl From<StorageError> for BootstrapError {
    fn from(err: StorageError) -> Self {
        Self(Box::new(err))
    }
}

impl From<CryptoError> for BootstrapError {
    fn from(err: CryptoError) -> Self {
        Self(Box::new(err))
    }
}
