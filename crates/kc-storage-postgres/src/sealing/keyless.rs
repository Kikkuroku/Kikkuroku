use kc_model::{SealingError, SecretSealing};

use crate::vocabulary::sealing::PREFIX;

/// Storage without key encryption keys: secrets are stored as they are, and sealed ones do not
/// open.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Unsealed;

impl SecretSealing for Unsealed {
    /// Refuses secrets that read as sealed ones, which would not open once read back.
    fn seal(&self, secret: &str) -> Result<String, SealingError> {
        if secret.starts_with(PREFIX) {
            return Err(SealingError::new(
                "a secret that reads as a sealed one is stored only sealed",
            ));
        }
        Ok(secret.to_owned())
    }

    fn open(&self, stored: &str) -> Option<Result<String, SealingError>> {
        stored.starts_with(PREFIX).then(|| {
            Err(SealingError::new(
                "the secret is sealed, but the storage has no key encryption key",
            ))
        })
    }
}

/// Where no secrets belong, for the reason it holds: no secret is stored, and a sealed one
/// does not open.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Refusing(pub(crate) &'static str);

/// Why transactions bound to no tenant refuse secrets.
pub(crate) const NO_TENANT: &str = "transactions bound to no tenant hold no secrets";
/// Why serialization outside storage operations refuses secrets.
pub(super) const OUTSIDE_OPERATIONS: &str = "secrets are sealed within storage operations only";

impl SecretSealing for Refusing {
    fn seal(&self, _: &str) -> Result<String, SealingError> {
        Err(SealingError::new(self.0))
    }

    fn open(&self, stored: &str) -> Option<Result<String, SealingError>> {
        stored
            .starts_with(PREFIX)
            .then(|| Err(SealingError::new(self.0)))
    }
}
