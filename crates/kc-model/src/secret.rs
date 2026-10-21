use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::ValidationError;
use crate::vocabulary::separator::PHC_FIELD;

const REDACTED: &str = "***";

/// `Debug` output is redacted.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret({REDACTED})")
    }
}

/// A one-way hash in PHC string format. `Debug` output is redacted.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SecretHash(String);

impl SecretHash {
    pub fn from_phc(phc: impl Into<String>) -> Result<Self, ValidationError> {
        Some(phc.into())
            .filter(|phc| phc.len() > PHC_FIELD.len() && phc.starts_with(PHC_FIELD))
            .map(Self)
            .ok_or_else(|| ValidationError::malformed("secret hash", "expected a PHC string"))
    }

    #[must_use]
    pub fn as_phc(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for SecretHash {
    type Error = ValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::from_phc(value)
    }
}

impl From<SecretHash> for String {
    fn from(value: SecretHash) -> Self {
        value.0
    }
}

impl fmt::Debug for SecretHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let algorithm = self.0.split(PHC_FIELD).nth(1).unwrap_or_default();
        write!(f, "SecretHash({PHC_FIELD}{algorithm}{PHC_FIELD}{REDACTED})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_is_redacted() {
        assert_eq!(format!("{:?}", Secret::new("hunter2")), "Secret(***)");
        let hash = SecretHash::from_phc("$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA").unwrap();
        assert_eq!(format!("{hash:?}"), "SecretHash($argon2id$***)");
        assert!(SecretHash::from_phc("plain").is_err());
    }
}
