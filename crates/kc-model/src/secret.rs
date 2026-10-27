use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::ValidationError;
use crate::validation::{Length, Range, Rule};
use crate::vocabulary::separator::PHC_FIELD;

/// What `Debug` shows in place of a secret.
pub const REDACTED: &str = "***";
const PROVIDED_SECRET: &str = "secret";

/// The fewest characters of a client secret chosen instead of generated.
pub const MIN_PROVIDED_SECRET_CHARS: usize = 32;

/// `Debug` output is redacted.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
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

/// A client secret chosen by its owner instead of generated, with at least
/// [`MIN_PROVIDED_SECRET_CHARS`] characters: client secrets are stored as plain digests, which
/// only resist guessing for long secrets. `Debug` output is redacted.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ProvidedSecret(Secret);

impl ProvidedSecret {
    pub fn parse(value: impl Into<String>) -> Result<Self, ValidationError> {
        Some(value.into())
            .filter(|value| Length::new(Range::at_least(MIN_PROVIDED_SECRET_CHARS)).keeps(value))
            .map(|value| Self(Secret::new(value)))
            .ok_or(ValidationError::too_short(
                PROVIDED_SECRET,
                MIN_PROVIDED_SECRET_CHARS,
            ))
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.expose()
    }
}

impl TryFrom<String> for ProvidedSecret {
    type Error = ValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<ProvidedSecret> for String {
    fn from(value: ProvidedSecret) -> Self {
        value.0.0
    }
}

impl fmt::Debug for ProvidedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ProvidedSecret({REDACTED})")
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

    #[test]
    fn provided_secrets_need_enough_characters() {
        let long = "s".repeat(MIN_PROVIDED_SECRET_CHARS);
        assert_eq!(ProvidedSecret::parse(long.clone()).unwrap().expose(), long);
        assert!(ProvidedSecret::parse(&long[1..]).is_err());
        assert_eq!(
            format!("{:?}", ProvidedSecret::parse(long).unwrap()),
            "ProvidedSecret(***)"
        );
    }
}
