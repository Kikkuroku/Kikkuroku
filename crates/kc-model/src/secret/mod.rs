mod sealing;

use std::fmt;

use serde::de::Error as _;
use serde::ser::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::ValidationError;
use crate::validation::{Length, Range, Rule};
use crate::vocabulary::separator::PHC_FIELD;

use self::sealing::installed;
pub use self::sealing::{SealingError, SecretSealing, with_sealing};

/// What `Debug` shows in place of a secret.
pub const REDACTED: &str = "***";
const PROVIDED_SECRET: &str = "secret";

/// The fewest characters of a client secret chosen instead of generated.
pub const MIN_PROVIDED_SECRET_CHARS: usize = 32;

/// `Debug` output is redacted. Serialized as its value, sealed while a [`SecretSealing`] is
/// installed ([`with_sealing`]).
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Clone, PartialEq, Eq, Hash)]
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

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match installed() {
            Some(sealing) => {
                serializer.serialize_str(&sealing.seal(&self.0).map_err(S::Error::custom)?)
            }
            None => serializer.serialize_str(&self.0),
        }
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let stored = String::deserialize(deserializer)?;
        match installed().and_then(|sealing| sealing.open(&stored)) {
            Some(opened) => opened.map(Self).map_err(D::Error::custom),
            None => Ok(Self(stored)),
        }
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
    /// The PHC string `$algorithm$digest` of an unsalted digest, well-formed by construction.
    #[must_use]
    pub fn from_digest(algorithm: &str, digest: &str) -> Self {
        Self([PHC_FIELD, algorithm, PHC_FIELD, digest].concat())
    }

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
        assert!(ProvidedSecret::parse("s".repeat(MIN_PROVIDED_SECRET_CHARS - 1)).is_err());
        assert_eq!(
            format!("{:?}", ProvidedSecret::parse(long).unwrap()),
            "ProvidedSecret(***)"
        );
    }
}
