use std::cell::RefCell;
use std::fmt;
use std::sync::Arc;

use serde::de::Error as _;
use serde::ser::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::ValidationError;
use crate::validation::{Length, Range, Rule};
use crate::vocabulary::separator::PHC_FIELD;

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

/// Seals secrets as storage writes them and opens them as storage reads them back. A storage
/// adapter installs one around its serialization with [`with_sealing`].
pub trait SecretSealing: Send + Sync + fmt::Debug {
    /// `secret` as storage keeps it.
    ///
    /// # Errors
    ///
    /// When the secret does not seal, e.g. without a key.
    fn seal(&self, secret: &str) -> Result<String, SealingError>;

    /// The secret `stored` holds; `None` when `stored` is no sealed value but the secret
    /// itself, as written while nothing sealed.
    fn open(&self, stored: &str) -> Option<Result<String, SealingError>>;
}

/// Why a secret could not be sealed or opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealingError(String);

impl SealingError {
    pub fn new(reason: impl Into<String>) -> Self {
        Self(reason.into())
    }
}

impl fmt::Display for SealingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SealingError {}

thread_local! {
    static SEALING: RefCell<Option<Arc<dyn SecretSealing>>> = const { RefCell::new(None) };
}

/// Runs `run`, the secrets it serializes and deserializes sealed and opened by `sealing`. The
/// sealing applies to this thread for the duration of `run` only: `run` is synchronous, so no
/// other work interleaves.
pub fn with_sealing<T>(sealing: Arc<dyn SecretSealing>, run: impl FnOnce() -> T) -> T {
    let _restored = Restored(SEALING.with(|installed| installed.replace(Some(sealing))));
    run()
}

fn installed() -> Option<Arc<dyn SecretSealing>> {
    SEALING.with(|installed| installed.borrow().clone())
}

/// Puts the sealing installed before back, also when the run panicked.
struct Restored(Option<Arc<dyn SecretSealing>>);

impl Drop for Restored {
    fn drop(&mut self) {
        let previous = self.0.take();
        SEALING.with(|installed| installed.replace(previous));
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

    /// Seals by wrapping the secret in `sealed(…)`; refuses secrets reading `refused`.
    #[derive(Debug)]
    struct Wrapping;

    const REFUSED: &str = "refused";

    impl SecretSealing for Wrapping {
        fn seal(&self, secret: &str) -> Result<String, SealingError> {
            if secret == REFUSED {
                return Err(SealingError::new("refused"));
            }
            Ok(format!("sealed({secret})"))
        }

        fn open(&self, stored: &str) -> Option<Result<String, SealingError>> {
            let inner = stored.strip_prefix("sealed(")?;
            Some(
                inner
                    .strip_suffix(')')
                    .map(str::to_owned)
                    .ok_or_else(|| SealingError::new("cut")),
            )
        }
    }

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Settings {
        name: String,
        password: Secret,
        tokens: Vec<Secret>,
    }

    #[test]
    fn secrets_are_sealed_and_opened_while_a_sealing_is_installed() {
        let settings = Settings {
            name: "smtp".to_owned(),
            password: Secret::new("hunter2"),
            tokens: vec![Secret::new("a")],
        };
        let sealing: Arc<dyn SecretSealing> = Arc::new(Wrapping);
        let stored =
            with_sealing(Arc::clone(&sealing), || serde_json::to_value(&settings)).unwrap();
        assert_eq!(
            stored,
            serde_json::json!({"name": "smtp", "password": "sealed(hunter2)", "tokens": ["sealed(a)"]})
        );
        assert_eq!(
            serde_json::to_value(&settings).unwrap()["password"],
            "hunter2",
            "nothing seals outside the run"
        );
        let read: Settings = with_sealing(Arc::clone(&sealing), || {
            serde_json::from_value(stored.clone())
        })
        .unwrap();
        assert_eq!(read, settings);

        let written_before = serde_json::json!({"name": "smtp", "password": "plain", "tokens": []});
        let read: Settings = with_sealing(Arc::clone(&sealing), || {
            serde_json::from_value(written_before)
        })
        .unwrap();
        assert_eq!(read.password, Secret::new("plain"));

        let cut = serde_json::json!({"name": "smtp", "password": "sealed(x", "tokens": []});
        assert!(
            with_sealing(Arc::clone(&sealing), || serde_json::from_value::<Settings>(
                cut
            ))
            .is_err()
        );
        let refused = Settings {
            password: Secret::new(REFUSED),
            ..settings
        };
        assert!(with_sealing(Arc::clone(&sealing), || serde_json::to_value(&refused)).is_err());

        let panicked = std::panic::catch_unwind(|| {
            with_sealing(Arc::new(Wrapping), || panic!("while sealing"));
        });
        assert!(panicked.is_err());
        assert_eq!(
            serde_json::to_value(Secret::new("after")).unwrap(),
            "after",
            "the sealing is gone after a panic"
        );
    }
}
