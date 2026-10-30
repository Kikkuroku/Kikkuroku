use std::cell::RefCell;
use std::fmt;
use std::sync::Arc;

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

pub(super) fn installed() -> Option<Arc<dyn SecretSealing>> {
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

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    use super::*;
    use crate::secret::Secret;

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
