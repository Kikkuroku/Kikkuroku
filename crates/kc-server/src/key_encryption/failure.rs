//! Why a key service did not do what it was asked, and what the storage makes of it.

use std::error::Error;
use std::fmt;

use kc_storage::StorageError;
use url::Url;

use crate::config::KeyId;

/// Why a key service did not do what it was asked.
#[derive(Debug)]
pub(super) enum Failure {
    /// The service was not reached, did not answer in time, or cannot answer now.
    Unavailable(String),
    /// The service refused the caller's credentials: new ones may do.
    Keys(String),
    /// The service refused the request, or its answer is unusable.
    Rejected(String),
}

impl Failure {
    pub(super) fn into_error(self, id: &KeyId, at: &Url) -> StorageError {
        match self {
            Self::Unavailable(reason) => StorageError::unavailable(Unavailable(format!(
                "the key encryption key {id} at {at}: {reason}"
            ))),
            Self::Keys(reason) | Self::Rejected(reason) => {
                StorageError::encryption(format!("the key encryption key {id} at {at}: {reason}"))
            }
        }
    }

    pub(super) fn reason(self) -> String {
        match self {
            Self::Unavailable(reason) | Self::Keys(reason) | Self::Rejected(reason) => reason,
        }
    }
}

#[derive(Debug)]
struct Unavailable(String);

impl fmt::Display for Unavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Error for Unavailable {}

#[cfg(test)]
mod tests {
    use kc_storage::ErrorKind;

    use super::*;

    #[test]
    fn only_a_service_that_cannot_answer_now_is_unavailable_storage() {
        let id = KeyId::try_from("kms-1".to_owned()).unwrap();
        let at = Url::parse("https://kms.example/").unwrap();
        let unavailable = Failure::Unavailable("throttled".to_owned()).into_error(&id, &at);
        assert_eq!(unavailable.kind(), ErrorKind::Unavailable);
        for refused in [
            Failure::Keys("expired".to_owned()),
            Failure::Rejected("bad ciphertext".to_owned()),
        ] {
            let error = refused.into_error(&id, &at);
            assert_eq!(error.kind(), ErrorKind::Encryption);
            assert!(
                error.to_string().contains("kms-1 at https://kms.example/"),
                "{error}"
            );
        }
    }
}
