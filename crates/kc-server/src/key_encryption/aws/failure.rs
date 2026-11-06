//! Why KMS or STS did not do what they were asked, and what the storage makes of it.

use std::error::Error;
use std::fmt;

use kc_storage::StorageError;
use reqwest::StatusCode;
use url::Url;

use super::vocabulary::{KEY_ERRORS, PASSING_ERRORS, TYPE_SEPARATOR};
use crate::config::KeyId;

/// Why KMS or STS did not do what they were asked.
#[derive(Debug)]
pub(super) enum Failure {
    /// The service was not reached, did not answer in time, or cannot answer now.
    Unavailable(String),
    /// The service refused the caller's keys: new temporary keys may do.
    Keys(String),
    /// The service refused the request, or its answer is unusable.
    Rejected(String),
}

impl Failure {
    /// What an error answer with `status` means, of the error `kind` (`__type` or `Code`,
    /// possibly with its namespace) saying `message`.
    pub(super) fn of(status: StatusCode, kind: &str, message: &str) -> Self {
        let name = kind.rsplit(TYPE_SEPARATOR).next().unwrap_or(kind);
        let reason = format!("{status} {name}: {message}");
        if KEY_ERRORS.contains(&name) {
            Self::Keys(reason)
        } else if PASSING_ERRORS.contains(&name)
            || status.is_server_error()
            || status == StatusCode::TOO_MANY_REQUESTS
        {
            Self::Unavailable(reason)
        } else {
            Self::Rejected(reason)
        }
    }

    pub(super) fn into_error(self, id: &KeyId, endpoint: &Url) -> StorageError {
        match self {
            Self::Unavailable(reason) => StorageError::unavailable(Unavailable(format!(
                "the key encryption key {id} at {endpoint}: {reason}"
            ))),
            Self::Keys(reason) | Self::Rejected(reason) => StorageError::encryption(format!(
                "the key encryption key {id} at {endpoint}: {reason}"
            )),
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

    fn kind(status: u16, error: &str) -> &'static str {
        match Failure::of(StatusCode::from_u16(status).unwrap(), error, "") {
            Failure::Unavailable(_) => "unavailable",
            Failure::Keys(_) => "keys",
            Failure::Rejected(_) => "rejected",
        }
    }

    #[test]
    fn errors_are_told_by_their_type_and_status() {
        assert_eq!(kind(400, "ThrottlingException"), "unavailable");
        assert_eq!(kind(500, "KMSInternalException"), "unavailable");
        assert_eq!(kind(503, ""), "unavailable");
        assert_eq!(
            kind(400, "com.amazon.coral.service#ExpiredTokenException"),
            "keys"
        );
        assert_eq!(kind(400, "InvalidCiphertextException"), "rejected");
        assert_eq!(kind(400, "AccessDeniedException"), "rejected");
    }

    #[test]
    fn only_a_service_that_cannot_answer_now_is_unavailable_storage() {
        let id = KeyId::try_from("aws-1".to_owned()).unwrap();
        let endpoint = Url::parse("https://kms.eu-central-1.amazonaws.com/").unwrap();
        let unavailable = Failure::Unavailable("throttled".to_owned()).into_error(&id, &endpoint);
        assert_eq!(unavailable.kind(), ErrorKind::Unavailable);
        let rejected = Failure::Rejected("bad ciphertext".to_owned()).into_error(&id, &endpoint);
        assert_eq!(rejected.kind(), ErrorKind::Encryption);
        assert!(
            rejected.to_string().contains("aws-1 at https://kms."),
            "{rejected}"
        );
    }
}
