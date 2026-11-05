//! Why the engine did not do what it was asked, and what the storage makes of it.

use std::error::Error;
use std::fmt;

use kc_storage::StorageError;
use reqwest::StatusCode;
use url::Url;

use crate::config::KeyId;

/// Why the engine did not do what it was asked.
#[derive(Debug)]
pub(super) enum Failure {
    /// The server was not reached, did not answer in time, or cannot answer now.
    Unavailable(String),
    /// The server refused the token.
    Refused(String),
    /// The server refused the request, or its answer is unusable.
    Rejected(String),
}

impl Failure {
    pub(super) fn of(status: StatusCode, reason: String) -> Self {
        if status == StatusCode::FORBIDDEN {
            Self::Refused(reason)
        } else if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
            Self::Unavailable(reason)
        } else {
            Self::Rejected(reason)
        }
    }

    pub(super) fn into_error(self, id: &KeyId, address: &Url) -> StorageError {
        match self {
            Self::Unavailable(reason) => StorageError::unavailable(Unavailable(format!(
                "the key encryption key {id} at {address}: {reason}"
            ))),
            Self::Refused(reason) | Self::Rejected(reason) => StorageError::encryption(format!(
                "the key encryption key {id} at {address}: {reason}"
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

    #[test]
    fn refusals_are_told_from_an_engine_that_cannot_answer_now() {
        let kind =
            |status: u16| match Failure::of(StatusCode::from_u16(status).unwrap(), String::new()) {
                Failure::Unavailable(_) => "unavailable",
                Failure::Refused(_) => "refused",
                Failure::Rejected(_) => "rejected",
            };
        assert_eq!(kind(403), "refused");
        for unavailable in [429, 500, 503] {
            assert_eq!(kind(unavailable), "unavailable", "{unavailable}");
        }
        for rejected in [400, 404, 405] {
            assert_eq!(kind(rejected), "rejected", "{rejected}");
        }
    }

    #[test]
    fn only_an_engine_that_cannot_answer_now_is_unavailable_storage() {
        let id = KeyId::try_from("openbao-1".to_owned()).unwrap();
        let address = Url::parse("https://openbao.example").unwrap();
        let unavailable = Failure::Unavailable("sealed".to_owned()).into_error(&id, &address);
        assert_eq!(unavailable.kind(), ErrorKind::Unavailable);
        for refused in [
            Failure::Refused("permission denied".to_owned()),
            Failure::Rejected("bad ciphertext".to_owned()),
        ] {
            let error = refused.into_error(&id, &address);
            assert_eq!(error.kind(), ErrorKind::Encryption);
            assert!(
                error
                    .to_string()
                    .contains("openbao-1 at https://openbao.example"),
                "{error}"
            );
        }
    }
}
