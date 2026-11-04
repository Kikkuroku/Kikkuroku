//! [`Failure`]s from the errors components meet, so `?` answers them.

use crate::http::HttpError;
use crate::types::Failure;

/// Malformed JSON, or JSON of another shape, is input the component cannot handle.
impl From<serde_json::Error> for Failure {
    fn from(error: serde_json::Error) -> Self {
        Self::Invalid(error.to_string())
    }
}

/// A refused request fails the same way next time; an unreachable or oversized answer may not.
impl From<HttpError> for Failure {
    fn from(error: HttpError) -> Self {
        match error {
            HttpError::Refused(reason) => Self::Invalid(reason),
            HttpError::Unavailable(reason) => Self::Unavailable(reason),
            HttpError::TooLarge => Self::Unavailable(TOO_LARGE.to_owned()),
        }
    }
}

const TOO_LARGE: &str = "the answer is larger than the server reads";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_become_failures_by_whether_a_retry_may_pass() {
        let malformed = serde_json::from_str::<serde_json::Value>("{").unwrap_err();
        assert!(matches!(Failure::from(malformed), Failure::Invalid(_)));
        assert!(matches!(
            Failure::from(HttpError::Refused("not https".to_owned())),
            Failure::Invalid(_)
        ));
        assert!(matches!(
            Failure::from(HttpError::Unavailable("timed out".to_owned())),
            Failure::Unavailable(_)
        ));
        assert!(matches!(
            Failure::from(HttpError::TooLarge),
            Failure::Unavailable(_)
        ));
    }
}
