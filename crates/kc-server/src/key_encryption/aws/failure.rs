//! What KMS's and STS's error answers mean.

use reqwest::StatusCode;

pub(super) use super::super::failure::Failure;
use super::vocabulary::{KEY_ERRORS, PASSING_ERRORS, TYPE_SEPARATOR};

/// What an error answer with `status` means, of the error `kind` (`__type` or `Code`, possibly
/// with its namespace) saying `message`.
pub(super) fn of(status: StatusCode, kind: &str, message: &str) -> Failure {
    let name = kind.rsplit(TYPE_SEPARATOR).next().unwrap_or(kind);
    let reason = format!("{status} {name}: {message}");
    if KEY_ERRORS.contains(&name) {
        Failure::Keys(reason)
    } else if PASSING_ERRORS.contains(&name)
        || status.is_server_error()
        || status == StatusCode::TOO_MANY_REQUESTS
    {
        Failure::Unavailable(reason)
    } else {
        Failure::Rejected(reason)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(status: u16, error: &str) -> &'static str {
        match of(StatusCode::from_u16(status).unwrap(), error, "") {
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
}
