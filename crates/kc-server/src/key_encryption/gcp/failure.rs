//! What Google's error answers mean.

use reqwest::StatusCode;
use serde::Deserialize;

pub(super) use super::super::failure::Failure;
use super::vocabulary::PASSING_STATUSES;

/// The error answer of a Google API, or of the OAuth 2.0 token endpoint.
#[derive(Debug, Default, Deserialize)]
#[serde(untagged)]
pub(super) enum ErrorAnswer {
    Api {
        error: ApiError,
    },
    OAuth {
        error: String,
        #[serde(default)]
        error_description: String,
    },
    #[default]
    Unreadable,
}

#[derive(Debug, Deserialize)]
pub(super) struct ApiError {
    #[serde(default)]
    message: String,
    #[serde(default)]
    status: String,
}

/// What an error answer with `status` and `body` means.
pub(super) fn of(status: StatusCode, body: &[u8]) -> Failure {
    let answer: ErrorAnswer = serde_json::from_slice(body).unwrap_or_default();
    let (name, message) = match &answer {
        ErrorAnswer::Api { error } => (error.status.as_str(), error.message.as_str()),
        ErrorAnswer::OAuth {
            error,
            error_description,
        } => (error.as_str(), error_description.as_str()),
        ErrorAnswer::Unreadable => ("", ""),
    };
    let reason = format!("{status} {name}: {message}");
    if status == StatusCode::UNAUTHORIZED {
        Failure::Keys(reason)
    } else if PASSING_STATUSES.contains(&name)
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

    fn kind(status: u16, body: &str) -> &'static str {
        match of(StatusCode::from_u16(status).unwrap(), body.as_bytes()) {
            Failure::Unavailable(_) => "unavailable",
            Failure::Keys(_) => "keys",
            Failure::Rejected(_) => "rejected",
        }
    }

    #[test]
    fn errors_are_told_by_their_status() {
        let api = |status: &str| {
            format!(r#"{{"error": {{"code": 400, "message": "m", "status": "{status}"}}}}"#)
        };
        assert_eq!(kind(400, &api("INVALID_ARGUMENT")), "rejected");
        assert_eq!(kind(403, &api("PERMISSION_DENIED")), "rejected");
        assert_eq!(kind(429, &api("RESOURCE_EXHAUSTED")), "unavailable");
        assert_eq!(kind(503, "<html>"), "unavailable");
        assert_eq!(kind(401, &api("UNAUTHENTICATED")), "keys");
        assert_eq!(
            kind(
                400,
                r#"{"error": "invalid_grant", "error_description": "bad"}"#
            ),
            "rejected"
        );
    }
}
