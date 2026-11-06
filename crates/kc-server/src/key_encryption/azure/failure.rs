//! What the error answers of Key Vault and Microsoft Entra ID mean.

use reqwest::StatusCode;
use serde::Deserialize;

pub(super) use super::super::failure::Failure;

/// The error answer of Key Vault, or of Entra ID's token endpoint.
#[derive(Debug, Default, Deserialize)]
#[serde(untagged)]
enum ErrorAnswer {
    Vault {
        error: VaultError,
    },
    Entra {
        error: String,
        #[serde(default)]
        error_description: String,
    },
    #[default]
    Unreadable,
}

#[derive(Debug, Deserialize)]
struct VaultError {
    #[serde(default)]
    code: String,
    #[serde(default)]
    message: String,
}

/// What an error answer with `status` and `body` means.
pub(super) fn of(status: StatusCode, body: &[u8]) -> Failure {
    let answer: ErrorAnswer = serde_json::from_slice(body).unwrap_or_default();
    let (name, message) = match &answer {
        ErrorAnswer::Vault { error } => (error.code.as_str(), error.message.as_str()),
        ErrorAnswer::Entra {
            error,
            error_description,
        } => (error.as_str(), error_description.as_str()),
        ErrorAnswer::Unreadable => ("", ""),
    };
    let reason = format!("{status} {name}: {message}");
    if status == StatusCode::UNAUTHORIZED {
        Failure::Keys(reason)
    } else if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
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
        let vault = |code: &str| format!(r#"{{"error": {{"code": "{code}", "message": "m"}}}}"#);
        assert_eq!(kind(401, &vault("Unauthorized")), "keys");
        assert_eq!(kind(403, &vault("Forbidden")), "rejected");
        assert_eq!(kind(400, &vault("BadParameter")), "rejected");
        assert_eq!(kind(429, &vault("Throttled")), "unavailable");
        assert_eq!(kind(503, ""), "unavailable");
        assert_eq!(
            kind(
                400,
                r#"{"error": "invalid_client", "error_description": "AADSTS7000215"}"#
            ),
            "rejected"
        );
    }
}
