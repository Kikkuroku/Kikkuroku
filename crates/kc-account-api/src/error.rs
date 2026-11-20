use std::borrow::Cow;
use std::error::Error;
use std::fmt;
use std::time::Duration;

use axum::Json;
use axum::http::header::{CONTENT_TYPE, RETRY_AFTER, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use kc_media::MediaType;
use kc_model::{AcrValue, Refusals, Refused};
use kc_oidc::step_up;
use kc_oidc::{OAuthError, OAuthErrorKind, Reason};
use kc_storage::{ErrorKind, StorageError};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Problem `type` of every response: the HTTP status says it all (RFC 9457 section 4.2.1).
const PROBLEM_TYPE: &str = "about:blank";

mod detail {
    pub(super) const NOT_FOUND: &str = "not found";
    pub(super) const MISSING_TOKEN: &str = "a bearer token is required";
    pub(super) const INVALID_TOKEN: &str = "the bearer token is invalid";
    pub(super) const FORBIDDEN: &str = "not allowed";
    pub(super) const VALIDATION: &str = "the request has invalid fields";
    pub(super) const RETRY: &str = "concurrent modification, retry";
    pub(super) const STORAGE_UNAVAILABLE: &str = "the storage is unavailable, retry later";
    pub(super) const INTERNAL: &str = "internal error";
    pub(super) const INSUFFICIENT_AUTHENTICATION: &str =
        "the operation needs a more recent or stronger authentication";
}

/// Seconds clients are asked to wait (`Retry-After`) before trying again.
mod retry_after {
    /// After a concurrent modification: at once.
    pub(super) const CONFLICT: &str = "1";
    /// While the storage cannot be reached.
    pub(super) const OUTAGE: &str = "5";
}

/// `WWW-Authenticate` challenges (RFC 6750 section 3).
mod challenge {
    pub(super) const BEARER: &str = "Bearer";
    pub(super) const INVALID_TOKEN: &str = r#"Bearer error="invalid_token""#;
}

/// A refused field as the problem lists it: its JSON path, the violation's message key, the
/// English message and the message's arguments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FieldErrorRepresentation {
    pub field: String,
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<String>,
}

impl From<&Refused> for FieldErrorRepresentation {
    fn from(refused: &Refused) -> Self {
        Self {
            field: refused.at().to_string(),
            code: refused.key(),
            message: refused.text(),
            parameters: refused.arguments(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AccountErrorKind {
    /// Malformed request or invalid fields (400).
    InvalidRequest,
    /// Missing or invalid bearer token (401).
    Unauthenticated,
    /// The token's roles do not allow the operation (403).
    Forbidden,
    NotFound,
    /// Taken usernames or addresses and concurrent modifications (409).
    Conflict,
    Unavailable,
    Internal,
}

impl AccountErrorKind {
    /// The `kind` member of the problem details.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::Unauthenticated => "unauthenticated",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::Unavailable => "unavailable",
            Self::Internal => "internal",
        }
    }

    pub const fn status(self) -> StatusCode {
        match self {
            Self::InvalidRequest => StatusCode::BAD_REQUEST,
            Self::Unauthenticated => StatusCode::UNAUTHORIZED,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Conflict => StatusCode::CONFLICT,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

/// An error response: RFC 9457 problem details with a typed `kind` and field errors.
#[derive(Debug)]
pub struct AccountError(Box<Repr>);

#[derive(Debug)]
struct Repr {
    kind: AccountErrorKind,
    detail: Cow<'static, str>,
    errors: Refusals,
    challenge: Option<Cow<'static, str>>,
    /// The transaction lost to a concurrent one; retrying may succeed.
    concurrent: bool,
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Problem<'a> {
    #[serde(rename = "type")]
    type_uri: &'static str,
    title: &'a str,
    status: u16,
    kind: &'static str,
    detail: &'a str,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    errors: Vec<FieldErrorRepresentation>,
}

impl AccountError {
    fn new(kind: AccountErrorKind, detail: impl Into<Cow<'static, str>>) -> Self {
        Self(Box::new(Repr {
            kind,
            detail: detail.into(),
            errors: Vec::new(),
            challenge: None,
            concurrent: false,
        }))
    }

    pub fn not_found() -> Self {
        Self::new(AccountErrorKind::NotFound, detail::NOT_FOUND)
    }

    pub fn invalid_request(detail: impl Into<Cow<'static, str>>) -> Self {
        Self::new(AccountErrorKind::InvalidRequest, detail)
    }

    pub fn validation(errors: Refusals) -> Self {
        Self(Box::new(Repr {
            errors,
            ..*Self::new(AccountErrorKind::InvalidRequest, detail::VALIDATION).0
        }))
    }

    /// A conflict with what is stored, as the field errors say.
    pub fn conflict(errors: Refusals) -> Self {
        Self(Box::new(Repr {
            errors,
            ..*Self::new(AccountErrorKind::Conflict, detail::VALIDATION).0
        }))
    }

    pub(crate) fn forbidden() -> Self {
        Self::new(AccountErrorKind::Forbidden, detail::FORBIDDEN)
    }

    pub(crate) fn missing_token() -> Self {
        Self(Box::new(Repr {
            challenge: Some(challenge::BEARER.into()),
            ..*Self::new(AccountErrorKind::Unauthenticated, detail::MISSING_TOKEN).0
        }))
    }

    pub(crate) fn invalid_token() -> Self {
        Self(Box::new(Repr {
            challenge: Some(challenge::INVALID_TOKEN.into()),
            ..*Self::new(AccountErrorKind::Unauthenticated, detail::INVALID_TOKEN).0
        }))
    }

    /// The token's session lacks an authentication at most `max_age` old reaching `acr`, so
    /// the client has to obtain a new token after another login (RFC 9470).
    pub(crate) fn insufficient_authentication(max_age: Duration, acr: Option<&AcrValue>) -> Self {
        Self(Box::new(Repr {
            challenge: Some(step_up::challenge(max_age, acr).into()),
            ..*Self::new(
                AccountErrorKind::Unauthenticated,
                detail::INSUFFICIENT_AUTHENTICATION,
            )
            .0
        }))
    }

    pub(crate) fn internal() -> Self {
        Self::new(AccountErrorKind::Internal, detail::INTERNAL)
    }

    pub fn kind(&self) -> AccountErrorKind {
        self.0.kind
    }

    pub fn field_errors(&self) -> &[Refused] {
        &self.0.errors
    }
}

impl fmt::Display for AccountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.0.kind.code(), self.0.detail)
    }
}

impl Error for AccountError {}

impl From<StorageError> for AccountError {
    fn from(err: StorageError) -> Self {
        match err.kind() {
            ErrorKind::NotFound => Self::not_found(),
            ErrorKind::StaleVersion | ErrorKind::Conflict => Self(Box::new(Repr {
                concurrent: true,
                ..*Self::new(AccountErrorKind::Conflict, detail::RETRY).0
            })),
            ErrorKind::Unavailable => {
                tracing::warn!(error = %err, "storage unavailable");
                Self::new(AccountErrorKind::Unavailable, detail::STORAGE_UNAVAILABLE)
            }
            _ => {
                tracing::error!(error = %err, "storage failure");
                Self::internal()
            }
        }
    }
}

/// Failures of bearer token verification; storage failures were logged by `kc-oidc`.
impl From<OAuthError> for AccountError {
    fn from(err: OAuthError) -> Self {
        match err.kind() {
            OAuthErrorKind::ServerError => Self::internal(),
            OAuthErrorKind::TemporarilyUnavailable => Self::new(
                AccountErrorKind::Unavailable,
                match err.reason() {
                    Reason::StorageUnavailable => Cow::Borrowed(detail::STORAGE_UNAVAILABLE),
                    Reason::ConcurrentRequest => Cow::Borrowed(detail::RETRY),
                    _ => Cow::Owned(err.description()),
                },
            ),
            _ => Self::invalid_token(),
        }
    }
}

impl IntoResponse for AccountError {
    fn into_response(self) -> Response {
        let status = self.0.kind.status();
        let body = Json(Problem {
            type_uri: PROBLEM_TYPE,
            title: status.canonical_reason().unwrap_or_default(),
            status: status.as_u16(),
            kind: self.0.kind.code(),
            detail: &self.0.detail,
            errors: self
                .0
                .errors
                .iter()
                .map(FieldErrorRepresentation::from)
                .collect(),
        })
        .into_response();
        let content_type = (
            CONTENT_TYPE,
            const { HeaderValue::from_static(MediaType::ProblemJson.as_str()) },
        );
        let challenge = self
            .0
            .challenge
            .as_deref()
            .and_then(|challenge| HeaderValue::from_str(challenge).ok())
            .map(|challenge| (WWW_AUTHENTICATE, challenge));
        let retry_after = match self.0.kind {
            AccountErrorKind::Unavailable => Some(retry_after::OUTAGE),
            _ if self.0.concurrent => Some(retry_after::CONFLICT),
            _ => None,
        }
        .map(|seconds| (RETRY_AFTER, HeaderValue::from_static(seconds)));
        let headers: HeaderMap = [Some(content_type), challenge, retry_after]
            .into_iter()
            .flatten()
            .collect();
        (status, headers, body).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(error: AccountError) -> (StatusCode, Option<String>, String) {
        let detail = error.0.detail.clone().into_owned();
        let response = error.into_response();
        let retry_after = response
            .headers()
            .get(RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        (response.status(), retry_after, detail)
    }

    #[test]
    fn an_outage_while_verifying_the_token_is_not_a_conflict() {
        assert_eq!(
            answer(OAuthError::from(Reason::StorageUnavailable).into()),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Some(retry_after::OUTAGE.to_owned()),
                detail::STORAGE_UNAVAILABLE.to_owned()
            )
        );
        assert_eq!(
            answer(OAuthError::from(Reason::ConcurrentRequest).into()).2,
            detail::RETRY
        );
    }

    #[test]
    fn storage_failures_say_when_to_retry() {
        let lost = StorageError::conflict("could not serialize access");
        assert_eq!(
            answer(lost.into()),
            (
                StatusCode::CONFLICT,
                Some(retry_after::CONFLICT.to_owned()),
                detail::RETRY.to_owned()
            )
        );
        assert_eq!(answer(AccountError::not_found()).1, None);
    }
}
