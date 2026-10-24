use std::borrow::Cow;
use std::error::Error;
use std::fmt;

use axum::Json;
use axum::http::header::{CONTENT_TYPE, WWW_AUTHENTICATE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use kc_core::{PasswordChangeError, PolicyViolation};
use kc_crypto::CryptoError;
use kc_oidc::{OAuthError, OAuthErrorKind};
use kc_storage::{ErrorKind, StorageError};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::auth::Denied;
use crate::vocabulary::{media_type, separator};

/// Problem `type` of every response: the HTTP status says it all (RFC 9457 section 4.2.1).
const PROBLEM_TYPE: &str = "about:blank";

mod detail {
    pub(super) const NOT_FOUND: &str = "not found";
    pub(super) const MISSING_TOKEN: &str = "a bearer token is required";
    pub(super) const INVALID_TOKEN: &str = "the bearer token is invalid";
    pub(super) const FORBIDDEN: &str = "not allowed";
    pub(super) const VALIDATION: &str = "the request has invalid fields";
    pub(super) const RETRY: &str = "concurrent modification, retry";
    pub(super) const INTERNAL: &str = "internal error";
    pub(super) const MEDIA_TYPE: &str = "expected application/json";
}

/// `WWW-Authenticate` challenges (RFC 6750 section 3).
mod challenge {
    pub(super) const BEARER: &str = "Bearer";
    pub(super) const INVALID_TOKEN: &str = r#"Bearer error="invalid_token""#;
}

/// A request field that failed validation: its JSON path (`oidc.redirect_uris[0]`) and why.
/// User profile errors carry a message key (Keycloak's) and its arguments instead of text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FieldError {
    pub field: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<String>,
}

impl FieldError {
    pub fn new(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            message: message.into(),
            parameters: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_parameters(self, parameters: impl IntoIterator<Item = String>) -> Self {
        Self {
            parameters: parameters.into_iter().collect(),
            ..self
        }
    }

    /// The same error for the member of the object at `parent`.
    #[must_use]
    pub fn within(self, parent: &str) -> Self {
        Self {
            field: [parent, separator::FIELD, &self.field].concat(),
            ..self
        }
    }
}

pub type FieldErrors = Vec<FieldError>;

/// `value` unless `errors` is non-empty.
pub(crate) fn validated<T>(
    value: T,
    errors: impl IntoIterator<Item = FieldError>,
) -> Result<T, FieldErrors> {
    let errors: FieldErrors = errors.into_iter().collect();
    if errors.is_empty() {
        Ok(value)
    } else {
        Err(errors)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AdminErrorKind {
    /// Malformed request or invalid fields (400).
    InvalidRequest,
    /// Missing or invalid bearer token (401).
    Unauthenticated,
    /// The caller may not perform the operation (403).
    Forbidden,
    NotFound,
    /// Duplicates, entities in use, cycles and concurrent modifications (409).
    Conflict,
    UnsupportedMediaType,
    Unavailable,
    Internal,
}

impl AdminErrorKind {
    /// The `kind` member of the problem details.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::Unauthenticated => "unauthenticated",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::UnsupportedMediaType => "unsupported_media_type",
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
            Self::UnsupportedMediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

/// An error response: RFC 9457 problem details with a typed `kind` and field errors.
#[derive(Debug)]
pub struct AdminError(Box<Repr>);

#[derive(Debug)]
struct Repr {
    kind: AdminErrorKind,
    detail: Cow<'static, str>,
    errors: FieldErrors,
    challenge: Option<&'static str>,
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
    #[serde(default, skip_serializing_if = "<[_]>::is_empty")]
    errors: &'a [FieldError],
}

impl AdminError {
    fn new(kind: AdminErrorKind, detail: impl Into<Cow<'static, str>>) -> Self {
        Self(Box::new(Repr {
            kind,
            detail: detail.into(),
            errors: Vec::new(),
            challenge: None,
        }))
    }

    pub fn not_found() -> Self {
        Self::new(AdminErrorKind::NotFound, detail::NOT_FOUND)
    }

    pub fn invalid_request(detail: impl Into<Cow<'static, str>>) -> Self {
        Self::new(AdminErrorKind::InvalidRequest, detail)
    }

    pub fn validation(errors: FieldErrors) -> Self {
        Self(Box::new(Repr {
            errors,
            ..*Self::invalid_request(detail::VALIDATION).0
        }))
    }

    pub fn conflict(detail: impl Into<Cow<'static, str>>) -> Self {
        Self::new(AdminErrorKind::Conflict, detail)
    }

    pub(crate) fn missing_token() -> Self {
        Self(Box::new(Repr {
            challenge: Some(challenge::BEARER),
            ..*Self::new(AdminErrorKind::Unauthenticated, detail::MISSING_TOKEN).0
        }))
    }

    pub(crate) fn invalid_token() -> Self {
        Self(Box::new(Repr {
            challenge: Some(challenge::INVALID_TOKEN),
            ..*Self::new(AdminErrorKind::Unauthenticated, detail::INVALID_TOKEN).0
        }))
    }

    pub(crate) fn unsupported_media_type() -> Self {
        Self::new(AdminErrorKind::UnsupportedMediaType, detail::MEDIA_TYPE)
    }

    pub(crate) fn internal() -> Self {
        Self::new(AdminErrorKind::Internal, detail::INTERNAL)
    }

    pub fn kind(&self) -> AdminErrorKind {
        self.0.kind
    }

    pub fn field_errors(&self) -> &[FieldError] {
        &self.0.errors
    }
}

impl fmt::Display for AdminError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.0.kind.code(), self.0.detail)
    }
}

impl Error for AdminError {}

impl From<FieldErrors> for AdminError {
    fn from(errors: FieldErrors) -> Self {
        Self::validation(errors)
    }
}

impl From<StorageError> for AdminError {
    fn from(err: StorageError) -> Self {
        match err.kind() {
            ErrorKind::NotFound => Self::not_found(),
            ErrorKind::Duplicate | ErrorKind::Constraint => Self::conflict(err.to_string()),
            ErrorKind::InvalidReference => Self::invalid_request(err.to_string()),
            ErrorKind::StaleVersion | ErrorKind::Conflict => Self::conflict(detail::RETRY),
            _ => {
                tracing::error!(error = %err, "storage failure");
                Self::internal()
            }
        }
    }
}

impl From<PasswordChangeError> for AdminError {
    fn from(err: PasswordChangeError) -> Self {
        match err {
            PasswordChangeError::Storage(err) => err.into(),
            PasswordChangeError::Hashing(err) => err.into(),
        }
    }
}

/// The error on `field` for a password breaking a rule of the realm's policy, with Keycloak's
/// message key and the rule's limit.
pub(crate) fn policy_error(field: impl Into<String>, violation: PolicyViolation) -> FieldError {
    FieldError::new(field, violation.message_key()).with_parameters(violation.parameters())
}

impl From<CryptoError> for AdminError {
    fn from(err: CryptoError) -> Self {
        tracing::error!(error = %err, "crypto failure");
        Self::internal()
    }
}

/// Failures of bearer token verification; storage failures were logged by `kc-oidc`.
impl From<OAuthError> for AdminError {
    fn from(err: OAuthError) -> Self {
        match err.kind() {
            OAuthErrorKind::ServerError => Self::internal(),
            OAuthErrorKind::TemporarilyUnavailable => {
                Self::new(AdminErrorKind::Unavailable, detail::RETRY)
            }
            _ => Self::invalid_token(),
        }
    }
}

impl From<Denied> for AdminError {
    fn from(_: Denied) -> Self {
        Self::new(AdminErrorKind::Forbidden, detail::FORBIDDEN)
    }
}

impl IntoResponse for AdminError {
    fn into_response(self) -> Response {
        let status = self.0.kind.status();
        let body = Json(Problem {
            type_uri: PROBLEM_TYPE,
            title: status.canonical_reason().unwrap_or_default(),
            status: status.as_u16(),
            kind: self.0.kind.code(),
            detail: &self.0.detail,
            errors: &self.0.errors,
        })
        .into_response();
        let content_type = (
            CONTENT_TYPE,
            HeaderValue::from_static(media_type::PROBLEM_JSON),
        );
        match self.0.challenge {
            Some(challenge) => (
                status,
                [
                    content_type,
                    (WWW_AUTHENTICATE, HeaderValue::from_static(challenge)),
                ],
                body,
            )
                .into_response(),
            None => (status, [content_type], body).into_response(),
        }
    }
}
