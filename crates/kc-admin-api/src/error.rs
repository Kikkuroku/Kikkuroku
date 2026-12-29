use std::borrow::Cow;
use std::error::Error;
use std::fmt;
use std::time::Duration;

use axum::http::header::{CONTENT_TYPE, RETRY_AFTER, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use chrono::TimeDelta;
use kc_core::PasswordChangeError;
use kc_core::security_log::Refusal;
use kc_crypto::{CryptoError, CryptoErrorKind};
use kc_media::MediaType;
use kc_model::{AcrValue, FieldPath, Invalid, Refusals, Refused, Violation};
use kc_oidc::step_up;
use kc_oidc::{OAuthError, OAuthErrorKind, Reason};
use kc_storage::{ErrorKind, StorageError};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::auth::Denied;

/// Problem `type` of every response: the HTTP status says it all (RFC 9457 section 4.2.1).
const PROBLEM_TYPE: &str = "about:blank";

mod detail {
    pub(super) const NOT_FOUND: &str = "not found";
    pub(super) const METHOD_NOT_ALLOWED: &str = "this path does not serve this method";
    pub(super) const MISSING_TOKEN: &str = "a bearer token is required";
    pub(super) const INVALID_TOKEN: &str = "the bearer token is invalid";
    pub(super) const FORBIDDEN: &str = "not allowed";
    pub(super) const VALIDATION: &str = "the request has invalid fields";
    pub(super) const RETRY: &str = "concurrent modification, retry";
    pub(super) const STORAGE_UNAVAILABLE: &str = "the storage is unavailable, retry later";
    pub(super) const BUSY: &str = "too many password checks at once, retry later";
    pub(super) const INTERNAL: &str = "internal error";
    pub(super) const MEDIA_TYPE: &str = "expected application/json";
    pub(super) const SCANNER_UNAVAILABLE: &str = "the malware scanner is unavailable, retry later";
    pub(super) const INSUFFICIENT_AUTHENTICATION: &str =
        "the operation needs a more recent or stronger authentication";
}

/// Seconds clients are asked to wait (`Retry-After`) before trying again.
mod retry_after {
    /// After a concurrent modification: at once.
    pub(super) const CONFLICT: &str = "1";
    /// While the storage or the malware scanner cannot be reached.
    pub(super) const OUTAGE: &str = "5";
    /// The shortest wait a limit asks for.
    pub(super) const LEAST: u64 = 1;
}

/// Marks the answer to a request whose transaction lost to a concurrent one, so that a request
/// made against a version can answer as outdated instead (`preconditions`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct ConcurrentModification;

/// `WWW-Authenticate` challenges (RFC 6750 section 3).
mod challenge {
    pub(super) const BEARER: &str = "Bearer";
    pub(super) const INVALID_TOKEN: &str = r#"Bearer error="invalid_token""#;
}

/// A refused field as the problem lists it: its JSON path (`oidc.redirectUris[0]`), the
/// violation's message key (Keycloak's where Keycloak refuses the same way), the English
/// message and the message's arguments.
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
pub enum AdminErrorKind {
    /// Malformed request or invalid fields (400).
    InvalidRequest,
    /// Missing or invalid bearer token (401).
    Unauthenticated,
    /// The caller may not perform the operation (403).
    Forbidden,
    NotFound,
    /// A path the API serves, with a method it does not serve there (405).
    MethodNotAllowed,
    /// Duplicates, entities in use, cycles and concurrent modifications (409).
    Conflict,
    /// The resource changed since the version a change was made against (412).
    PreconditionFailed,
    /// More of something than a period allows; `Retry-After` says when to come back (429).
    TooManyRequests,
    UnsupportedMediaType,
    /// A system the operation relies on refused it, e.g. the realm's mail server (502).
    BadGateway,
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
            Self::MethodNotAllowed => "method_not_allowed",
            Self::Conflict => "conflict",
            Self::PreconditionFailed => "precondition_failed",
            Self::TooManyRequests => "too_many_requests",
            Self::UnsupportedMediaType => "unsupported_media_type",
            Self::BadGateway => "bad_gateway",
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
            Self::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            Self::Conflict => StatusCode::CONFLICT,
            Self::PreconditionFailed => StatusCode::PRECONDITION_FAILED,
            Self::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
            Self::UnsupportedMediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::BadGateway => StatusCode::BAD_GATEWAY,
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
    /// The message key of a refusal (a conflict); field errors carry their own.
    code: Option<String>,
    errors: Refusals,
    challenge: Option<Cow<'static, str>>,
    /// The transaction lost to a concurrent one; retrying may succeed.
    concurrent: bool,
    /// Seconds until a limit lets the request through again.
    wait: Option<u64>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    code: Option<&'a str>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    errors: Vec<FieldErrorRepresentation>,
}

impl AdminError {
    fn new(kind: AdminErrorKind, detail: impl Into<Cow<'static, str>>) -> Self {
        Self(Box::new(Repr {
            kind,
            detail: detail.into(),
            code: None,
            errors: Vec::new(),
            challenge: None,
            concurrent: false,
            wait: None,
        }))
    }

    /// A limit refuses the request the way `violation` says, for `wait` from now on.
    pub(crate) fn too_many_requests(violation: &impl Violation, wait: TimeDelta) -> Self {
        let limited =
            Self::new(AdminErrorKind::TooManyRequests, violation.text()).with_code(violation.key());
        let seconds = u64::try_from(wait.num_seconds())
            .unwrap_or_default()
            .max(retry_after::LEAST);
        Self(Box::new(Repr {
            wait: Some(seconds),
            ..*limited.0
        }))
    }

    pub fn not_found() -> Self {
        Self::new(AdminErrorKind::NotFound, detail::NOT_FOUND)
    }

    /// The API routes no operation at the request's path.
    pub(crate) fn unrouted() -> Self {
        let refusal = crate::violation::Refusal::UnknownOperation;
        Self::new(AdminErrorKind::NotFound, refusal.text()).with_code(refusal.key())
    }

    pub(crate) fn method_not_allowed() -> Self {
        Self::new(AdminErrorKind::MethodNotAllowed, detail::METHOD_NOT_ALLOWED)
    }

    pub fn invalid_request(detail: impl Into<Cow<'static, str>>) -> Self {
        Self::new(AdminErrorKind::InvalidRequest, detail)
    }

    pub fn validation(errors: Refusals) -> Self {
        Self(Box::new(Repr {
            errors,
            ..*Self::invalid_request(detail::VALIDATION).0
        }))
    }

    /// The request conflicts with the stored state the way `violation` says.
    pub fn conflict(violation: &impl Violation) -> Self {
        Self::new(AdminErrorKind::Conflict, violation.text()).with_code(violation.key())
    }

    /// A malformed request the way `violation` says.
    pub(crate) fn invalid(violation: &impl Violation) -> Self {
        Self::invalid_request(violation.text()).with_code(violation.key())
    }

    /// The actor may not do what the request asks, the way `violation` says.
    pub(crate) fn forbidden(violation: &impl Violation) -> Self {
        Self::new(AdminErrorKind::Forbidden, violation.text()).with_code(violation.key())
    }

    /// The resource is no longer at a version the request's `If-Match` names.
    pub(crate) fn precondition_failed(violation: &impl Violation) -> Self {
        Self::new(AdminErrorKind::PreconditionFailed, violation.text()).with_code(violation.key())
    }

    fn with_code(self, code: impl Into<String>) -> Self {
        Self(Box::new(Repr {
            code: Some(code.into()),
            ..*self.0
        }))
    }

    pub(crate) fn missing_token() -> Self {
        Self(Box::new(Repr {
            challenge: Some(challenge::BEARER.into()),
            ..*Self::new(AdminErrorKind::Unauthenticated, detail::MISSING_TOKEN).0
        }))
    }

    pub(crate) fn invalid_token() -> Self {
        Self(Box::new(Repr {
            challenge: Some(challenge::INVALID_TOKEN.into()),
            ..*Self::new(AdminErrorKind::Unauthenticated, detail::INVALID_TOKEN).0
        }))
    }

    /// The actor's session lacks an authentication at most `max_age` old reaching `acr`, so
    /// the client has to obtain a new token after another login (RFC 9470).
    pub(crate) fn insufficient_authentication(max_age: Duration, acr: Option<&AcrValue>) -> Self {
        Self(Box::new(Repr {
            challenge: Some(step_up::challenge(max_age, acr).into()),
            ..*Self::new(
                AdminErrorKind::Unauthenticated,
                detail::INSUFFICIENT_AUTHENTICATION,
            )
            .0
        }))
    }

    /// The malware scanner could not judge an upload, so it is not taken.
    pub(crate) fn scanner_unavailable() -> Self {
        Self::new(AdminErrorKind::Unavailable, detail::SCANNER_UNAVAILABLE)
    }

    pub(crate) fn unsupported_media_type() -> Self {
        Self::new(AdminErrorKind::UnsupportedMediaType, detail::MEDIA_TYPE)
    }

    pub(crate) fn bad_gateway(detail: impl Into<Cow<'static, str>>) -> Self {
        Self::new(AdminErrorKind::BadGateway, detail)
    }

    pub fn internal() -> Self {
        Self::new(AdminErrorKind::Internal, detail::INTERNAL)
    }

    /// The message key of a refusal, e.g. `error-superior`.
    pub fn code(&self) -> Option<&str> {
        self.0.code.as_deref()
    }

    pub fn kind(&self) -> AdminErrorKind {
        self.0.kind
    }

    pub fn field_errors(&self) -> &[Refused] {
        &self.0.errors
    }

    /// The error with its field errors moved below `parent`.
    #[must_use]
    pub fn within(self, parent: &FieldPath) -> Self {
        let errors = self
            .0
            .errors
            .into_iter()
            .map(|error| error.within(parent.clone()))
            .collect();
        Self(Box::new(Repr { errors, ..*self.0 }))
    }
}

impl fmt::Display for AdminError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.0.kind.code(), self.0.detail)
    }
}

impl Error for AdminError {}

impl From<Refusals> for AdminError {
    fn from(errors: Refusals) -> Self {
        Self::validation(errors)
    }
}

impl From<StorageError> for AdminError {
    fn from(err: StorageError) -> Self {
        match err.kind() {
            ErrorKind::NotFound => Self::not_found(),
            ErrorKind::Duplicate => Self::new(AdminErrorKind::Conflict, err.to_string())
                .with_code(Invalid::Exists.key()),
            ErrorKind::Constraint => Self::new(AdminErrorKind::Conflict, err.to_string()),
            ErrorKind::InvalidReference => Self::invalid_request(err.to_string()),
            ErrorKind::StaleVersion | ErrorKind::Conflict => {
                let conflict = Self::new(AdminErrorKind::Conflict, detail::RETRY);
                Self(Box::new(Repr {
                    concurrent: true,
                    ..*conflict.0
                }))
            }
            ErrorKind::Unavailable => {
                tracing::warn!(error = %err, "storage unavailable");
                Self::new(AdminErrorKind::Unavailable, detail::STORAGE_UNAVAILABLE)
            }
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

impl From<CryptoError> for AdminError {
    fn from(err: CryptoError) -> Self {
        if err.kind() == CryptoErrorKind::Busy {
            tracing::warn!(error = %err, "password hashing is saturated");
            return Self::new(AdminErrorKind::Unavailable, detail::BUSY);
        }
        tracing::error!(error = %err, "crypto failure");
        Self::internal()
    }
}

/// Failures of bearer token verification; storage failures were logged by `kc-oidc`.
impl From<OAuthError> for AdminError {
    fn from(err: OAuthError) -> Self {
        match err.kind() {
            OAuthErrorKind::ServerError => Self::internal(),
            OAuthErrorKind::TemporarilyUnavailable => Self::new(
                AdminErrorKind::Unavailable,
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

impl From<Denied> for AdminError {
    fn from(_: Denied) -> Self {
        Self::new(AdminErrorKind::Forbidden, detail::FORBIDDEN)
    }
}

impl IntoResponse for AdminError {
    fn into_response(self) -> Response {
        let status = self.0.kind.status();
        let refusal = matches!(
            self.0.kind,
            AdminErrorKind::Unauthenticated | AdminErrorKind::Forbidden
        )
        .then(|| Refusal::new(self.0.code.as_deref().unwrap_or(self.0.kind.code())))
        .map(Extension);
        let body = Json(Problem {
            type_uri: PROBLEM_TYPE,
            title: status.canonical_reason().unwrap_or_default(),
            status: status.as_u16(),
            kind: self.0.kind.code(),
            detail: &self.0.detail,
            code: self.0.code.as_deref(),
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
        let retry_after = match (self.0.kind, self.0.wait) {
            (_, Some(seconds)) => Some(HeaderValue::from(seconds)),
            (AdminErrorKind::Unavailable, None) => {
                Some(HeaderValue::from_static(retry_after::OUTAGE))
            }
            _ if self.0.concurrent => Some(HeaderValue::from_static(retry_after::CONFLICT)),
            _ => None,
        }
        .map(|seconds| (RETRY_AFTER, seconds));
        let concurrent = self
            .0
            .concurrent
            .then_some(Extension(ConcurrentModification));
        let headers: HeaderMap = [Some(content_type), challenge, retry_after]
            .into_iter()
            .flatten()
            .collect();
        (status, refusal, concurrent, headers, body).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(reason: Reason) -> (AdminErrorKind, String) {
        let error = AdminError::from(OAuthError::from(reason));
        (error.kind(), error.0.detail.into_owned())
    }

    #[test]
    fn saturated_password_hashing_asks_admins_to_come_back_later() {
        let busy = AdminError::from(CryptoError::busy("line full"));
        assert_eq!(busy.kind(), AdminErrorKind::Unavailable);
        assert_eq!(busy.0.detail, detail::BUSY);
        let failed = AdminError::from(CryptoError::internal("no randomness"));
        assert_eq!(failed.kind(), AdminErrorKind::Internal);
    }

    #[test]
    fn an_outage_while_verifying_the_token_is_not_a_conflict() {
        assert_eq!(
            answer(Reason::StorageUnavailable),
            (
                AdminErrorKind::Unavailable,
                detail::STORAGE_UNAVAILABLE.to_owned()
            )
        );
        assert_eq!(
            answer(Reason::ConcurrentRequest),
            (AdminErrorKind::Unavailable, detail::RETRY.to_owned())
        );
        assert_eq!(
            answer(Reason::InvalidToken).0,
            AdminErrorKind::Unauthenticated
        );
    }
}
