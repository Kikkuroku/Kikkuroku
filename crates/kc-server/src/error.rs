use std::borrow::Cow;

use axum::Json;
use axum::http::header::{RETRY_AFTER, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use kc_crypto::{CryptoError, CryptoErrorKind};
use kc_login::LoginError;
use kc_oidc::{OAuthError, OAuthErrorKind, Reason};
use kc_storage::{ErrorKind, StorageError};
use serde::Serialize;

/// Error codes this crate produces itself.
mod code {
    pub(super) const NOT_FOUND: &str = "not_found";
    pub(super) const SERVER_ERROR: &str = "server_error";
    pub(super) const TEMPORARILY_UNAVAILABLE: &str = "temporarily_unavailable";
    pub(super) const INVALID_REQUEST: &str = "invalid_request";
    pub(super) const EXTENSION_FAILED: &str = "extension_failed";
}

mod description {
    pub(super) const NOT_FOUND: &str = "not found";
    pub(super) const INTERNAL: &str = "internal error";
    pub(super) const RETRY: &str = "concurrent modification, retry";
    pub(super) const STORAGE_UNAVAILABLE: &str = "the storage is unavailable, retry later";
    pub(super) const BUSY: &str = "too many password checks at once, retry later";
    pub(super) const TOO_LARGE: &str = "the body is too large";
    pub(super) const EXTENSION_FAILED: &str = "the extension gave no answer";
}

/// Seconds clients are asked to wait (`Retry-After`) before trying again.
mod retry_after {
    /// After a concurrent modification: at once.
    pub(super) const CONFLICT: &str = "1";
    /// While the storage cannot be reached or fails over.
    pub(super) const OUTAGE: &str = "5";
}

/// `WWW-Authenticate` challenges (RFC 6749 section 5.2, RFC 6750 section 3).
mod challenge {
    pub(super) const BASIC: &str = "Basic";
    pub(super) const INVALID_TOKEN: &str = r#"Bearer error="invalid_token""#;
    pub(super) const INSUFFICIENT_SCOPE: &str = r#"Bearer error="insufficient_scope""#;
}

/// An error response in the OAuth `{"error", "error_description"}` shape; storage, crypto and
/// OAuth errors convert into it, so extension handlers return it too.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    error: &'static str,
    description: Cow<'static, str>,
    challenge: Option<&'static str>,
    retry_after: Option<&'static str>,
}

#[derive(Serialize)]
struct Body<'a> {
    error: &'a str,
    error_description: &'a str,
}

impl ApiError {
    const fn new(status: StatusCode, error: &'static str, description: Cow<'static, str>) -> Self {
        Self {
            status,
            error,
            description,
            challenge: None,
            retry_after: None,
        }
    }

    pub const fn not_found() -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            code::NOT_FOUND,
            Cow::Borrowed(description::NOT_FOUND),
        )
    }

    /// The `error` code of the response.
    pub(crate) const fn code(&self) -> &'static str {
        self.error
    }

    pub(crate) fn unavailable(description: impl Into<Cow<'static, str>>) -> Self {
        Self {
            retry_after: Some(retry_after::CONFLICT),
            ..Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                code::TEMPORARILY_UNAVAILABLE,
                description.into(),
            )
        }
    }

    /// The storage cannot do the work now; the client should come back after a while.
    pub(crate) fn storage_unavailable() -> Self {
        Self {
            retry_after: Some(retry_after::OUTAGE),
            ..Self::unavailable(description::STORAGE_UNAVAILABLE)
        }
    }

    /// Too many password hashes run and wait; the client should come back after a while.
    pub(crate) fn busy() -> Self {
        Self {
            retry_after: Some(retry_after::OUTAGE),
            ..Self::unavailable(description::BUSY)
        }
    }

    pub(crate) const fn too_large() -> Self {
        Self::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            code::INVALID_REQUEST,
            Cow::Borrowed(description::TOO_LARGE),
        )
    }

    /// An extension failed to answer; `status` tells whether it may answer later.
    pub(crate) const fn extension_failed(status: StatusCode) -> Self {
        Self::new(
            status,
            code::EXTENSION_FAILED,
            Cow::Borrowed(description::EXTENSION_FAILED),
        )
    }

    pub(crate) const fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            code::SERVER_ERROR,
            Cow::Borrowed(description::INTERNAL),
        )
    }
}

impl From<StorageError> for ApiError {
    fn from(err: StorageError) -> Self {
        match err.kind() {
            ErrorKind::NotFound => Self::not_found(),
            ErrorKind::Conflict | ErrorKind::StaleVersion => Self::unavailable(description::RETRY),
            ErrorKind::Unavailable => {
                tracing::warn!(error = %err, "storage unavailable");
                Self::storage_unavailable()
            }
            _ => {
                tracing::error!(error = %err, "storage failure");
                Self::internal()
            }
        }
    }
}

impl From<CryptoError> for ApiError {
    fn from(err: CryptoError) -> Self {
        if err.kind() == CryptoErrorKind::Busy {
            tracing::warn!(error = %err, "password hashing is saturated");
            return Self::busy();
        }
        tracing::error!(error = %err, "crypto failure");
        Self::internal()
    }
}

impl From<LoginError> for ApiError {
    fn from(err: LoginError) -> Self {
        if err.is_unavailable() {
            tracing::warn!(error = %err, "storage unavailable");
            Self::storage_unavailable()
        } else if err.is_busy() {
            tracing::warn!(error = %err, "password hashing is saturated");
            Self::busy()
        } else if err.is_retryable() {
            Self::unavailable(description::RETRY)
        } else {
            tracing::error!(error = %err, "login failure");
            Self::internal()
        }
    }
}

impl From<OAuthError> for ApiError {
    fn from(err: OAuthError) -> Self {
        let kind = err.kind();
        let (status, challenge) = match kind {
            OAuthErrorKind::InvalidClient => (StatusCode::UNAUTHORIZED, Some(challenge::BASIC)),
            OAuthErrorKind::InvalidToken => {
                (StatusCode::UNAUTHORIZED, Some(challenge::INVALID_TOKEN))
            }
            OAuthErrorKind::InsufficientScope => {
                (StatusCode::FORBIDDEN, Some(challenge::INSUFFICIENT_SCOPE))
            }
            OAuthErrorKind::RequestDenied => (StatusCode::FORBIDDEN, None),
            OAuthErrorKind::NotFound => (StatusCode::NOT_FOUND, None),
            OAuthErrorKind::ServerError => (StatusCode::INTERNAL_SERVER_ERROR, None),
            OAuthErrorKind::TemporarilyUnavailable => (StatusCode::SERVICE_UNAVAILABLE, None),
            _ => (StatusCode::BAD_REQUEST, None),
        };
        let retry_after = match err.reason() {
            Reason::StorageUnavailable => Some(retry_after::OUTAGE),
            _ if kind == OAuthErrorKind::TemporarilyUnavailable => Some(retry_after::CONFLICT),
            _ => None,
        };
        Self {
            challenge,
            retry_after,
            ..Self::new(status, kind.code(), Cow::Owned(err.description()))
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = Json(Body {
            error: self.error,
            error_description: &self.description,
        });
        let headers = [
            self.challenge
                .map(|challenge| (WWW_AUTHENTICATE, challenge)),
            self.retry_after.map(|seconds| (RETRY_AFTER, seconds)),
        ]
        .into_iter()
        .flatten()
        .filter_map(|(name, value)| HeaderValue::from_str(value).ok().map(|value| (name, value)))
        .collect::<HeaderMap>();
        (self.status, headers, body).into_response()
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    fn answered(error: impl Into<ApiError>) -> Response {
        error.into().into_response()
    }

    #[test]
    fn saturated_password_hashing_asks_clients_to_come_back_later() {
        let busy = || CryptoError::busy("line full");
        for response in [
            answered(busy()),
            answered(LoginError::from(busy())),
            answered(LoginError::from(kc_authn::AuthError::from(busy()))),
        ] {
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(response.headers()[RETRY_AFTER], retry_after::OUTAGE);
        }
        let failure = answered(CryptoError::internal("no randomness"));
        assert_eq!(failure.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn storage_outages_ask_clients_to_come_back_later() {
        let outage = || StorageError::unavailable(io::Error::from(io::ErrorKind::ConnectionReset));
        for response in [
            answered(outage()),
            answered(OAuthError::from(outage())),
            answered(LoginError::from(outage())),
            answered(LoginError::from(OAuthError::from(outage()))),
        ] {
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(response.headers()[RETRY_AFTER], retry_after::OUTAGE);
        }
        let conflict = answered(StorageError::conflict("concurrent update"));
        assert_eq!(conflict.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(conflict.headers()[RETRY_AFTER], retry_after::CONFLICT);
        let failure = answered(StorageError::backend(io::Error::other("broken")));
        assert_eq!(failure.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(failure.headers().get(RETRY_AFTER).is_none());
    }
}
