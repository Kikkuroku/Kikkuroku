use std::borrow::Cow;

use axum::Json;
use axum::http::header::WWW_AUTHENTICATE;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use kc_crypto::CryptoError;
use kc_login::LoginError;
use kc_oidc::{OAuthError, OAuthErrorKind};
use kc_storage::{ErrorKind, StorageError};
use serde::Serialize;

/// Error codes this crate produces itself.
mod code {
    pub(super) const NOT_FOUND: &str = "not_found";
    pub(super) const SERVER_ERROR: &str = "server_error";
    pub(super) const TEMPORARILY_UNAVAILABLE: &str = "temporarily_unavailable";
}

mod description {
    pub(super) const NOT_FOUND: &str = "not found";
    pub(super) const INTERNAL: &str = "internal error";
    pub(super) const RETRY: &str = "concurrent modification, retry";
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
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            code::TEMPORARILY_UNAVAILABLE,
            description.into(),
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
            _ => {
                tracing::error!(error = %err, "storage failure");
                Self::internal()
            }
        }
    }
}

impl From<CryptoError> for ApiError {
    fn from(err: CryptoError) -> Self {
        tracing::error!(error = %err, "crypto failure");
        Self::internal()
    }
}

impl From<LoginError> for ApiError {
    fn from(err: LoginError) -> Self {
        if err.is_retryable() {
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
            OAuthErrorKind::ServerError => (StatusCode::INTERNAL_SERVER_ERROR, None),
            OAuthErrorKind::TemporarilyUnavailable => (StatusCode::SERVICE_UNAVAILABLE, None),
            _ => (StatusCode::BAD_REQUEST, None),
        };
        Self {
            challenge,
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
        match self.challenge {
            Some(challenge) => (
                self.status,
                [(WWW_AUTHENTICATE, HeaderValue::from_static(challenge))],
                body,
            )
                .into_response(),
            None => (self.status, body).into_response(),
        }
    }
}
