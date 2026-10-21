use std::borrow::Cow;

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use kc_crypto::CryptoError;
use kc_storage::{ErrorKind, StorageError};
use serde_json::json;

/// An error response in the OAuth `{"error", "error_description"}` shape.
#[derive(Debug)]
pub(crate) struct ApiError {
    status: StatusCode,
    error: &'static str,
    description: Cow<'static, str>,
}

impl ApiError {
    pub(crate) fn not_found() -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            error: "not_found",
            description: Cow::Borrowed("not found"),
        }
    }

    pub(crate) fn unavailable(description: impl Into<Cow<'static, str>>) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            error: "temporarily_unavailable",
            description: description.into(),
        }
    }

    fn internal() -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            error: "server_error",
            description: Cow::Borrowed("internal error"),
        }
    }
}

impl From<StorageError> for ApiError {
    fn from(err: StorageError) -> Self {
        match err.kind() {
            ErrorKind::NotFound => Self::not_found(),
            ErrorKind::Conflict | ErrorKind::StaleVersion => {
                Self::unavailable("concurrent modification, retry")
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
        tracing::error!(error = %err, "crypto failure");
        Self::internal()
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({ "error": self.error, "error_description": self.description })),
        )
            .into_response()
    }
}
