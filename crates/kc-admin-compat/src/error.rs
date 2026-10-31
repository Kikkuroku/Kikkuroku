use std::fmt;

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use crate::json::{element, member};
use crate::native::Answer;
use crate::vocabulary::problem;

const INTERNAL: &str = "unknown_error";

/// An error answered the way Keycloak's admin API does: a field error as
/// `{"error": key, "error_description": message}` (clients match keys such as
/// `invalidPasswordMinLengthMessage`), anything else as `{"errorMessage": detail}`.
#[derive(Debug)]
pub struct CompatError {
    status: StatusCode,
    body: Body,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum Body {
    Field {
        error: String,
        error_description: String,
    },
    Message {
        #[serde(rename = "errorMessage")]
        error_message: String,
    },
}

impl CompatError {
    /// The Keycloak form of an unsuccessful native answer.
    pub(crate) fn from_native(answer: &Answer) -> Self {
        let field_error = element(member(&answer.body, problem::ERRORS), 0);
        let body = match member(field_error, problem::CODE).as_str() {
            Some(key) => Body::Field {
                error: key.to_owned(),
                error_description: member(field_error, problem::MESSAGE)
                    .as_str()
                    .unwrap_or(key)
                    .to_owned(),
            },
            None => Body::Message {
                error_message: member(&answer.body, problem::DETAIL)
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            },
        };
        Self {
            status: answer.status,
            body,
        }
    }

    pub(crate) fn status(status: StatusCode, message: &str) -> Self {
        Self {
            status,
            body: Body::Message {
                error_message: message.to_owned(),
            },
        }
    }

    /// A failure of the translation itself; the cause is logged, not answered.
    pub(crate) fn internal(err: impl fmt::Display) -> Self {
        tracing::error!(%err, "keycloak-compatible admin call failed");
        Self::status(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL)
    }
}

impl IntoResponse for CompatError {
    fn into_response(self) -> Response {
        (self.status, Json(self.body)).into_response()
    }
}
