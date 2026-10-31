//! Requests of a load test user and what it keeps between them.

use goose::goose::GooseResponse;
use goose::prelude::*;
use serde_json::Value;

/// The tenant and user a load test user plays, and the tokens it holds.
#[derive(Debug, Clone)]
pub struct Session {
    pub tenant: String,
    pub user: String,
    pub service_token: Option<String>,
    pub admin_token: Option<String>,
    pub refresh_token: Option<String>,
}

impl Session {
    pub fn new(tenant: String, user: String) -> Self {
        Self {
            tenant,
            user,
            service_token: None,
            admin_token: None,
            refresh_token: None,
        }
    }
}

/// A failed transaction, boxed as goose's transaction results hold it.
pub fn failed(message: impl Into<String>) -> Box<TransactionError> {
    Box::new(TransactionError::Custom(message.into()))
}

/// Sends `builder` as the request `name` to `path`, a success when it answers 2xx.
pub async fn send(
    user: &mut GooseUser,
    name: &str,
    path: &str,
    method: GooseMethod,
    builder: impl FnOnce(reqwest::RequestBuilder) -> reqwest::RequestBuilder,
) -> Result<GooseResponse, Box<TransactionError>> {
    let request = GooseRequest::builder()
        .method(method)
        .path(path)
        .name(name)
        .set_request_builder(builder(user.get_request_builder(&method, path)?))
        .build();
    user.request(request).await
}

/// Sends `builder` as the request `name` to `path`, a success when it answers `status`.
pub async fn send_expecting(
    user: &mut GooseUser,
    name: &str,
    path: &str,
    method: GooseMethod,
    status: u16,
    builder: impl FnOnce(reqwest::RequestBuilder) -> reqwest::RequestBuilder,
) -> Result<GooseResponse, Box<TransactionError>> {
    let request = GooseRequest::builder()
        .method(method)
        .path(path)
        .name(name)
        .expect_status_code(status)
        .set_request_builder(builder(user.get_request_builder(&method, path)?))
        .build();
    user.request(request).await
}

/// The answer of a successful response.
pub fn answered(response: GooseResponse) -> Result<reqwest::Response, Box<TransactionError>> {
    match response.response {
        Ok(answer) if answer.status().is_success() || answer.status().is_redirection() => {
            Ok(answer)
        }
        Ok(answer) => Err(failed(format!("answered {}", answer.status()))),
        Err(error) => Err(failed(error.to_string())),
    }
}

/// The JSON body of a successful response.
pub async fn json_of(response: GooseResponse) -> Result<Value, Box<TransactionError>> {
    answered(response)?
        .json::<Value>()
        .await
        .map_err(|error| failed(error.to_string()))
}

pub fn text(body: &Value, member: &str) -> Result<String, Box<TransactionError>> {
    body.get(member)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| failed(format!("no {member}")))
}
