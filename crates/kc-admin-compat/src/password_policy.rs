//! The check of a candidate password against the realm's password policy that a widely used
//! Keycloak extension serves (`POST /realms/{realm}/password-policy/validate`), for applications
//! that call it: the password is checked for the account the request names, else for its
//! login, else for nobody.

use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use kc_admin_api::representation::{PasswordVerdict, UserRepresentation};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::context::ResourceCtx;
use crate::error::CompatError;
use crate::native::Native;
use crate::vocabulary::{SEPARATOR, capture, param, segment};
use crate::window::Window;

const PASSWORD_REQUIRED: &str = "password is required";

pub(crate) fn routes(prefix: &str) -> Router<Router> {
    let path = [
        prefix,
        SEPARATOR,
        segment::REALMS,
        SEPARATOR,
        capture::REALM,
        SEPARATOR,
        segment::PASSWORD_POLICY,
        SEPARATOR,
        segment::VALIDATE,
    ]
    .concat();
    Router::new().route(&path, post(validate))
}

/// The extension's request: `username` names an account or a login; blank names nobody.
#[derive(Debug, Deserialize)]
struct Check {
    password: Option<String>,
    #[serde(default)]
    username: Option<String>,
}

/// The extension's answer: `200` when the password passes, else `422` with every violation.
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct Verdict {
    valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    violations: Option<Vec<Violation>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    skipped: Option<Vec<String>>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct Violation {
    message_key: String,
    parameters: Vec<String>,
}

async fn validate(
    ResourceCtx(native): ResourceCtx,
    Json(check): Json<Check>,
) -> Result<Response, CompatError> {
    let password = check
        .password
        .ok_or_else(|| CompatError::status(StatusCode::BAD_REQUEST, PASSWORD_REQUIRED))?;
    let login = check
        .username
        .as_deref()
        .map(str::trim)
        .filter(|login| !login.is_empty());
    let verdict = match login {
        Some(login) => match account(&native, login).await? {
            Some(user) => {
                let path = [
                    segment::USERS,
                    user.as_str(),
                    segment::PASSWORD,
                    segment::VALIDATE,
                ];
                checked(&native, &path, json!({"password": password})).await?
            }
            None => {
                checked(
                    &native,
                    &REALM_CHECK,
                    json!({"password": password, "username": login}),
                )
                .await?
            }
        },
        None => checked(&native, &REALM_CHECK, json!({"password": password})).await?,
    };
    let answer = Verdict::from(verdict);
    let status = if answer.valid {
        StatusCode::OK
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    };
    Ok((status, Json(answer)).into_response())
}

const REALM_CHECK: [&str; 3] = [
    segment::SETTINGS,
    segment::PASSWORD_POLICY,
    segment::VALIDATE,
];

/// The id of the account whose username is `login`, if one has it.
async fn account(native: &Native, login: &str) -> Result<Option<String>, CompatError> {
    let filters = [
        (param::USERNAME, login.to_owned()),
        (param::EXACT, true.to_string()),
    ];
    let found: Vec<UserRepresentation> = native
        .collect(&[segment::USERS], &filters, Window::new(0, 1))
        .await?;
    Ok(found
        .into_iter()
        .next()
        .and_then(|user| user.id)
        .map(|id| id.to_string()))
}

async fn checked(
    native: &Native,
    path: &[&str],
    body: serde_json::Value,
) -> Result<PasswordVerdict, CompatError> {
    native.expect(Method::POST, path, &[], Some(&body)).await
}

impl From<PasswordVerdict> for Verdict {
    fn from(verdict: PasswordVerdict) -> Self {
        let violations: Vec<Violation> = verdict
            .violations
            .into_iter()
            .map(|violation| Violation {
                message_key: violation.code,
                parameters: violation.parameters,
            })
            .collect();
        let skipped: Vec<String> = verdict
            .unchecked
            .into_iter()
            .filter_map(|rule| serde_json::to_value(rule).ok())
            .filter_map(|rule| rule.as_str().map(str::to_owned))
            .collect();
        Self {
            valid: violations.is_empty(),
            violations: (!violations.is_empty()).then_some(violations),
            skipped: (!skipped.is_empty()).then_some(skipped),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn native(verdict: serde_json::Value) -> PasswordVerdict {
        serde_json::from_value(verdict).unwrap()
    }

    #[test]
    fn verdicts_take_the_extension_s_shape() {
        let failed = Verdict::from(native(json!({
            "violations": [{"field": "password", "code": "invalidPasswordMinLengthMessage",
                            "message": "must be at least 10 characters long", "parameters": ["10"]}],
            "unchecked": ["passwordHistory"],
        })));
        assert_eq!(
            serde_json::to_value(&failed).unwrap(),
            json!({
                "valid": false,
                "violations": [{"messageKey": "invalidPasswordMinLengthMessage", "parameters": ["10"]}],
                "skipped": ["passwordHistory"],
            })
        );
        let passed = Verdict::from(native(json!({"violations": []})));
        assert_eq!(
            serde_json::to_value(&passed).unwrap(),
            json!({"valid": true})
        );
    }
}
