//! Every operation of the account API's document against callers without a token, with the
//! `view-profile` role only and with the default roles.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use kc_model::UserSessionId;
use kc_model::vocabulary::account::role;
use kc_openapi::vocabulary::path::{CLOSE, OPEN};
use kc_openapi::vocabulary::schema_keyword::{IN, SCHEMA};
use serde_json::{Value, json};

use super::{CONTRACT, SPA, Server, TENANT, VIEWER, server};

const REALM: &str = "main";
const NO_NAME: &str = "nothing";
const REQUIRED_ROLES: &str = "x-required-roles";
const PATH_PARAMETER: &str = "path";
const UUID: &str = "uuid";
const REALM_PARAMETER: &str = "realm";
const PARAMETERS: &str = "parameters";
const NAME: &str = "name";
const FORMAT: &str = "format";

struct Case {
    method: Method,
    path: String,
    roles: Vec<String>,
}

/// Every documented operation, its path filled in: ids are unknown, names name nothing.
fn cases() -> Vec<Case> {
    CONTRACT
        .operations()
        .into_iter()
        .map(|(method, template, operation)| Case {
            path: [TENANT, &filled(template, operation)].concat(),
            roles: operation[REQUIRED_ROLES]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
            method,
        })
        .collect()
}

fn filled(template: &str, operation: &Value) -> String {
    operation[PARAMETERS]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|parameter| parameter[IN] == PATH_PARAMETER)
        .fold(template.to_owned(), |path, parameter| {
            let name = parameter[NAME].as_str().unwrap_or_default();
            let value = if name == REALM_PARAMETER {
                REALM.to_owned()
            } else if parameter[SCHEMA][FORMAT] == UUID {
                UserSessionId::generate().to_string()
            } else {
                NO_NAME.to_owned()
            };
            path.replace(&[OPEN, name, CLOSE].concat(), &value)
        })
}

impl Server {
    async fn attempt(&self, case: &Case, token: Option<&str>) -> StatusCode {
        match token {
            Some(token) => {
                let body = (case.method == Method::PUT).then(|| json!({}));
                self.call(case.method.clone(), &case.path, token, body)
                    .await
                    .status
            }
            None => {
                self.send(
                    Request::builder()
                        .method(case.method.clone())
                        .uri(&case.path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .status
            }
        }
    }
}

#[tokio::test]
async fn every_operation_asks_for_a_token_and_one_of_its_roles() {
    let server = server().await;
    let viewer = server.token(VIEWER).await;
    let spa = server.token(SPA).await;
    let cases = cases();
    assert!(!cases.is_empty());

    for case in &cases {
        assert_eq!(
            server.attempt(case, None).await,
            StatusCode::UNAUTHORIZED,
            "{} {}",
            case.method,
            case.path
        );
    }
    let callers = [
        (viewer.as_str(), vec![role::VIEW_PROFILE]),
        (spa.as_str(), vec![role::VIEW_PROFILE, role::MANAGE_ACCOUNT]),
    ];
    for (token, held) in callers {
        for case in &cases {
            let allowed = case
                .roles
                .iter()
                .any(|needed| held.contains(&needed.as_str()));
            let status = server.attempt(case, Some(token)).await;
            assert_eq!(
                status == StatusCode::FORBIDDEN,
                !allowed,
                "{} {} answered {status} to {held:?}",
                case.method,
                case.path
            );
            assert_ne!(
                status,
                StatusCode::UNAUTHORIZED,
                "{} {}",
                case.method,
                case.path
            );
        }
    }
}
