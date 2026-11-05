//! The password-policy extension's check, as applications built against Keycloak call it.

use axum::http::{Method, StatusCode};
use serde_json::json;

use super::{KEYCLOAK, NATIVE, Server};

const VALIDATE: &str = "/t/system/realms/master/password-policy/validate";

async fn with_policy(server: &Server) {
    let set = server
        .call(
            Method::PUT,
            &format!("{NATIVE}/settings/password-policy"),
            Some(json!({"minLength": 10, "notUsername": true, "notEmail": true})),
        )
        .await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.body);
}

#[tokio::test]
async fn passwords_are_checked_for_accounts_logins_and_nobody() {
    let server = Server::new().await;
    with_policy(&server).await;
    let created = server
        .call(
            Method::POST,
            &format!("{KEYCLOAK}/users"),
            Some(json!({"username": "jane", "email": "jane@example.com", "enabled": true})),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let account = server
        .call(
            Method::POST,
            VALIDATE,
            Some(json!({"password": "jane@example.com!", "username": "jane"})),
        )
        .await;
    assert_eq!(
        account.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        account.body
    );
    assert_eq!(
        account.body,
        json!({"valid": false, "violations": [
            {"messageKey": "invalidPasswordNotUsernameMessage", "parameters": []},
            {"messageKey": "invalidPasswordNotEmailMessage", "parameters": []},
        ]})
    );

    let login = server
        .call(
            Method::POST,
            VALIDATE,
            Some(json!({"password": "long enough, john", "username": "john"})),
        )
        .await;
    assert_eq!(
        login.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        login.body
    );
    assert_eq!(login.body["skipped"], json!(["notEmail"]));

    let nobody = server
        .call(
            Method::POST,
            VALIDATE,
            Some(json!({"password": "long enough"})),
        )
        .await;
    assert_eq!(nobody.status, StatusCode::OK, "{}", nobody.body);
    assert_eq!(
        nobody.body,
        json!({"valid": true, "skipped": ["notUsername", "notEmail"]})
    );
}

#[tokio::test]
async fn a_request_without_a_password_is_refused() {
    let server = Server::new().await;
    let refused = server
        .call(Method::POST, VALIDATE, Some(json!({"username": "jane"})))
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
}
