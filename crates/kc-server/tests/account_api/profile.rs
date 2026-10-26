//! Reading and replacing the profile; access, CORS and the OpenAPI document.

use axum::body::Body;
use axum::http::header::{ACCESS_CONTROL_ALLOW_ORIGIN, AUTHORIZATION, ORIGIN, WWW_AUTHENTICATE};
use axum::http::{Method, Request, StatusCode};
use kc_model::EventKind;
use kc_model::vocabulary::account;
use serde_json::json;

use super::{
    ACCOUNT, APP_ORIGIN, BEARER, DOCUMENT, DOCUMENTED_PATH, JANE, JANE_EMAIL, MAX_EMAIL, NOBODY,
    OTHER_ORIGIN, SPA, VIEWER, server,
};

#[tokio::test]
async fn users_read_and_replace_their_profile() {
    let server = server().await;
    let token = server.token(SPA).await;

    let read = server.account(Method::GET, &token, None).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    let account = read.json();
    assert_eq!(account["attributes"]["username"], json!([JANE]));
    assert_eq!(account["attributes"]["email"], json!([JANE_EMAIL]));
    assert_eq!(account["emailVerified"], true);
    let names: Vec<&str> = account["metadata"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|attribute| attribute["name"].as_str())
        .collect();
    assert!(names.contains(&"firstName"), "{names:?}");

    let mut attributes = account["attributes"].clone();
    attributes["firstName"] = json!(["Janet"]);
    attributes["lastName"] = json!(["Smith"]);
    let replaced = server
        .account(
            Method::PUT,
            &token,
            Some(json!({ "attributes": attributes })),
        )
        .await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.body);
    assert_eq!(replaced.json()["attributes"]["firstName"], json!(["Janet"]));
    assert_eq!(
        server.account(Method::GET, &token, None).await.json()["attributes"]["lastName"],
        json!(["Smith"])
    );
    assert_eq!(server.login_events(EventKind::UpdateProfile).await, 1);
}

#[tokio::test]
async fn invalid_and_taken_values_are_refused_on_their_attributes() {
    let server = server().await;
    let token = server.token(SPA).await;
    let account = server.account(Method::GET, &token, None).await.json();
    let with_email = |email: &str| {
        let mut attributes = account["attributes"].clone();
        attributes["email"] = json!([email]);
        json!({ "attributes": attributes })
    };

    let invalid = server
        .account(Method::PUT, &token, Some(with_email("not an address")))
        .await;
    let in_use = server
        .account(Method::PUT, &token, Some(with_email(MAX_EMAIL)))
        .await;

    assert_eq!(invalid.status, StatusCode::BAD_REQUEST, "{}", invalid.body);
    assert_eq!(invalid.fields(), ["attributes.email"]);
    assert_eq!(in_use.status, StatusCode::CONFLICT, "{}", in_use.body);
    assert_eq!(in_use.fields(), ["attributes.email"]);
    assert_eq!(server.login_events(EventKind::UpdateProfile).await, 0);
}

#[tokio::test]
async fn tokens_need_the_account_audience_and_a_role_allowing_the_operation() {
    let server = server().await;

    let missing = server
        .send(Request::get(ACCOUNT).body(Body::empty()).unwrap())
        .await;
    assert_eq!(missing.status, StatusCode::UNAUTHORIZED);
    assert!(missing.headers.contains_key(WWW_AUTHENTICATE));
    let nobody = server.token(NOBODY).await;
    assert_eq!(
        server.account(Method::GET, &nobody, None).await.status,
        StatusCode::UNAUTHORIZED
    );

    let viewer = server.token(VIEWER).await;
    let read = server.account(Method::GET, &viewer, None).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    let replace = server
        .account(
            Method::PUT,
            &viewer,
            Some(json!({ "attributes": read.json()["attributes"] })),
        )
        .await;
    assert_eq!(replace.status, StatusCode::FORBIDDEN, "{}", replace.body);
}

#[tokio::test]
async fn browsers_read_answers_from_the_origins_of_the_tokens_client_only() {
    let server = server().await;
    let token = server.token(SPA).await;
    let from = |origin: &str| {
        Request::get(ACCOUNT)
            .header(AUTHORIZATION, [BEARER, token.as_str()].concat())
            .header(ORIGIN, origin)
            .body(Body::empty())
            .unwrap()
    };

    let preflight = server
        .send(
            Request::builder()
                .method(Method::OPTIONS)
                .uri(ACCOUNT)
                .header(ORIGIN, APP_ORIGIN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    let allowed = server.send(from(APP_ORIGIN)).await;
    let other = server.send(from(OTHER_ORIGIN)).await;

    assert_eq!(preflight.status, StatusCode::NO_CONTENT);
    assert_eq!(preflight.headers[ACCESS_CONTROL_ALLOW_ORIGIN], APP_ORIGIN);
    assert_eq!(allowed.status, StatusCode::OK);
    assert_eq!(allowed.headers[ACCESS_CONTROL_ALLOW_ORIGIN], APP_ORIGIN);
    assert_eq!(other.status, StatusCode::OK);
    assert!(!other.headers.contains_key(ACCESS_CONTROL_ALLOW_ORIGIN));
}

#[tokio::test]
async fn the_openapi_document_describes_the_api() {
    let server = server().await;

    let document = server
        .send(Request::get(DOCUMENT).body(Body::empty()).unwrap())
        .await;

    assert_eq!(document.status, StatusCode::OK);
    let operation = &document.json()["paths"][DOCUMENTED_PATH]["put"];
    assert_eq!(
        operation["x-required-roles"],
        json!([account::role::MANAGE_ACCOUNT])
    );
    assert!(document.json()["servers"].is_array());
}
