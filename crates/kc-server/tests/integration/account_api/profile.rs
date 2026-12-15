//! Reading and replacing the profile; access, CORS and the OpenAPI document.

use std::sync::Arc;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::header::{ACCESS_CONTROL_ALLOW_ORIGIN, AUTHORIZATION, ORIGIN, WWW_AUTHENTICATE};
use axum::http::{Method, Request, StatusCode};
use kc_core::user_profile::{AsyncValidator, CustomViolation};
use kc_crypto::UnverifiedJws;
use kc_model::realm::{AttributeDefinition, UserProfileConfig, Validation};
use kc_model::vocabulary::account;
use kc_model::vocabulary::attribute;
use kc_model::{EventKind, Realm, RealmContext, StringMap};
use kc_server::Extensions;
use serde_json::{Value, json};

use super::{
    ACCOUNT, APP_ORIGIN, BEARER, DOCUMENT, DOCUMENTED_PATH, EVERYTHING, JANE, JANE_EMAIL,
    MAX_EMAIL, NOBODY, Network, OTHER_ORIGIN, SPA, VIEWER, server, server_built,
};

const MOVED_EMAIL: &str = "jane@elsewhere.example";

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
async fn new_e_mail_addresses_ask_for_a_step_up_the_session_lacks() {
    let server = server().await;
    server.require_gold().await;
    let token = server.token(SPA).await;
    let account = server.account(Method::GET, &token, None).await.json();
    let mut renamed = account["attributes"].clone();
    renamed["firstName"] = json!(["Janet"]);
    let replaced = server
        .account(Method::PUT, &token, Some(json!({ "attributes": renamed })))
        .await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.body);

    let mut moved = renamed;
    moved["email"] = json!([MOVED_EMAIL]);
    let refused = server
        .account(Method::PUT, &token, Some(json!({ "attributes": moved })))
        .await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.body);
    assert_eq!(
        refused.headers[WWW_AUTHENTICATE],
        r#"Bearer error="insufficient_user_authentication", max_age="300", acr_values="gold""#
    );
    assert_eq!(
        server.account(Method::GET, &token, None).await.json()["attributes"]["email"],
        json!([JANE_EMAIL])
    );
    let document = server
        .send(Request::get(DOCUMENT).body(Body::empty()).unwrap())
        .await
        .json();
    assert_eq!(
        document["paths"][DOCUMENTED_PATH]["put"]["x-step-up"],
        "when-sensitive"
    );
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

/// The JSON payload of a JWT, unverified.
fn token_claims(token: &str) -> Value {
    serde_json::from_slice(UnverifiedJws::parse(token).unwrap().untrusted_payload()).unwrap()
}

/// Whether the `aud` claim `audience`, one name or several, names the `account` client.
fn names_account(audience: &Value) -> bool {
    match audience {
        Value::Array(names) => names.contains(&Value::from(account::CLIENT_ID)),
        name => name == account::CLIENT_ID,
    }
}

#[tokio::test]
async fn full_scope_alone_carries_no_account_roles() {
    let server = server().await;
    let everything = server.token(EVERYTHING).await;
    let claims = token_claims(&everything);
    assert!(!names_account(&claims["aud"]), "{}", claims["aud"]);
    assert_eq!(claims["resource_access"]["account"], Value::Null);
    for method in [Method::GET, Method::PUT] {
        let refused = server.account(method, &everything, None).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.body);
    }
    let spa = token_claims(&server.token(SPA).await);
    assert!(names_account(&spa["aud"]), "{}", spa["aud"]);
    assert!(
        spa["resource_access"]["account"]["roles"]
            .as_array()
            .is_some_and(|roles| roles.contains(&Value::from("manage-account")))
    );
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

/// Refuses values containing `bad` after yielding: an awaited validator, as components are.
struct Remote;

#[async_trait]
impl AsyncValidator for Remote {
    async fn check(
        &self,
        _: RealmContext,
        _: &StringMap,
        value: &str,
    ) -> Result<(), CustomViolation> {
        tokio::task::yield_now().await;
        if value.contains("bad") {
            Err(CustomViolation::new("badValue"))
        } else {
            Ok(())
        }
    }
}

/// `realm` whose last name is also checked by the awaited validator `remote`.
fn checked_remotely(realm: Realm) -> Realm {
    Realm {
        user_profile: UserProfileConfig {
            attributes: realm
                .user_profile
                .attributes
                .iter()
                .cloned()
                .map(|definition| {
                    if definition.name.as_str() == attribute::LAST_NAME {
                        AttributeDefinition {
                            validations: definition
                                .validations
                                .iter()
                                .cloned()
                                .chain([Validation::Custom {
                                    validator: "remote".parse().unwrap(),
                                    config: StringMap::new(),
                                }])
                                .collect(),
                            ..definition
                        }
                    } else {
                        definition
                    }
                })
                .collect(),
            ..realm.user_profile.clone()
        },
        ..realm
    }
}

#[tokio::test]
async fn awaited_validators_check_replaced_profiles() {
    let extensions =
        Extensions::default().with_awaited_validator("remote".parse().unwrap(), Arc::new(Remote));
    let server = server_built(Network::Direct, extensions, checked_remotely).await;
    let token = server.token(SPA).await;
    let account = server.account(Method::GET, &token, None).await.json();
    let with_last_name = |last_name: &str| {
        let mut attributes = account["attributes"].clone();
        attributes["lastName"] = json!([last_name]);
        json!({ "attributes": attributes })
    };

    let refused = server
        .account(Method::PUT, &token, Some(with_last_name("Abadi")))
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(refused.fields(), ["attributes.lastName"]);
    let accepted = server
        .account(Method::PUT, &token, Some(with_last_name("Smith")))
        .await;
    assert_eq!(accepted.status, StatusCode::OK, "{}", accepted.body);
}
