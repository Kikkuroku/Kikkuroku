use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

use super::{NAME, Server, enabled, extension, realm_path, server};

const NICKNAME: &str = "nickname";

/// The realm's profile with the attribute [`NICKNAME`], checked by the realm's validator
/// [`NAME`], which forbids `admin`.
async fn validated_by_the_realm(admin: &Server) {
    let path = realm_path("settings/user-profile");
    let (_, profile) = admin.get(&path).await;
    let attributes: Vec<Value> = profile["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .cloned()
        .chain([json!({
            "name": NICKNAME,
            "validations": [
                {"type": "custom", "validator": NAME, "config": {"forbidden": "admin"}}
            ],
        })])
        .collect();
    let (status, body) = admin
        .json(
            Method::PUT,
            &path,
            &json!({"attributes": attributes, "groups": profile["groups"]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn create_user(admin: &Server, username: &str, nickname: &str) -> (StatusCode, Value) {
    admin
        .json(
            Method::POST,
            &realm_path("users"),
            &json!({"username": username, "attributes": {NICKNAME: [nickname]}}),
        )
        .await
}

#[tokio::test]
async fn a_realm_s_component_checks_its_users_profiles() {
    let admin = server(enabled).await;
    admin.install(&json!({"prefix": "acme-"})).await;
    validated_by_the_realm(&admin).await;

    let (status, body) = create_user(&admin, "jane", "jane").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = create_user(&admin, "joe", "superadmin").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["errors"][0]["field"], "attributes.nickname", "{body}");
    assert!(body.to_string().contains("error-forbidden-word"), "{body}");

    admin.reinstall(false, &json!({"prefix": "acme-"})).await;
    let (status, body) = create_user(&admin, "joe", "superadmin").await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "a disabled validator checks nothing: {body}"
    );

    let (status, _) = admin.call(Method::DELETE, &extension(NAME), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = create_user(&admin, "max", "max").await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "an unknown validator refuses: {body}"
    );
}
