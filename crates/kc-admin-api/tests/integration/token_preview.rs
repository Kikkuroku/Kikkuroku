use crate::common::{Harness, REALM, Response, TENANT, admin_path};
use axum::http::StatusCode;
use kc_model::vocabulary::management::role;
use serde_json::{Value, json};

struct Realm {
    harness: Harness,
    admin: String,
    client: String,
    user: String,
}

async fn created(harness: &Harness, admin: &str, path: &str, body: Value) -> String {
    let created = harness.post(&admin_path(path), admin, body).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    created.body["id"].as_str().unwrap().to_owned()
}

fn path(client: &str, user: &str, scope: &str) -> String {
    admin_path(&format!(
        "/clients/{client}/token-preview?user={user}&scope={scope}"
    ))
}

impl Realm {
    async fn new() -> Self {
        let harness = Harness::new().await;
        let admin = harness.token(TENANT, REALM, &[role::REALM_ADMIN]).await;
        let client = created(
            &harness,
            &admin,
            "/clients",
            json!({"clientId": "web", "oidc": {"redirectUris": ["https://app.example.com/cb"]}}),
        )
        .await;
        let user = created(
            &harness,
            &admin,
            "/users",
            json!({"username": "jane", "email": "jane@example.com", "firstName": "Jane", "lastName": "Doe"}),
        )
        .await;
        Self {
            harness,
            admin,
            client,
            user,
        }
    }

    async fn preview(&self, scope: &str) -> Response {
        self.harness
            .get(&path(&self.client, &self.user, scope), &self.admin)
            .await
    }
}

#[tokio::test]
async fn a_preview_shows_claims_scopes_and_the_mappers_behind_them() {
    let realm = Realm::new().await;
    let preview = realm.preview("openid").await;
    assert_eq!(preview.status, StatusCode::OK, "{}", preview.body);
    let body = &preview.body;

    for token in ["accessToken", "idToken", "userinfo", "introspection"] {
        assert_eq!(body[token]["sub"], realm.user, "{token}: {body}");
        for issued_only in ["jti", "sid"] {
            assert!(body[token].get(issued_only).is_none(), "{token}: {body}");
        }
    }
    assert_eq!(body["idToken"]["aud"], "web");
    assert_eq!(body["idToken"]["auth_time"], body["idToken"]["iat"]);
    assert_eq!(body["userinfo"]["email"], "jane@example.com");
    assert_eq!(body["introspection"]["username"], "jane");
    assert!(body["scope"].as_str().unwrap().starts_with("openid"));
    let scopes = body["clientScopes"].as_array().unwrap();
    let email_scope = scopes
        .iter()
        .find(|scope| scope["name"] == "email")
        .unwrap();
    assert_eq!(email_scope["type"], "default");
    assert_eq!(email_scope["applied"], true);
    let email = body["mappers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|mapper| mapper["claims"] == json!(["email"]))
        .unwrap();
    assert_eq!(email["type"], "user_property");
    assert_eq!(email["clientScope"], "email");

    let sessions = realm
        .harness
        .get(
            &admin_path(&format!("/users/{}/sessions", realm.user)),
            &realm.admin,
        )
        .await;
    assert_eq!(sessions.status, StatusCode::OK, "{}", sessions.body);
    assert!(!sessions.body.to_string().contains(&realm.client));
}

#[tokio::test]
async fn tokens_not_issued_without_openid_are_empty() {
    let realm = Realm::new().await;
    let preview = realm.preview("").await;
    assert_eq!(preview.status, StatusCode::OK, "{}", preview.body);
    assert_eq!(preview.body["idToken"], json!({}));
    assert_eq!(preview.body["userinfo"], json!({}));
    assert_eq!(preview.body["introspection"]["username"], "jane");
}

#[tokio::test]
async fn what_the_login_would_refuse_is_refused() {
    let realm = Realm::new().await;
    let unknown = realm.preview("openid+nope").await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
    assert_eq!(unknown.fields(), ["scope"]);
    assert_eq!(unknown.body["errors"][0]["code"], "error-unknown-scopes");
    assert_eq!(unknown.body["errors"][0]["parameters"], json!(["nope"]));

    let nobody = uuid();
    let missing = realm
        .harness
        .get(&path(&realm.client, &nobody, ""), &realm.admin)
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    let saml = created(
        &realm.harness,
        &realm.admin,
        "/clients",
        json!({"clientId": "https://sp.example.com",
               "saml": {"assertionConsumers": {"post": "https://sp.example.com/acs"}}}),
    )
    .await;
    let refused = realm
        .harness
        .get(&path(&saml, &realm.user, ""), &realm.admin)
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_eq!(refused.body["code"], "error-not-openid-connect");
}

fn uuid() -> String {
    kc_model::UserId::generate().to_string()
}

#[tokio::test]
async fn a_preview_needs_sight_of_the_client_and_of_the_user() {
    const OPERATION: &str = "GET /admin/v1/realms/{realm}/clients/{client}/token-preview";
    let realm = Realm::new().await;
    let path = path(&realm.client, &realm.user, "openid");
    let cases: [(&[&str], StatusCode); 3] = [
        (&[role::VIEW_CLIENTS], StatusCode::FORBIDDEN),
        (&[role::VIEW_USERS], StatusCode::FORBIDDEN),
        (&[role::VIEW_CLIENTS, role::VIEW_USERS], StatusCode::OK),
    ];
    for (roles, expected) in cases {
        let token = realm.harness.token(TENANT, REALM, roles).await;
        let answer = realm.harness.get(&path, &token).await;
        assert_eq!(answer.status, expected, "{roles:?}: {}", answer.body);
        let checked = realm
            .harness
            .post(
                &admin_path("/permission-checks"),
                &token,
                json!([{"operation": OPERATION,
                        "target": {"client": realm.client, "user": realm.user}}]),
            )
            .await;
        assert_eq!(
            checked.body[0]["allowed"],
            expected == StatusCode::OK,
            "{roles:?}: {}",
            checked.body
        );
    }
}
