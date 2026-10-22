#![cfg(feature = "keycloak-compat")]

use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION};
use axum::http::{Method, Request, StatusCode};
use chrono::Utc;
use http_body_util::BodyExt;
use kc_model::Secret;
use kc_server::bootstrap::bootstrap;
use kc_server::config::{AdminClientConfig, BootstrapConfig, StorageConfig};
use kc_server::{AppState, ServerConfig, app, open_store};
use serde_json::{Value, json};
use tower::ServiceExt;

const CLIENT: &str = "automation";
const SECRET: &str = "automation-secret-with-at-least-32-chars";
const REALM: &str = "/t/system/realms/master/protocol/openid-connect";
const KEYCLOAK: &str = "/t/system/admin/realms/master";
const NATIVE: &str = "/t/system/admin/v1/realms/master";
const FORM: &str = "application/x-www-form-urlencoded";

struct Server {
    app: Router,
    token: String,
}

struct Answer {
    status: StatusCode,
    location: Option<String>,
    body: Value,
}

impl Server {
    async fn new() -> Self {
        let store = open_store(&StorageConfig::Memory, None).await.unwrap();
        let config = ServerConfig {
            bootstrap: BootstrapConfig {
                admin_client: Some(AdminClientConfig {
                    client_id: CLIENT.parse().unwrap(),
                    secret: Secret::new(SECRET),
                }),
                ..BootstrapConfig::default()
            },
            ..ServerConfig::default()
        };
        bootstrap(
            store.as_ref(),
            &config.tenancy.system_tenant,
            &config.bootstrap,
            Utc::now(),
        )
        .await
        .unwrap();
        let app = app(AppState::new(store, config));
        let token = Self::send_on(
            &app,
            Request::post(format!("{REALM}/token"))
                .header(CONTENT_TYPE, FORM)
                .body(Body::from(format!(
                    "grant_type=client_credentials&client_id={CLIENT}&client_secret={SECRET}"
                )))
                .unwrap(),
        )
        .await
        .body["access_token"]
            .as_str()
            .unwrap()
            .to_owned();
        Self { app, token }
    }

    async fn send_on(app: &Router, request: Request<Body>) -> Answer {
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let location = response
            .headers()
            .get(LOCATION)
            .map(|value| value.to_str().unwrap().to_owned());
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        Answer {
            status,
            location,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        }
    }

    async fn call(&self, method: Method, path: &str, body: Option<Value>) -> Answer {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(AUTHORIZATION, format!("Bearer {}", self.token))
            .header(CONTENT_TYPE, "application/json")
            .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
            .unwrap();
        Self::send_on(&self.app, request).await
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one user's lifecycle as a Keycloak client sees it"
)]
async fn keycloak_clients_manage_users_through_the_compatible_api() {
    let server = Server::new().await;
    let group = server
        .call(
            Method::POST,
            &format!("{NATIVE}/groups"),
            Some(json!({"name": "root"})),
        )
        .await;
    assert_eq!(group.status, StatusCode::CREATED, "{}", group.body);

    let created = server
        .call(
            Method::POST,
            &format!("{KEYCLOAK}/users"),
            Some(json!({
                "username": "jane",
                "email": "jane@example.com",
                "firstName": "Jane",
                "enabled": true,
                "requiredActions": [],
                "groups": ["/root"],
                "credentials": [{"type": "password", "value": "Correct-horse-1", "temporary": false}],
                "access": {"manage": true},
            })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let location = created.location.unwrap();
    assert!(
        location.starts_with(&format!("{KEYCLOAK}/users/")),
        "{location}"
    );
    let id = location.rsplit('/').next().unwrap().to_owned();
    let user = format!("{KEYCLOAK}/users/{id}");

    let found = server
        .call(
            Method::GET,
            &format!("{KEYCLOAK}/users?username=jane&exact=true&first=0&max=2147483647"),
            None,
        )
        .await;
    assert_eq!(found.status, StatusCode::OK);
    assert_eq!(found.body[0]["id"], id.as_str());
    assert_eq!(found.body[0]["firstName"], "Jane");
    assert!(found.body[0]["createdTimestamp"].is_i64());
    let counted = server
        .call(Method::GET, &format!("{KEYCLOAK}/users/count"), None)
        .await;
    assert!(counted.body.as_u64().unwrap() >= 1);

    let renamed = server
        .call(Method::PUT, &user, Some(json!({"lastName": "Doe"})))
        .await;
    assert_eq!(renamed.status, StatusCode::NO_CONTENT, "{}", renamed.body);
    let read = server.call(Method::GET, &user, None).await;
    assert_eq!(
        (&read.body["firstName"], &read.body["lastName"]),
        (&json!("Jane"), &json!("Doe"))
    );
    let cleared = server
        .call(Method::PUT, &user, Some(json!({"email": ""})))
        .await;
    assert_eq!(cleared.status, StatusCode::NO_CONTENT, "{}", cleared.body);
    assert_eq!(
        server
            .call(Method::GET, &user, None)
            .await
            .body
            .get("email"),
        None
    );

    let groups = server
        .call(Method::GET, &format!("{user}/groups"), None)
        .await;
    assert_eq!(
        groups.body,
        json!([{"id": group.body["id"], "name": "root", "path": "/root"}])
    );
    let credentials = server
        .call(Method::GET, &format!("{user}/credentials"), None)
        .await;
    assert_eq!(credentials.body[0]["type"], "password");

    server
        .call(
            Method::PUT,
            &format!("{NATIVE}/settings/password-policy"),
            Some(json!({"minLength": 12})),
        )
        .await;
    let weak = server
        .call(
            Method::PUT,
            &format!("{user}/reset-password"),
            Some(json!({"type": "password", "value": "short", "temporary": false})),
        )
        .await;
    assert_eq!(weak.status, StatusCode::BAD_REQUEST);
    assert_eq!(weak.body["error"], "invalidPasswordMinLengthMessage");

    let removed = server.call(Method::DELETE, &user, None).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    let gone = server.call(Method::GET, &user, None).await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    assert!(gone.body["errorMessage"].is_string());
}
