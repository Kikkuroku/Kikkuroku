//! Keycloak 26.8.2's `kc-admin-api` client scope, which is the native `admin-api` scope by
//! another name.

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

use super::{Server, keycloak_export};

const REALMS: &str = "/t/system/admin/realms";
const REALM: &str = "upgraded";
const SECRET: &str = "backend-secret-from-keycloak-with-40-chars";
const KEYCLOAK_NAME: &str = "kc-admin-api";

/// An export of Keycloak 26.8.2, whose `backend` has the admin API scope.
fn upgraded_export() -> Value {
    let mut export = keycloak_export(REALM, SECRET);
    export["clientScopes"].as_array_mut().unwrap().push(json!({
        "name": KEYCLOAK_NAME,
        "description": "Grants access to the Keycloak Admin REST API by adding its required audience to the token",
        "protocol": "openid-connect",
        "attributes": {"include.in.token.scope": "true", "display.on.consent.screen": "false"},
        "protocolMappers": [{
            "name": "admin-api-audience", "protocol": "openid-connect",
            "protocolMapper": "oidc-admin-api-audience-mapper",
            "config": {"access.token.claim": "true", "introspection.token.claim": "true",
                       "lightweight.claim": "true"},
        }],
    }));
    let backend = export["clients"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|client| client["clientId"] == "backend")
        .unwrap();
    backend["defaultClientScopes"] = json!(["orders", KEYCLOAK_NAME]);
    export
}

async fn get(server: &Server, path: &str) -> Value {
    let answer = server.call(Method::GET, path, None).await;
    assert_eq!(answer.status, StatusCode::OK, "{path}: {}", answer.body);
    answer.body
}

#[tokio::test]
async fn the_admin_api_scope_of_keycloak_is_the_native_one() {
    let server = Server::new().await;
    let created = server
        .call(Method::POST, REALMS, Some(upgraded_export()))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let native_scopes = get(
        &server,
        &format!("/t/system/admin/v1/realms/{REALM}/client-scopes"),
    )
    .await;
    let names: Vec<&str> = native_scopes["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|scope| scope["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"admin-api"), "{names:?}");
    assert!(
        !names.contains(&KEYCLOAK_NAME),
        "no second scope: {names:?}"
    );

    let clients = get(
        &server,
        &format!("{REALMS}/{REALM}/clients?clientId=backend"),
    )
    .await;
    let backend = &clients[0];
    assert_eq!(
        backend["defaultClientScopes"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|name| **name == KEYCLOAK_NAME)
            .count(),
        1,
        "{backend}"
    );

    let web = get(&server, &format!("{REALMS}/{REALM}/clients?clientId=web")).await;
    let web_path = format!(
        "{REALMS}/{REALM}/clients/{}",
        web[0]["id"].as_str().unwrap()
    );
    let bound = server
        .call(
            Method::PUT,
            &web_path,
            Some(json!({"optionalClientScopes": [KEYCLOAK_NAME]})),
        )
        .await;
    assert_eq!(bound.status, StatusCode::NO_CONTENT, "{}", bound.body);
    let web = get(&server, &web_path).await;
    assert_eq!(web["optionalClientScopes"], json!([KEYCLOAK_NAME]));
}
