//! The scope mappings of Keycloak realm exports: the roles clients and client scopes may put in
//! tokens.

use axum::body::Body;
use axum::http::header::CONTENT_TYPE;
use axum::http::{Method, Request, StatusCode};
use kc_crypto::UnverifiedJws;
use kc_media::MediaType;
use serde_json::{Value, json};

use super::{Server, keycloak_export};

const REALMS: &str = "/t/system/admin/realms";
const SECRET: &str = "backend-secret-from-keycloak-with-40-chars";

fn scoped(realm: &str) -> Value {
    let mut export = keycloak_export(realm, SECRET);
    let backend = export["clients"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|client| client["clientId"] == "backend")
        .unwrap();
    backend["fullScopeAllowed"] = json!(false);
    backend["defaultClientScopes"] = json!(["orders", "roles"]);
    export["scopeMappings"] = json!([
        {"client": "backend", "roles": ["operator"]},
        {"clientScope": "orders", "roles": ["admin"]},
        {"client": "admin-cli", "roles": ["operator"]},
    ]);
    export["clientScopeMappings"] = json!({
        "backend": [{"client": "web", "roles": ["reader"]}],
        "account": [{"client": "account-console", "roles": ["manage-account"]}],
    });
    export
}

async fn native(server: &Server, path: &str) -> Value {
    let answer = server
        .call(
            Method::GET,
            &format!("/t/system/admin/v1/realms/{path}"),
            None,
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{path}: {}", answer.body);
    answer.body
}

async fn id_of(server: &Server, listing: &str, key: &str, name: &str) -> String {
    let listed = native(server, listing).await;
    listed["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item[key] == name)
        .unwrap_or_else(|| panic!("{name} in {listed}"))["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn names(roles: &Value) -> Vec<&str> {
    roles
        .as_array()
        .unwrap()
        .iter()
        .map(|role| role["name"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn scope_mappings_move_in_and_bound_tokens() {
    let server = Server::new().await;
    let created = server
        .call(Method::POST, REALMS, Some(scoped("scoped")))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let web = id_of(&server, "scoped/clients", "clientId", "web").await;
    let web_mappings = native(&server, &format!("scoped/clients/{web}/scope-mappings")).await;
    assert_eq!(names(&web_mappings), ["reader"], "{web_mappings}");
    let orders = id_of(&server, "scoped/client-scopes", "name", "orders").await;
    let orders_mappings = native(
        &server,
        &format!("scoped/client-scopes/{orders}/scope-mappings"),
    )
    .await;
    assert_eq!(names(&orders_mappings), ["admin"], "{orders_mappings}");

    let token = Server::send_on(
        &server.app,
        Request::post("/t/system/realms/scoped/protocol/openid-connect/token")
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .body(Body::from(format!(
                "grant_type=client_credentials&client_id=backend&client_secret={SECRET}"
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(token.status, StatusCode::OK, "{}", token.body);
    let jws = UnverifiedJws::parse(token.body["access_token"].as_str().unwrap()).unwrap();
    let claims: Value = serde_json::from_slice(jws.untrusted_payload()).unwrap();
    assert_eq!(
        claims["realm_access"]["roles"],
        json!(["operator"]),
        "{claims}"
    );
    assert!(
        !claims.to_string().contains("view-users"),
        "roles outside the scope stay out: {claims}"
    );
}

#[tokio::test]
async fn scope_mappings_of_unknown_holders_fail_the_import() {
    let server = Server::new().await;
    let mut export = scoped("ghostly");
    export["scopeMappings"] = json!([{"client": "ghost", "roles": ["operator"]}]);
    let refused = server.call(Method::POST, REALMS, Some(export)).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(
        refused.body.to_string().contains("ghost"),
        "{}",
        refused.body
    );
    let listed = server.call(Method::GET, REALMS, None).await;
    assert!(!listed.body.to_string().contains("\"ghostly\""));
}
