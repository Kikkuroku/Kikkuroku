//! Keycloak's client attribute that lets token exchange impersonate users.

use axum::http::{Method, StatusCode};
use serde_json::json;

use super::{KEYCLOAK, Server, TRUE, id_of};

const IMPERSONATION: &str = "impersonation.token-exchange.enabled";
const FALSE: &str = "false";
const IMPERSONATING_CLIENT: &str = "impersonating";
const NATIVE_IMPERSONATION: &str = "impersonation";
const ENABLED: &str = "enabled";
const DISABLED: &str = "disabled";

#[tokio::test]
async fn keycloak_clients_allow_impersonation_through_an_attribute() {
    let server = Server::new().await;
    let created = server
        .call(
            Method::POST,
            &format!("{KEYCLOAK}/clients"),
            Some(json!({
                "clientId": IMPERSONATING_CLIENT,
                "publicClient": false,
                "attributes": {IMPERSONATION: TRUE},
            })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let id = id_of(created.location);
    let (keycloak, native) = server.both_views(&id).await;
    assert_eq!(keycloak[IMPERSONATION], TRUE);
    assert_eq!(native[NATIVE_IMPERSONATION], ENABLED);

    server
        .update_attributes(&id, json!({ IMPERSONATION: FALSE }))
        .await;
    let (keycloak, native) = server.both_views(&id).await;
    assert_eq!(keycloak[IMPERSONATION], FALSE);
    assert_eq!(native[NATIVE_IMPERSONATION], DISABLED);
}
