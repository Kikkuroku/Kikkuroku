//! Path parameters of the Keycloak-compatible routes name one resource: whatever they hold
//! stays one segment of the native path.

use axum::http::{Method, StatusCode};
use serde_json::json;

use super::{KEYCLOAK, NATIVE, Server};

const REALMS: &str = "/t/system/admin/realms";

#[tokio::test]
async fn a_path_parameter_cannot_reach_another_native_route() {
    let server = Server::new().await;
    let created = server
        .call(
            Method::POST,
            &format!("{KEYCLOAK}/users"),
            Some(json!({"username": "jane", "enabled": true})),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let location = created.location.unwrap();
    let id = location.rsplit('/').next().unwrap();

    let read = server
        .call(Method::GET, &format!("{KEYCLOAK}/users/{id}"), None)
        .await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);

    for injected in [
        format!("{KEYCLOAK}/users/{id}%3Fbrief=true"),
        format!("{KEYCLOAK}/users/{id}%2Fgroups"),
        format!("{KEYCLOAK}/users/{id}%2F..%2F{id}"),
        format!("{REALMS}/master%3Fbrief=true"),
        format!("{REALMS}/master%2Fusers"),
        format!("{REALMS}/..%2Frealms%2Fmaster"),
    ] {
        let answer = server.call(Method::GET, &injected, None).await;
        assert!(
            answer.status.is_client_error(),
            "{injected}: {} {}",
            answer.status,
            answer.body
        );
    }
}

#[tokio::test]
async fn names_that_need_escaping_are_found_by_path() {
    let server = Server::new().await;
    let group = server
        .call(
            Method::POST,
            &format!("{NATIVE}/groups"),
            Some(json!({"name": "night shift"})),
        )
        .await;
    assert_eq!(group.status, StatusCode::CREATED, "{}", group.body);

    let found = server
        .call(
            Method::GET,
            &format!("{KEYCLOAK}/group-by-path/night%20shift"),
            None,
        )
        .await;
    assert_eq!(found.status, StatusCode::OK, "{}", found.body);
    assert_eq!(found.body["name"], "night shift");
}
