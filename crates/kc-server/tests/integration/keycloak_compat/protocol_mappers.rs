//! Keycloak's protocol mappers of realm exports, as native mappers.

use axum::body::Body;
use axum::http::header::CONTENT_TYPE;
use axum::http::{Method, Request, StatusCode};
use kc_crypto::UnverifiedJws;
use kc_media::MediaType;
use serde_json::{Value, json};

use super::{Server, keycloak_export};

const REALMS: &str = "/t/system/admin/realms";
const SECRET: &str = "backend-secret-from-keycloak-with-40-chars";
const BACKEND: &str = "backend";
const ORDERS_AUDIENCE: &str = "https://orders.example";

/// `export` with `mappers` on its `backend` client.
fn with_backend_mappers(export: Value, mappers: Value) -> Value {
    let mut export = export;
    let backend = export["clients"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|client| client["clientId"] == BACKEND)
        .unwrap();
    backend["protocolMappers"] = mappers;
    export
}

async fn access_claims(server: &Server, realm: &str) -> Value {
    let token = Server::send_on(
        &server.app,
        Request::post(format!(
            "/t/system/realms/{realm}/protocol/openid-connect/token"
        ))
        .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
        .body(Body::from(format!(
            "grant_type=client_credentials&client_id={BACKEND}&client_secret={SECRET}"
        )))
        .unwrap(),
    )
    .await;
    assert_eq!(token.status, StatusCode::OK, "{}", token.body);
    let jws = UnverifiedJws::parse(token.body["access_token"].as_str().unwrap()).unwrap();
    serde_json::from_slice(jws.untrusted_payload()).unwrap()
}

#[tokio::test]
async fn mappers_of_clients_and_scopes_move_in_and_shape_tokens() {
    let server = Server::new().await;
    let export = with_backend_mappers(
        keycloak_export("mapped", SECRET),
        json!([
            {"name": "tier", "protocol": "openid-connect",
             "protocolMapper": "oidc-hardcoded-claim-mapper",
             "config": {"claim.name": "tier", "claim.value": "gold",
                        "access.token.claim": "true", "jsonType.label": "String"}},
            {"name": "impersonator", "protocolMapper": "oidc-usersessionmodel-note-mapper",
             "config": {"user.session.note": "IMPERSONATOR_ID", "claim.name": "impersonator.id",
                        "access.token.claim": "true"}},
            {"name": "sid", "protocolMapper": "oidc-session-state-mapper", "config": {}},
        ]),
    );
    let created = server.call(Method::POST, REALMS, Some(export)).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let claims = access_claims(&server, "mapped").await;
    assert_eq!(claims["tier"], "gold", "{claims}");
    let audiences = match &claims["aud"] {
        Value::Array(audiences) => audiences.clone(),
        single => vec![single.clone()],
    };
    assert!(audiences.contains(&json!(ORDERS_AUDIENCE)), "{claims}");

    let clients = server
        .call(
            Method::GET,
            "/t/system/admin/v1/realms/mapped/clients?clientId=backend",
            None,
        )
        .await;
    let id = clients.body["items"][0]["id"].as_str().unwrap().to_owned();
    let mappers = server
        .call(
            Method::GET,
            &format!("/t/system/admin/v1/realms/mapped/clients/{id}/protocol-mappers"),
            None,
        )
        .await;
    assert_eq!(mappers.status, StatusCode::OK, "{}", mappers.body);
    let shown = mappers.body.to_string();
    assert!(shown.contains("session_note"), "{shown}");
    assert!(
        !shown.contains("\"sid\""),
        "kinds tokens need no mapper for are left out"
    );
}

#[tokio::test]
async fn mappers_without_a_counterpart_fail_the_import() {
    let server = Server::new().await;
    let export = with_backend_mappers(
        keycloak_export("scripted", SECRET),
        json!([{"name": "script", "protocolMapper": "oidc-script-based-protocol-mapper",
                "config": {"script": "token.setOtherClaims('x', 1)"}}]),
    );
    let refused = server.call(Method::POST, REALMS, Some(export)).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(
        refused.body.to_string().contains("protocol mapper script"),
        "{}",
        refused.body
    );
    let listed = server.call(Method::GET, REALMS, None).await;
    assert!(
        !listed.body.to_string().contains("\"scripted\""),
        "no realm is left behind"
    );
}
