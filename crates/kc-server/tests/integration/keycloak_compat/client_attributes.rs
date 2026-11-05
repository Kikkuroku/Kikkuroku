//! Keycloak's client attributes of encrypted content and of retrieving stored identity provider
//! tokens.

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

use super::{KEYCLOAK, NATIVE, Server, TRUE, id_of};

const FALSE: &str = "false";
const ENCRYPTING_CLIENT: &str = "encrypting";
const RETRIEVING_CLIENT: &str = "retrieving";
const USE_JWKS_URL: &str = "use.jwks.url";
const JWKS_URL: &str = "jwks.url";
const USE_JWKS_STRING: &str = "use.jwks.string";
const JWKS_STRING: &str = "jwks.string";
const ID_TOKEN_ALG: &str = "id.token.encrypted.response.alg";
const ID_TOKEN_ENC: &str = "id.token.encrypted.response.enc";
const USERINFO_ALG: &str = "user.info.encrypted.response.alg";
const USERINFO_ENC: &str = "user.info.encrypted.response.enc";
const REQUEST_OBJECT_ALG: &str = "request.object.encryption.alg";
const REQUEST_OBJECT_ENC: &str = "request.object.encryption.enc";
const EXTERNAL_TOKEN: &str = "external.token.enabled";
const EXTERNAL_TOKEN_PROVIDERS: &str = "external.token.idp";
const CLIENT_JWKS: &str = "https://app.example/jwks";
const RSA_OAEP: &str = "RSA-OAEP";
const RSA_OAEP_256: &str = "RSA-OAEP-256";
const A256GCM: &str = "A256GCM";
const A128GCM: &str = "A128GCM";
/// The content encryption of a key management algorithm named alone.
const DEFAULT_CONTENT: &str = "A128CBC-HS256";

impl Server {
    /// The Keycloak and the native view of the client `id`.
    pub(super) async fn both_views(&self, id: &str) -> (Value, Value) {
        let keycloak = self
            .call(Method::GET, &format!("{KEYCLOAK}/clients/{id}"), None)
            .await;
        let native = self
            .call(Method::GET, &format!("{NATIVE}/clients/{id}"), None)
            .await;
        (
            keycloak.body["attributes"].clone(),
            native.body["oidc"].clone(),
        )
    }

    pub(super) async fn update_attributes(&self, id: &str, attributes: Value) {
        let updated = self
            .call(
                Method::PUT,
                &format!("{KEYCLOAK}/clients/{id}"),
                Some(json!({ "attributes": attributes })),
            )
            .await;
        assert_eq!(updated.status, StatusCode::NO_CONTENT, "{}", updated.body);
    }
}

#[tokio::test]
async fn keycloak_clients_encrypt_id_tokens_user_info_and_request_objects() {
    let server = Server::new().await;
    let created = server
        .call(
            Method::POST,
            &format!("{KEYCLOAK}/clients"),
            Some(json!({
                "clientId": ENCRYPTING_CLIENT,
                "publicClient": false,
                "attributes": {
                    USE_JWKS_URL: TRUE,
                    JWKS_URL: CLIENT_JWKS,
                    ID_TOKEN_ALG: RSA_OAEP,
                    ID_TOKEN_ENC: A256GCM,
                    USERINFO_ALG: RSA_OAEP_256,
                    REQUEST_OBJECT_ALG: RSA_OAEP,
                    REQUEST_OBJECT_ENC: A128GCM,
                },
            })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let id = id_of(created.location);
    let (attributes, oidc) = server.both_views(&id).await;
    assert_eq!(
        oidc["encryption"],
        json!({
            "jwksUri": CLIENT_JWKS,
            "idToken": {"keyManagement": RSA_OAEP, "content": A256GCM},
            "userinfo": {"keyManagement": RSA_OAEP_256, "content": DEFAULT_CONTENT},
        })
    );
    assert_eq!(
        oidc["requestObjects"]["encryption"],
        json!({"keyManagement": RSA_OAEP, "content": A128GCM})
    );
    for (name, value) in [
        (USE_JWKS_URL, TRUE),
        (JWKS_URL, CLIENT_JWKS),
        (USE_JWKS_STRING, FALSE),
        (ID_TOKEN_ALG, RSA_OAEP),
        (ID_TOKEN_ENC, A256GCM),
        (USERINFO_ALG, RSA_OAEP_256),
        (USERINFO_ENC, DEFAULT_CONTENT),
        (REQUEST_OBJECT_ALG, RSA_OAEP),
        (REQUEST_OBJECT_ENC, A128GCM),
    ] {
        assert_eq!(attributes[name], value, "{name}");
    }

    let jwks = json!({"keys": []});
    server
        .update_attributes(
            &id,
            json!({
                USE_JWKS_URL: FALSE,
                USE_JWKS_STRING: TRUE,
                JWKS_STRING: jwks.to_string(),
                ID_TOKEN_ALG: "",
                USERINFO_ENC: A256GCM,
            }),
        )
        .await;
    let (attributes, oidc) = server.both_views(&id).await;
    assert_eq!(
        oidc["encryption"],
        json!({
            "jwks": jwks,
            "userinfo": {"keyManagement": RSA_OAEP_256, "content": A256GCM},
        })
    );
    assert_eq!(attributes[USE_JWKS_URL], FALSE);
    assert_eq!(attributes[JWKS_STRING], jwks.to_string());
    assert!(attributes.get(ID_TOKEN_ALG).is_none());
    assert_eq!(
        oidc["requestObjects"]["encryption"]["keyManagement"], RSA_OAEP,
        "untouched"
    );

    let refused = server
        .call(
            Method::PUT,
            &format!("{KEYCLOAK}/clients/{id}"),
            Some(json!({ "attributes": {ID_TOKEN_ALG: "RSA1_5"} })),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
}

#[tokio::test]
async fn keycloak_clients_retrieve_tokens_of_listed_providers() {
    let server = Server::new().await;
    let providers = ["corp", "partner"].join("##");
    let created = server
        .call(
            Method::POST,
            &format!("{KEYCLOAK}/clients"),
            Some(json!({
                "clientId": RETRIEVING_CLIENT,
                "publicClient": false,
                "attributes": {EXTERNAL_TOKEN: TRUE, EXTERNAL_TOKEN_PROVIDERS: providers},
            })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let id = id_of(created.location);
    let (attributes, oidc) = server.both_views(&id).await;
    assert_eq!(oidc["storedTokenProviders"], json!(["corp", "partner"]));
    assert_eq!(attributes[EXTERNAL_TOKEN], TRUE);
    assert_eq!(attributes[EXTERNAL_TOKEN_PROVIDERS], providers);

    server
        .update_attributes(&id, json!({ EXTERNAL_TOKEN: FALSE }))
        .await;
    let (attributes, oidc) = server.both_views(&id).await;
    assert_eq!(oidc["storedTokenProviders"], json!([]));
    assert_eq!(attributes[EXTERNAL_TOKEN], FALSE);
    assert!(attributes.get(EXTERNAL_TOKEN_PROVIDERS).is_none());
}
