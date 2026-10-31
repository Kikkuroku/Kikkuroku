//! Encryption metadata of dynamically registered clients (OpenID Connect Dynamic Client
//! Registration section 2).

use kc_model::{ContentEncryptionAlgorithm, JweAlgorithms, JwksSource, KeyManagementAlgorithm};
use kc_oidc::Reason;
use kc_oidc::registration::ClientMetadata;
use kc_oidc::vocabulary::{metadata, registration};
use serde_json::json;

use super::{Fixture, refused, web_app};

const KEYS: &str = "https://app.example/jwks";

#[tokio::test]
async fn encrypting_clients_register_their_keys_and_algorithms() {
    let f = Fixture::new().await;
    let registered = f
        .registered(ClientMetadata {
            jwks_uri: Some(KEYS.to_owned()),
            id_token_encrypted_response_alg: Some("RSA-OAEP".to_owned()),
            userinfo_encrypted_response_alg: Some("RSA-OAEP-256".to_owned()),
            userinfo_encrypted_response_enc: Some("A256GCM".to_owned()),
            request_object_encryption_alg: Some("RSA-OAEP-256".to_owned()),
            ..web_app()
        })
        .await;
    let oidc = registered.client.oidc().unwrap();
    assert_eq!(
        oidc.encryption.keys,
        Some(JwksSource::Url(KEYS.parse().unwrap())),
        "a secret-authenticated client's keys serve encryption"
    );
    assert_eq!(
        oidc.encryption.id_token,
        Some(JweAlgorithms {
            key_management: KeyManagementAlgorithm::RsaOaep,
            content: ContentEncryptionAlgorithm::A128CbcHs256,
        })
    );
    assert_eq!(
        oidc.encryption
            .userinfo
            .map(|algorithms| algorithms.content),
        Some(ContentEncryptionAlgorithm::A256Gcm)
    );
    assert_eq!(
        oidc.request_objects
            .encryption
            .map(|algorithms| algorithms.key_management),
        Some(KeyManagementAlgorithm::RsaOaep256)
    );

    let information = serde_json::to_value(f.information(&registered).await).unwrap();
    assert_eq!(information["jwks_uri"], KEYS);
    assert_eq!(information["id_token_encrypted_response_alg"], "RSA-OAEP");
    assert_eq!(
        information["id_token_encrypted_response_enc"],
        "A128CBC-HS256"
    );
    assert_eq!(information["userinfo_encrypted_response_enc"], "A256GCM");
    assert_eq!(information["request_object_encryption_alg"], "RSA-OAEP-256");
}

#[tokio::test]
async fn key_authenticated_clients_encrypt_with_their_authentication_keys() {
    let f = Fixture::new().await;
    let registered = f
        .registered(ClientMetadata {
            token_endpoint_auth_method: Some(metadata::AUTH_METHOD_PRIVATE_KEY_JWT.to_owned()),
            jwks: Some(json!({"keys": []})),
            id_token_encrypted_response_alg: Some("RSA-OAEP".to_owned()),
            ..web_app()
        })
        .await;
    let client = &registered.client;
    assert_eq!(client.oidc().unwrap().encryption.keys, None);
    assert!(client.encryption_keys().is_some());
}

#[tokio::test]
async fn incomplete_or_unknown_encryption_metadata_is_refused() {
    let f = Fixture::new().await;
    let invalid = |reason: &str| Reason::InvalidClientMetadata(reason.to_owned());
    let cases = [
        (
            ClientMetadata {
                id_token_encrypted_response_alg: Some("RSA-OAEP".to_owned()),
                ..web_app()
            },
            invalid(registration::ENCRYPTION_KEYS_REQUIRED),
        ),
        (
            ClientMetadata {
                jwks_uri: Some(KEYS.to_owned()),
                id_token_encrypted_response_enc: Some("A128GCM".to_owned()),
                ..web_app()
            },
            invalid(registration::ENC_WITHOUT_ALG),
        ),
        (
            ClientMetadata {
                jwks_uri: Some(KEYS.to_owned()),
                userinfo_encrypted_response_alg: Some("RSA1_5".to_owned()),
                ..web_app()
            },
            invalid(&[registration::UNSUPPORTED_ENCRYPTION, "RSA1_5"].concat()),
        ),
    ];
    let token = f.initial_access(u32::try_from(cases.len()).unwrap()).await;
    for (metadata, reason) in cases {
        assert_eq!(refused(f.register(Some(&token), metadata).await), reason);
    }
}
