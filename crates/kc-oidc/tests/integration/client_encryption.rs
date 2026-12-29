//! ID tokens and user info encrypted for clients, for the keys they publish.

use kc_crypto::{DecryptionKey, EncryptedJwe, JwkSet, generate_key};
use kc_model::{
    Client, ClientAuthentication, ClientEncryption, ClientId, ContentEncryptionAlgorithm,
    EncryptionAlgorithm, JweAlgorithms, JwksSource, KeyManagementAlgorithm, OidcSettings, RealmId,
    RealmKeyId, TenantContext, TenantId, Timestamp,
};
use kc_oidc::client_auth::NoRemoteJwks;
use kc_oidc::vocabulary::exchanged_token_type;
use kc_oidc::{Reason, TokenResponse, UserInfoResponse, token_response_for, userinfo_response_for};
use serde_json::{Map, Value, json};

const ID_TOKEN: &str = "header.claims.signature";
const ACCESS_TOKEN: &str = "access.token.signature";
const ALGORITHMS: JweAlgorithms = JweAlgorithms {
    key_management: KeyManagementAlgorithm::RsaOaep256,
    content: ContentEncryptionAlgorithm::A128CbcHs256,
};

/// The client's private key, and its public half as a JWK Set marked for encryption.
fn client_key() -> (DecryptionKey, String) {
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    let key = generate_key(
        RealmKeyId::generate(),
        realm,
        EncryptionAlgorithm::RsaOaep,
        Timestamp::now(),
    )
    .unwrap();
    let private = DecryptionKey::load(&key).unwrap();
    let keys = JwkSet {
        keys: vec![private.public_jwk().unwrap()],
    };
    (private, serde_json::to_string(&keys).unwrap())
}

fn client(encryption: ClientEncryption, authentication: ClientAuthentication) -> Client {
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    Client::new(ClientId::generate(), realm, "app".parse().unwrap())
        .with_oidc(OidcSettings {
            encryption,
            ..OidcSettings::default()
        })
        .with_authentication(authentication)
}

fn response(issued_token_type: Option<&'static str>) -> TokenResponse {
    TokenResponse {
        access_token: ACCESS_TOKEN.to_owned(),
        token_type: "Bearer",
        expires_in: 300,
        refresh_token: None,
        refresh_expires_in: None,
        id_token: Some(ID_TOKEN.to_owned()),
        scope: "openid".to_owned(),
        issued_token_type,
    }
}

fn opened(key: &DecryptionKey, jwe: &str) -> (EncryptedJwe, String) {
    let parsed = EncryptedJwe::parse(jwe).unwrap();
    let plaintext = parsed.decrypt(std::slice::from_ref(key)).unwrap();
    (parsed, String::from_utf8(plaintext).unwrap())
}

#[tokio::test]
async fn id_tokens_are_signed_then_encrypted_for_the_clients_key() {
    let (key, keys) = client_key();
    let client = client(
        ClientEncryption {
            keys: Some(JwksSource::Inline(keys)),
            id_token: Some(ALGORITHMS),
            userinfo: None,
        },
        ClientAuthentication::None,
    );
    let encrypted = token_response_for(&client, response(None), &NoRemoteJwks)
        .await
        .unwrap();
    assert_eq!(encrypted.access_token, ACCESS_TOKEN, "access tokens stay");
    let (jwe, nested) = opened(&key, encrypted.id_token.as_deref().unwrap());
    assert_eq!(nested, ID_TOKEN);
    assert_eq!(jwe.header().alg, ALGORITHMS.key_management);
    assert_eq!(jwe.header().enc, ALGORITHMS.content);
    assert_eq!(jwe.header().cty.as_deref(), Some("JWT"));
    assert_eq!(jwe.header().kid.as_deref(), Some(key.kid()));

    let exchanged = token_response_for(
        &client,
        TokenResponse {
            access_token: ID_TOKEN.to_owned(),
            id_token: None,
            ..response(Some(exchanged_token_type::ID_TOKEN))
        },
        &NoRemoteJwks,
    )
    .await
    .unwrap();
    assert_eq!(
        opened(&key, &exchanged.access_token).1,
        ID_TOKEN,
        "an ID token issued by token exchange"
    );
}

#[tokio::test]
async fn the_keys_of_the_clients_authentication_serve_when_it_names_none() {
    let (key, keys) = client_key();
    let client = client(
        ClientEncryption {
            keys: None,
            id_token: Some(ALGORITHMS),
            userinfo: Some(ALGORITHMS),
        },
        ClientAuthentication::PrivateKeyJwt(JwksSource::Inline(keys)),
    );
    let encrypted = token_response_for(&client, response(None), &NoRemoteJwks)
        .await
        .unwrap();
    assert_eq!(
        opened(&key, encrypted.id_token.as_deref().unwrap()).1,
        ID_TOKEN
    );

    let claims: Map<String, Value> = json!({"sub": "jane", "email": "jane@example.com"})
        .as_object()
        .unwrap()
        .clone();
    let UserInfoResponse::Encrypted(jwe) =
        userinfo_response_for(&client, claims.clone(), &NoRemoteJwks)
            .await
            .unwrap()
    else {
        panic!("encrypted user info");
    };
    let (parsed, json) = opened(&key, &jwe);
    assert_eq!(parsed.header().cty, None, "plain JSON inside");
    assert_eq!(
        serde_json::from_str::<Value>(&json).unwrap(),
        Value::Object(claims)
    );
}

#[tokio::test]
async fn clients_without_encryption_get_their_tokens_as_they_are() {
    let plain = client(ClientEncryption::default(), ClientAuthentication::None);
    assert_eq!(
        token_response_for(&plain, response(None), &NoRemoteJwks)
            .await
            .unwrap(),
        response(None)
    );
    assert!(matches!(
        userinfo_response_for(&plain, Map::new(), &NoRemoteJwks).await,
        Ok(UserInfoResponse::Json(_))
    ));

    let keyless = client(
        ClientEncryption {
            id_token: Some(ALGORITHMS),
            ..ClientEncryption::default()
        },
        ClientAuthentication::None,
    );
    let refused = token_response_for(&keyless, response(None), &NoRemoteJwks)
        .await
        .unwrap_err();
    assert_eq!(refused.reason(), &Reason::NoClientEncryptionKey);
}
