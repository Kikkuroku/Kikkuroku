//! Request objects encrypted for the realm (RFC 9101 section 4): signed, then encrypted.

use kc_crypto::{DecryptionKey, EncryptionKey, JweHeader, encrypt};
use kc_model::{
    ClientAuthentication, ContentEncryptionAlgorithm, JweAlgorithms, KeyManagementAlgorithm,
    RealmKeyAlgorithm, RequestObjects, Timestamp,
};
use kc_oidc::authorize::{RequestObjectContext, unpacked, validate};
use kc_oidc::client_auth::NoRemoteJwks;
use kc_oidc::vocabulary::{param, request_object};
use kc_oidc::{OAuthResult, Params, Reason};
use kc_storage::Store;

use super::{Fixture, ISSUER, QUERY_STATE, SIGNED_STATE, query, refused, request_claims, signed};

const STRICT: JweAlgorithms = JweAlgorithms {
    key_management: KeyManagementAlgorithm::RsaOaep,
    content: ContentEncryptionAlgorithm::A128CbcHs256,
};

/// The realm's decryption keys.
async fn decryption(f: &Fixture) -> Vec<DecryptionKey> {
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let keys = tx.keys().list(f.realm.context()).await.unwrap();
    tx.rollback().await.unwrap();
    keys.iter()
        .filter(|key| matches!(key.algorithm, RealmKeyAlgorithm::Encryption(_)))
        .map(|key| DecryptionKey::load(key).unwrap())
        .collect()
}

fn context(decryption: &[DecryptionKey], now: Timestamp) -> RequestObjectContext<'_> {
    RequestObjectContext {
        issuer: ISSUER,
        jwks: &NoRemoteJwks,
        decryption,
        now,
    }
}

/// `object` encrypted for `key` with `algorithms`.
fn encrypted(key: &DecryptionKey, algorithms: JweAlgorithms, object: &str) -> String {
    let recipient = EncryptionKey::from_jwk(&key.public_jwk().unwrap()).unwrap();
    let header =
        JweHeader::new(algorithms.key_management, algorithms.content, &recipient).with_cty("JWT");
    encrypt(&header, object.as_bytes(), &recipient).unwrap()
}

async fn opened(
    decryption: &[DecryptionKey],
    client: &kc_model::Client,
    request: &str,
) -> OAuthResult<Params> {
    let now = Timestamp::now();
    let params = query(&[(param::REQUEST, request), (param::STATE, QUERY_STATE)]);
    unpacked(&context(decryption, now), client, &params)
        .await
        .map(|opened| opened.params)
}

#[tokio::test]
async fn encrypted_request_objects_are_decrypted_then_verified() {
    let f = Fixture::new().await;
    let keys = decryption(&f).await;
    let client = f.client(RequestObjects::default()).await;
    let object = signed(&f.key, &request_claims(Timestamp::now()));
    for key_management in KeyManagementAlgorithm::ALL {
        let algorithms = JweAlgorithms {
            key_management,
            content: ContentEncryptionAlgorithm::A256Gcm,
        };
        let opened = opened(&keys, &client, &encrypted(&keys[0], algorithms, &object))
            .await
            .unwrap();
        let request = validate(Some(&client), Vec::new(), &opened).unwrap();
        assert_eq!(request.oidc().unwrap().state.as_deref(), Some(SIGNED_STATE));
    }
}

#[tokio::test]
async fn nothing_is_decrypted_for_clients_without_keys_for_request_objects() {
    let f = Fixture::new().await;
    let keys = decryption(&f).await;
    let elsewhere = decryption(&Fixture::new().await).await;
    let client = f
        .client(RequestObjects::default())
        .await
        .with_authentication(ClientAuthentication::None);
    let object = signed(&f.key, &request_claims(Timestamp::now()));
    assert_eq!(
        refused(opened(&keys, &client, &encrypted(&elsewhere[0], STRICT, &object)).await),
        Reason::InvalidRequestObject(request_object::NO_CLIENT_KEYS)
    );
}

#[tokio::test]
async fn clients_naming_algorithms_get_only_those() {
    let f = Fixture::new().await;
    let keys = decryption(&f).await;
    let client = f
        .client(RequestObjects {
            encryption: Some(STRICT),
            ..RequestObjects::default()
        })
        .await;
    let object = signed(&f.key, &request_claims(Timestamp::now()));
    assert!(
        opened(&keys, &client, &encrypted(&keys[0], STRICT, &object))
            .await
            .is_ok()
    );
    let other = JweAlgorithms {
        content: ContentEncryptionAlgorithm::A128Gcm,
        ..STRICT
    };
    assert_eq!(
        refused(opened(&keys, &client, &encrypted(&keys[0], other, &object)).await),
        Reason::InvalidRequestObject(request_object::ENCRYPTION)
    );
}

#[tokio::test]
async fn objects_the_realm_cannot_decrypt_or_that_are_unsigned_are_refused() {
    let f = Fixture::new().await;
    let keys = decryption(&f).await;
    let client = f.client(RequestObjects::default()).await;
    let object = signed(&f.key, &request_claims(Timestamp::now()));
    let elsewhere = decryption(&Fixture::new().await).await;
    assert_eq!(
        refused(opened(&keys, &client, &encrypted(&elsewhere[0], STRICT, &object)).await),
        Reason::InvalidRequestObject(request_object::UNDECRYPTABLE)
    );
    let unsigned = request_claims(Timestamp::now()).to_string();
    assert_eq!(
        refused(opened(&keys, &client, &encrypted(&keys[0], STRICT, &unsigned)).await),
        Reason::InvalidRequestObject(request_object::MALFORMED)
    );
}
