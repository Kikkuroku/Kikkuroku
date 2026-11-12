//! Clients retrieving a user's stored tokens of an identity provider over HTTP.

use std::collections::BTreeSet;

use axum::Router;
use axum::body::Body;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use kc_broker::testkit::FakeIdp;
use kc_crypto::{hash_secret, s256_challenge};
use kc_media::MediaType;
use kc_model::{
    Client, ClientAuthentication, ClientId, ClientSecret, GrantType, IdentityProvider,
    OidcSettings, StoredSecret,
};
use kc_oidc::vocabulary::{exchanged_token_type, param, pkce, response_type, scheme};
use serde_json::Value;
use url::Url;

use super::{
    CORP, OPENID, PROTOCOL, REDIRECT_URI, VERIFIER, cookies, location, returned_from, send,
    server_with, upstream,
};

const BACKEND: &str = "backend";
const BACKEND_SECRET: &str = "backend-secret";
const CORP_TOKEN: &str = "/t/acme/realms/main/broker/corp/token";
const NO_STORE: &str = "no-store";

fn form(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs.iter().copied())
        .finish()
}

async fn post(app: &Router, path: &str, pairs: &[(&str, &str)]) -> (StatusCode, Value) {
    let (status, headers, body) = send(
        app,
        Request::post(path)
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .body(Body::from(form(pairs)))
            .unwrap(),
    )
    .await;
    if status == StatusCode::OK {
        assert_eq!(headers[CACHE_CONTROL], NO_STORE);
    }
    (status, serde_json::from_str(&body).unwrap())
}

/// The server with `corp` storing tokens and the confidential client `backend` allowed to
/// retrieve them.
async fn server(idp: &FakeIdp) -> Router {
    server_with(idp, async |tx, realm| {
        let corp = tx
            .identity_providers()
            .get_by_alias(realm.context(), &CORP.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        tx.identity_providers()
            .update(IdentityProvider {
                store_token: true,
                ..corp
            })
            .await
            .unwrap();
        let backend = realm.defaults.client_scopes.iter().fold(
            Client::new(
                ClientId::generate(),
                realm.context(),
                BACKEND.parse().unwrap(),
            )
            .with_oidc(OidcSettings {
                grant_types: [GrantType::AuthorizationCode].into(),
                redirect_uris: BTreeSet::from([Url::parse(REDIRECT_URI).unwrap()]),
                stored_token_providers: [CORP.parse().unwrap()].into(),
                ..OidcSettings::default()
            })
            .with_authentication(ClientAuthentication::ClientSecret(ClientSecret::new(
                StoredSecret {
                    hash: hash_secret(BACKEND_SECRET),
                    expires_at: None,
                },
            ))),
            |client, (id, binding)| client.with_scope(*id, *binding),
        );
        tx.clients().create(backend).await.unwrap();
    })
    .await
}

/// The access token `backend` gets for the provider's `subject` signing in.
async fn signed_in(app: &Router, idp: &FakeIdp, subject: &str) -> String {
    let challenge = s256_challenge(VERIFIER);
    let query = form(&[
        (param::CLIENT_ID, BACKEND),
        (param::RESPONSE_TYPE, response_type::CODE),
        (param::REDIRECT_URI, REDIRECT_URI),
        (param::SCOPE, OPENID),
        (param::CODE_CHALLENGE, &challenge),
        (param::CODE_CHALLENGE_METHOD, pkce::S256),
        (param::IDP_HINT, CORP),
    ]);
    let (status, headers, _) = send(
        app,
        Request::get(format!("{PROTOCOL}/auth?{query}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let done = returned_from(
        app,
        idp,
        (CORP, subject),
        &location(&headers),
        cookies(&headers),
    )
    .await;
    let code = done
        .query_pairs()
        .find(|(name, _)| name == param::CODE)
        .map(|(_, code)| code.into_owned())
        .unwrap();
    let (status, tokens) = post(
        app,
        &format!("{PROTOCOL}/token"),
        &[
            (param::GRANT_TYPE, GrantType::AuthorizationCode.as_str()),
            (param::CODE, &code),
            (param::REDIRECT_URI, REDIRECT_URI),
            (param::CODE_VERIFIER, VERIFIER),
            (param::CLIENT_ID, BACKEND),
            (param::CLIENT_SECRET, BACKEND_SECRET),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    tokens["access_token"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn confidential_clients_retrieve_the_access_token_of_the_users_provider() {
    let idp = upstream().await;
    let app = server(&idp).await;
    let access_token = signed_in(&app, &idp, "u-1").await;
    let access_token = access_token.as_str();
    let client = [
        (param::CLIENT_ID, BACKEND),
        (param::CLIENT_SECRET, BACKEND_SECRET),
    ];

    let (status, retrieved) = post(
        &app,
        CORP_TOKEN,
        &[client.as_slice(), &[(param::TOKEN, access_token)]].concat(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{retrieved}");
    assert_eq!(retrieved["access_token"], "at.u-1");
    assert_eq!(retrieved["token_type"], scheme::BEARER);
    assert!(retrieved["expires_in"].as_i64().unwrap() > 0);
    assert_eq!(
        retrieved["issued_token_type"],
        exchanged_token_type::ACCESS_TOKEN
    );
    assert!(retrieved.get("refresh_token").is_none());
    assert!(retrieved.get("id_token").is_none());

    let (status, refused) = post(
        &app,
        CORP_TOKEN,
        &[client.as_slice(), &[(param::TOKEN, "not-a-token")]].concat(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(refused["error"], "invalid_token");
    let (status, refused) = post(
        &app,
        CORP_TOKEN,
        &[(param::CLIENT_ID, BACKEND), (param::TOKEN, access_token)],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{refused}");
    assert_eq!(refused["error"], "invalid_client");
}
