use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, WWW_AUTHENTICATE};
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use kc_broker::testkit::{FakeClientCheck, FakeIdp};
use kc_core::{built_in_client_role, default_keys, provision_tenant};
use kc_crypto::{DecryptionKey, EncryptedJwe, JwkSet, generate_key, hash_secret};
use kc_media::MediaType;
use kc_model::vocabulary::{account, claim, scope};
use kc_model::{
    AssertionGrantSettings, AssertionGrants, Client, ClientAuthentication, ClientEncryption,
    ClientId, ClientSecret, ContentEncryptionAlgorithm, EncryptionAlgorithm, FederatedIdentity,
    GrantType, IdentityProvider, IdentityProviderId, JweAlgorithms, JwksSource,
    KeyManagementAlgorithm, OidcProviderConfig, OidcSettings, ProviderClientAuthentication,
    RealmId, RealmKeyId, ScopeContainer, Secret, StoredSecret, Tenant, TenantId, Timestamp, User,
    UserId,
};
use kc_oidc::vocabulary::{grant_assertion, param, scheme, separator};
use kc_server::config::{BrokeringConfig, CacheConfig, StorageConfig};
use kc_server::{AppState, OidcServices, ServerConfig, app, open_store};
use serde_json::Value;
use tokio::net::TcpListener;
use tower::ServiceExt;
use uuid::Uuid;

const TENANT: &str = "acme";
const REALM_NAME: &str = "main";
const REALM: &str = "/t/acme/realms/main";
const PROTOCOL: &str = "/t/acme/realms/main/protocol/openid-connect";
const TOKEN_ENDPOINT: &str =
    "http://localhost:8080/t/acme/realms/main/protocol/openid-connect/token";
const DISCOVERY: &str = "/.well-known/openid-configuration";
const TOKEN: &str = "/token";
const INTROSPECT: &str = "/token/introspect";
const USERINFO: &str = "/userinfo";
const CLIENT_ID: &str = "backend";
const CLIENT_SECRET: &str = "backend-secret";
const PROVIDER: &str = "corp";
const PROVIDER_CLIENT: &str = "main-realm";
const PROVIDER_SECRET: &str = "upstream-secret";
const SUBJECT: &str = "u-1";
const USERNAME: &str = "max";
const INVALID_GRANT: &str = "invalid_grant";

/// A fake provider listening on a local port.
async fn upstream() -> FakeIdp {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let idp = FakeIdp::new(
        issuer,
        PROVIDER_CLIENT,
        FakeClientCheck::Secret(Secret::new(PROVIDER_SECRET)),
    );
    let router = idp.router();
    tokio::spawn(async move { axum::serve(listener, router).await });
    idp
}

/// A server reaching `idp` as `corp`, which accepts its assertions, with the client `backend`
/// exchanging them and getting what `encryption` says encrypted; returns the server and the
/// user linked to `corp`'s subject `u-1`.
async fn server(idp: &FakeIdp, encryption: ClientEncryption) -> (Router, UserId) {
    let store = open_store(&StorageConfig::Memory, Some(CacheConfig::default()))
        .await
        .unwrap();
    let now = Timestamp::now();
    let tenant = Tenant::new(TenantId::generate(), TENANT.parse().unwrap(), now);
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), now)
        .await
        .unwrap();
    let (tenant, realm) = provision_tenant(
        store.as_ref(),
        tenant,
        realm_id,
        REALM_NAME.parse().unwrap(),
        keys,
    )
    .await
    .unwrap();
    let provider = IdentityProvider::new(
        IdentityProviderId::generate(),
        realm.context(),
        PROVIDER.parse().unwrap(),
        OidcProviderConfig {
            assertion_grants: AssertionGrants::Accepted(AssertionGrantSettings::default()),
            ..OidcProviderConfig::new(
                idp.issuer(),
                PROVIDER_CLIENT.parse().unwrap(),
                ProviderClientAuthentication::ClientSecretBasic {
                    secret: Secret::new(PROVIDER_SECRET),
                },
            )
        }
        .into(),
    );
    let client = realm.defaults.client_scopes.iter().fold(
        Client::new(
            ClientId::generate(),
            realm.context(),
            CLIENT_ID.parse().unwrap(),
        )
        .with_oidc(OidcSettings {
            grant_types: [GrantType::JwtBearer].into(),
            assertion_providers: [provider.alias.clone()].into(),
            encryption,
            ..OidcSettings::default()
        })
        .with_authentication(ClientAuthentication::ClientSecret(ClientSecret::new(
            StoredSecret {
                hash: hash_secret(CLIENT_SECRET),
                expires_at: None,
            },
        )))
        .with_full_scope()
        .with_scope_mapping(built_in_client_role(
            realm.id,
            account::CLIENT_ID,
            account::role::MANAGE_ACCOUNT,
        )),
        |client, (id, binding)| client.with_scope(*id, *binding),
    );
    let user = User::new(
        UserId::generate(),
        realm.context(),
        USERNAME.parse().unwrap(),
        now,
    );
    let tx = store.begin(tenant.context()).await.unwrap();
    let provider = tx.identity_providers().create(provider).await.unwrap();
    tx.clients().create(client).await.unwrap();
    let user = tx.users().create(user).await.unwrap();
    tx.users()
        .grant_role(
            realm.context(),
            user.id,
            built_in_client_role(realm.id, account::CLIENT_ID, account::role::MANAGE_ACCOUNT),
        )
        .await
        .unwrap();
    tx.federated_identities()
        .create(FederatedIdentity::new(
            realm.context(),
            user.id,
            provider.alias,
            SUBJECT,
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let config = ServerConfig {
        outbound: crate::common::loopback(),
        brokering: Some(BrokeringConfig {
            allow_http: true,
            ..BrokeringConfig::default()
        }),
        ..ServerConfig::default()
    };
    let oidc = OidcServices::for_config(&config).unwrap();
    (app(AppState::new(store, config).with_oidc(oidc)), user.id)
}

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// A form posted to the protocol endpoint `path` by the client `backend`.
fn posted(path: &str, params: &[(&str, &str)]) -> Request<Body> {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(
            [
                (param::CLIENT_ID, CLIENT_ID),
                (param::CLIENT_SECRET, CLIENT_SECRET),
            ]
            .iter()
            .chain(params),
        )
        .finish();
    Request::post([PROTOCOL, path].concat())
        .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
        .body(Body::from(body))
        .unwrap()
}

fn exchange(assertion: &str) -> Request<Body> {
    posted(
        TOKEN,
        &[
            (param::GRANT_TYPE, GrantType::JwtBearer.as_str()),
            (param::ASSERTION, assertion),
            (param::SCOPE, scope::OPENID),
        ],
    )
}

#[tokio::test]
async fn assertions_of_a_trusted_provider_are_exchanged_for_tokens() {
    let idp = upstream().await;
    let (app, user) = server(&idp, ClientEncryption::default()).await;
    let (_, discovery) = send(
        &app,
        Request::get([REALM, DISCOVERY].concat())
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert!(
        discovery["grant_types_supported"]
            .as_array()
            .unwrap()
            .contains(&Value::from(GrantType::JwtBearer.as_str()))
    );

    let assertion = idp.assertion(SUBJECT, TOKEN_ENDPOINT);
    let (status, issued) = send(&app, exchange(&assertion)).await;
    assert_eq!(status, StatusCode::OK, "{issued}");
    assert_eq!(issued["refresh_token"], Value::Null);
    assert!(issued["id_token"].is_string());
    let token = issued["access_token"].as_str().unwrap();

    let (_, introspected) = send(&app, posted(INTROSPECT, &[(param::TOKEN, token)])).await;
    assert_eq!(introspected["active"], true);
    assert_eq!(introspected[claim::SUBJECT], user.to_string());
    let (status, userinfo) = send(
        &app,
        Request::get([PROTOCOL, USERINFO].concat())
            .header(
                AUTHORIZATION,
                format!("{}{}{token}", scheme::BEARER, separator::SCHEME),
            )
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{userinfo}");
    assert_eq!(userinfo[claim::SUBJECT], user.to_string());
    assert_eq!(userinfo[claim::PREFERRED_USERNAME], USERNAME);

    let (status, replayed) = send(&app, exchange(&assertion)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(replayed[param::ERROR], INVALID_GRANT);
    assert_eq!(
        replayed[param::ERROR_DESCRIPTION],
        grant_assertion::REPLAYED
    );
}

#[tokio::test]
async fn sessions_of_assertions_do_not_count_as_recent_logins() {
    let idp = upstream().await;
    let (app, _) = server(&idp, ClientEncryption::default()).await;
    let (status, issued) = send(&app, exchange(&idp.assertion(SUBJECT, TOKEN_ENDPOINT))).await;
    assert_eq!(status, StatusCode::OK, "{issued}");
    let token = issued["access_token"].as_str().unwrap();

    let response = app
        .clone()
        .oneshot(
            Request::delete(format!("{REALM}/account/v1/credentials/{}", Uuid::new_v4()))
                .header(
                    AUTHORIZATION,
                    format!("{}{}{token}", scheme::BEARER, separator::SCHEME),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response.headers()[WWW_AUTHENTICATE],
        r#"Bearer error="insufficient_user_authentication", max_age="300""#
    );
}

#[tokio::test]
async fn assertions_for_another_audience_are_refused() {
    let idp = upstream().await;
    let (app, _) = server(&idp, ClientEncryption::default()).await;
    let (status, refused) = send(&app, exchange(&idp.assertion(SUBJECT, idp.issuer()))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refused[param::ERROR], INVALID_GRANT);
    assert_eq!(refused[param::ERROR_DESCRIPTION], grant_assertion::AUDIENCE);
}

/// The client's private key, and its public half as an inline JWK Set.
fn client_key() -> (DecryptionKey, JwksSource) {
    let realm = Tenant::new(
        TenantId::generate(),
        TENANT.parse().unwrap(),
        Timestamp::now(),
    )
    .context()
    .realm(RealmId::generate());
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
    (
        private,
        JwksSource::Inline(serde_json::to_string(&keys).unwrap()),
    )
}

fn decrypted(key: &DecryptionKey, jwe: &str) -> String {
    let plaintext = EncryptedJwe::parse(jwe)
        .unwrap()
        .decrypt(std::slice::from_ref(key))
        .unwrap();
    String::from_utf8(plaintext).unwrap()
}

#[tokio::test]
async fn id_tokens_and_user_info_are_encrypted_for_clients_asking_for_it() {
    let algorithms = JweAlgorithms {
        key_management: KeyManagementAlgorithm::RsaOaep,
        content: ContentEncryptionAlgorithm::A256Gcm,
    };
    let (key, keys) = client_key();
    let idp = upstream().await;
    let (app, user) = server(
        &idp,
        ClientEncryption {
            keys: Some(keys),
            id_token: Some(algorithms),
            userinfo: Some(algorithms),
        },
    )
    .await;
    let (status, issued) = send(&app, exchange(&idp.assertion(SUBJECT, TOKEN_ENDPOINT))).await;
    assert_eq!(status, StatusCode::OK, "{issued}");
    let id_token = decrypted(&key, issued["id_token"].as_str().unwrap());
    assert_eq!(id_token.split('.').count(), 3, "a signed JWT inside");

    let token = issued["access_token"].as_str().unwrap();
    let response = app
        .clone()
        .oneshot(
            Request::get([PROTOCOL, USERINFO].concat())
                .header(
                    AUTHORIZATION,
                    format!("{}{}{token}", scheme::BEARER, separator::SCHEME),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[CONTENT_TYPE], MediaType::Jwt.as_str());
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let claims: Value =
        serde_json::from_str(&decrypted(&key, std::str::from_utf8(&body).unwrap())).unwrap();
    assert_eq!(claims[claim::SUBJECT], user.to_string());

    let (_, discovery) = send(
        &app,
        Request::get([REALM, DISCOVERY].concat())
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert!(
        discovery["id_token_encryption_alg_values_supported"]
            .as_array()
            .unwrap()
            .contains(&Value::from("RSA-OAEP"))
    );
}
