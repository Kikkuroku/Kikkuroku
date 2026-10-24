use std::collections::BTreeSet;

use axum::Router;
use axum::body::Body;
use axum::http::header::{COOKIE, LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, Request, StatusCode};
use chrono::Utc;
use http_body_util::BodyExt;
use kc_broker::testkit::{FakeClientCheck, FakeIdp};
use kc_core::{default_keys, provision_tenant};
use kc_crypto::s256_challenge;
use kc_model::{
    Client, ClientId, GrantType, IdentityProvider, IdentityProviderId, LoginVisibility,
    OidcProviderConfig, OidcSettings, ProviderClientAuthentication, RealmId, Secret, Tenant,
    TenantId,
};
use kc_oidc::vocabulary::{param, pkce, response_type};
use kc_server::config::{BrokeringConfig, CacheConfig, StorageConfig};
use kc_server::{AppState, OidcServices, ServerConfig, app, open_store};
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

const PROTOCOL: &str = "/t/acme/realms/main/protocol/openid-connect";
const REDIRECT_URI: &str = "https://app.example/cb";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CLIENT_ID: &str = "main-realm";
const CLIENT_SECRET: &str = "upstream-secret";
/// A provider usable only with an IdP hint.
const PARTNER: &str = "partner";
/// Where the login page's button for `corp` leads, up to its query.
const CORP_BUTTON: &str = "/t/acme/realms/main/broker/corp/login?";
const ESCAPED_SLASH: &str = "&#x2f;";
const ESCAPED_AMPERSAND: &str = "&amp;";
const ATTRIBUTE_END: char = '"';

/// A fake provider listening on a local port.
async fn upstream() -> FakeIdp {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let idp = FakeIdp::new(
        issuer,
        CLIENT_ID,
        FakeClientCheck::Secret(Secret::new(CLIENT_SECRET)),
    )
    .with_user(serde_json::json!({
        "sub": "u-1",
        "preferred_username": "max",
        "email": "max@corp.example",
    }));
    let router = idp.router();
    tokio::spawn(async move { axum::serve(listener, router).await });
    idp
}

async fn server(idp: &FakeIdp) -> Router {
    let store = open_store(&StorageConfig::Memory, Some(CacheConfig::default()))
        .await
        .unwrap();
    let now = Utc::now();
    let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), now);
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), now)
        .await
        .unwrap();
    let (tenant, realm) = provision_tenant(
        store.as_ref(),
        tenant,
        realm_id,
        "main".parse().unwrap(),
        keys,
    )
    .await
    .unwrap();
    let tx = store.begin(tenant.context()).await.unwrap();
    let client = realm.defaults.client_scopes.iter().fold(
        Client::new(
            ClientId::generate(),
            realm.context(),
            "spa".parse().unwrap(),
        )
        .with_oidc(OidcSettings {
            grant_types: [GrantType::AuthorizationCode].into(),
            redirect_uris: BTreeSet::from([Url::parse(REDIRECT_URI).unwrap()]),
            ..OidcSettings::default()
        }),
        |client, (id, binding)| client.with_scope(*id, *binding),
    );
    tx.clients().create(client).await.unwrap();
    tx.identity_providers()
        .create(IdentityProvider::new(
            IdentityProviderId::generate(),
            realm.context(),
            "corp".parse().unwrap(),
            OidcProviderConfig::new(
                idp.issuer(),
                CLIENT_ID.parse().unwrap(),
                ProviderClientAuthentication::ClientSecretBasic {
                    secret: Secret::new(CLIENT_SECRET),
                },
            )
            .into(),
        ))
        .await
        .unwrap();
    tx.identity_providers()
        .create(IdentityProvider {
            visibility: LoginVisibility::Hidden,
            ..IdentityProvider::new(
                IdentityProviderId::generate(),
                realm.context(),
                PARTNER.parse().unwrap(),
                OidcProviderConfig::new(
                    idp.issuer(),
                    CLIENT_ID.parse().unwrap(),
                    ProviderClientAuthentication::ClientSecretBasic {
                        secret: Secret::new(CLIENT_SECRET),
                    },
                )
                .into(),
            )
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let config = ServerConfig {
        brokering: Some(BrokeringConfig {
            allow_http: true,
            ..BrokeringConfig::default()
        }),
        ..ServerConfig::default()
    };
    let oidc = OidcServices::for_config(&config).unwrap();
    app(AppState::new(store, config).with_oidc(oidc))
}

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, HeaderMap, String) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

fn cookies(headers: &HeaderMap) -> String {
    headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|value| value.split(';').next())
        .collect::<Vec<_>>()
        .join("; ")
}

fn location(headers: &HeaderMap) -> Url {
    Url::parse(headers[LOCATION].to_str().unwrap()).unwrap()
}

/// The authorization request of the test client, with `extra` parameters.
fn authorization(extra: &[(&str, &str)]) -> String {
    let challenge = s256_challenge(VERIFIER);
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            (param::CLIENT_ID, "spa"),
            (param::RESPONSE_TYPE, response_type::CODE),
            (param::REDIRECT_URI, REDIRECT_URI),
            (param::SCOPE, "openid"),
            (param::CODE_CHALLENGE, &challenge),
            (param::CODE_CHALLENGE_METHOD, pkce::S256),
        ])
        .extend_pairs(extra.iter().copied())
        .finish()
}

/// Follows the provider's answer back to the server, which must send the browser on to the
/// client with a code.
async fn returned(app: &Router, idp: &FakeIdp, at_provider: &Url, jar: String) {
    let back = idp.sign_in(at_provider, "u-1").await;
    assert_eq!(back.path(), "/t/acme/realms/main/broker/corp/endpoint");
    let (status, headers, body) = send(
        app,
        Request::get(format!("{}?{}", back.path(), back.query().unwrap()))
            .header(COOKIE, jar)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FOUND, "{body}");
    let done = location(&headers);
    assert!(done.as_str().starts_with(REDIRECT_URI));
    assert!(done.query_pairs().any(|(name, _)| name == param::CODE));
    assert!(cookies(&headers).contains("KC_IDENTITY="));
}

#[tokio::test]
async fn login_pages_offer_buttons_for_shown_providers() {
    let idp = upstream().await;
    let app = server(&idp).await;
    let (status, headers, page) = send(
        &app,
        Request::get(format!("{PROTOCOL}/auth?{}", authorization(&[])))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let page = page
        .replace(ESCAPED_SLASH, "/")
        .replace(ESCAPED_AMPERSAND, "&");
    let start = page.find(CORP_BUTTON).expect("a button for corp");
    let button = &page[start..];
    let button = &button[..button.find(ATTRIBUTE_END).unwrap()];
    assert!(!page.contains(&format!("/broker/{PARTNER}/login")));

    let jar = cookies(&headers);
    let (status, headers, body) = send(
        &app,
        Request::get(button)
            .header(COOKIE, jar.clone())
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FOUND, "{body}");
    let at_provider = location(&headers);
    assert!(at_provider.as_str().starts_with(idp.issuer()));
    returned(&app, &idp, &at_provider, jar).await;

    let (status, _, _) = send(&app, Request::get(button).body(Body::empty()).unwrap()).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "another browser cannot use the button"
    );
}

#[tokio::test]
async fn browsers_sign_in_through_an_upstream_provider() {
    let idp = upstream().await;
    let app = server(&idp).await;
    let query = authorization(&[(param::IDP_HINT, "corp")]);
    let (status, headers, _) = send(
        &app,
        Request::get(format!("{PROTOCOL}/auth?{query}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    let at_provider = location(&headers);
    assert!(at_provider.as_str().starts_with(idp.issuer()));
    returned(&app, &idp, &at_provider, cookies(&headers)).await;
}

#[tokio::test]
async fn answers_for_unknown_providers_are_refused() {
    let idp = upstream().await;
    let app = server(&idp).await;
    let (status, _, _) = send(
        &app,
        Request::get("/t/acme/realms/main/broker/other/endpoint?state=x.y&code=c")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
