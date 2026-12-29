use std::collections::BTreeSet;

use axum::Router;
use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use kc_broker::testkit::{FakeClientCheck, FakeIdp, path as fake_path};
use kc_core::{default_keys, provision_tenant};
use kc_crypto::s256_challenge;
use kc_media::MediaType;
use kc_model::{
    Client, ClientId, GrantType, IdentityProvider, IdentityProviderId, IdentityProviderLink,
    LoginVisibility, OAuth2Endpoints, OAuth2ProviderConfig, OidcProviderConfig, OidcSettings,
    Organization, OrganizationId, ProviderClientAuthentication, ProviderPrompt, Realm,
    RealmContext, RealmId, Secret, Tenant, TenantId, Timestamp, TokenParameters, UserClaims,
};
use kc_oidc::vocabulary::{param, pkce, response_type};
use kc_server::components::RealmProviders;
use kc_server::config::{BrokeringConfig, CacheConfig, StorageConfig};
use kc_server::{AppState, Extensions, OidcServices, ServerConfig, app, open_store};
use kc_storage::TenantTransaction;
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

mod components;
mod stored_tokens;

const PROTOCOL: &str = "/t/acme/realms/main/protocol/openid-connect";
const REDIRECT_URI: &str = "https://app.example/cb";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CLIENT_ID: &str = "main-realm";
const CLIENT_SECRET: &str = "upstream-secret";
/// A provider usable only with an IdP hint.
const PARTNER: &str = "partner";
/// A provider speaking OAuth 2.0 alone, and its user at the fake provider.
const HUB: &str = "hub";
const HUB_SUBJECT: &str = "u-2";
/// Where the login page's button for `corp` leads, up to its query.
const CORP_BUTTON: &str = "/t/acme/realms/main/broker/corp/login?";
const ESCAPED_SLASH: &str = "&#x2f;";
const ESCAPED_AMPERSAND: &str = "&amp;";
const ATTRIBUTE_END: char = '"';
/// The names the fake provider's users have, so that their profiles are complete.
const FULL_NAME: &str = "Max Mustermann";
const NAME_MEMBER: &str = "name";
/// Where the provider `corp` posts its back-channel logouts.
const CORP_BACKCHANNEL_LOGOUT: &str = "/t/acme/realms/main/broker/corp/backchannel-logout";
const NOT_A_TOKEN: &str = "not-a-token";
const OPENID: &str = "openid";
const CORP: &str = "corp";
const ACME: &str = "acme";
const ACME_NAME: &str = "Acme";
/// Requests a login for Acme.
const ACME_SCOPE: &str = "openid organization:acme";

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
        "name": FULL_NAME,
    }))
    .with_user(serde_json::json!({
        "sub": HUB_SUBJECT,
        "id": 4242,
        "login": "hubber",
        "email": "hubber@corp.example",
        "name": FULL_NAME,
    }));
    let router = idp.router();
    tokio::spawn(async move { axum::serve(listener, router).await });
    idp
}

/// `corp` (OpenID Connect), `partner` (hidden) and `hub` (OAuth 2.0), all at the fake provider.
fn providers(idp: &FakeIdp, realm: RealmContext) -> [IdentityProvider; 3] {
    let secret = || Secret::new(CLIENT_SECRET);
    let oidc = |alias: &str| {
        IdentityProvider::new(
            IdentityProviderId::generate(),
            realm,
            alias.parse().unwrap(),
            OidcProviderConfig::new(
                idp.issuer(),
                CLIENT_ID.parse().unwrap(),
                ProviderClientAuthentication::ClientSecretBasic { secret: secret() },
            )
            .into(),
        )
    };
    let hub = OAuth2ProviderConfig {
        endpoints: OAuth2Endpoints {
            authorization: idp.url(fake_path::AUTHORIZE),
            token: idp.url(fake_path::TOKEN),
            user: idp.url(fake_path::USERINFO),
        },
        client_id: CLIENT_ID.parse().unwrap(),
        client_authentication: ProviderClientAuthentication::ClientSecretPost { secret: secret() },
        scopes: BTreeSet::new(),
        pkce: true,
        claims: UserClaims {
            subject: "id".parse().unwrap(),
            username: Some("login".parse().unwrap()),
            email: Some("email".parse().unwrap()),
            email_verified: None,
            name: Some(NAME_MEMBER.parse().unwrap()),
            given_name: None,
            family_name: None,
        },
        prompt: ProviderPrompt::default(),
        token_parameters: TokenParameters::default(),
    };
    [
        oidc("corp"),
        IdentityProvider {
            visibility: LoginVisibility::Hidden,
            ..oidc(PARTNER)
        },
        IdentityProvider::new(
            IdentityProviderId::generate(),
            realm,
            HUB.parse().unwrap(),
            hub.into(),
        ),
    ]
}

async fn server(idp: &FakeIdp) -> Router {
    server_with(idp, async |_, _| {}).await
}

/// The server of [`server`], with `setup` run in the transaction storing its realm.
async fn server_with(
    idp: &FakeIdp,
    setup: impl AsyncFnOnce(&dyn TenantTransaction, &Realm),
) -> Router {
    server_configured(idp, setup, ServerConfig::default(), Extensions::default())
        .await
        .0
}

/// The server of [`server_with`] with `config`, brokering over `http` allowed, and
/// `extensions`; and its state.
async fn server_configured(
    idp: &FakeIdp,
    setup: impl AsyncFnOnce(&dyn TenantTransaction, &Realm),
    config: ServerConfig,
    extensions: Extensions,
) -> (Router, AppState) {
    server_with_realm_components(idp, setup, config, extensions, RealmProviders::default()).await
}

/// Like [`server_configured`], running the components realms install with `realms`.
async fn server_with_realm_components(
    idp: &FakeIdp,
    setup: impl AsyncFnOnce(&dyn TenantTransaction, &Realm),
    config: ServerConfig,
    extensions: Extensions,
    realms: RealmProviders,
) -> (Router, AppState) {
    let store = open_store(&StorageConfig::Memory, Some(CacheConfig::default()))
        .await
        .unwrap();
    let now = Timestamp::now();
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
    for provider in providers(idp, realm.context()) {
        tx.identity_providers().create(provider).await.unwrap();
    }
    setup(tx.as_ref(), &realm).await;
    tx.commit().await.unwrap();
    let config = ServerConfig {
        outbound: crate::common::loopback(),
        brokering: Some(BrokeringConfig {
            allow_http: true,
            ..BrokeringConfig::default()
        }),
        ..config
    };
    let oidc = OidcServices::extended(&config, &extensions).unwrap();
    let state = AppState::new(store, config)
        .with_oidc(oidc)
        .with_realm_components(realms)
        .with_extensions(extensions);
    (app(state.clone()), state)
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
    authorization_for(OPENID, extra)
}

/// The authorization request of the test client for `scope`, with `extra` parameters.
fn authorization_for(scope: &str, extra: &[(&str, &str)]) -> String {
    let challenge = s256_challenge(VERIFIER);
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            (param::CLIENT_ID, "spa"),
            (param::RESPONSE_TYPE, response_type::CODE),
            (param::REDIRECT_URI, REDIRECT_URI),
            (param::SCOPE, scope),
            (param::CODE_CHALLENGE, &challenge),
            (param::CODE_CHALLENGE_METHOD, pkce::S256),
        ])
        .extend_pairs(extra.iter().copied())
        .finish()
}

/// Follows the answer of the provider `alias` for `subject` back to the server, which must send
/// the browser on to the client with a code: where it sends the browser.
async fn returned_from(
    app: &Router,
    idp: &FakeIdp,
    (alias, subject): (&str, &str),
    at_provider: &Url,
    jar: String,
) -> Url {
    let back = idp.sign_in(at_provider, subject).await;
    assert_eq!(
        back.path(),
        format!("/t/acme/realms/main/broker/{alias}/endpoint")
    );
    let (status, headers, body) = send(
        app,
        Request::get(format!("{}?{}", back.path(), back.query().unwrap()))
            .header(COOKIE, jar)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    let done = location(&headers);
    assert!(done.as_str().starts_with(REDIRECT_URI));
    assert!(done.query_pairs().any(|(name, _)| name == param::CODE));
    assert!(cookies(&headers).contains("KC_IDENTITY="));
    done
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
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    let at_provider = location(&headers);
    assert!(at_provider.as_str().starts_with(idp.issuer()));
    returned_from(&app, &idp, ("corp", "u-1"), &at_provider, jar).await;

    let (status, _, _) = send(&app, Request::get(button).body(Body::empty()).unwrap()).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "another browser cannot use the button"
    );
}

/// The login page of a new authorization request for `scope`, unescaped.
async fn login_page(app: &Router, scope: &str) -> String {
    let (status, _, page) = send(
        app,
        Request::get(format!("{PROTOCOL}/auth?{}", authorization_for(scope, &[])))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    page.replace(ESCAPED_SLASH, "/")
}

fn offers(page: &str, alias: &str) -> bool {
    page.contains(&format!("/broker/{alias}/login"))
}

#[tokio::test]
async fn organization_providers_show_only_on_pages_of_their_organization() {
    let idp = upstream().await;
    let app = server_with(&idp, async |tx, realm| {
        let ctx = realm.context();
        tx.realms()
            .update(Realm {
                organizations_enabled: true,
                ..realm.clone()
            })
            .await
            .unwrap();
        let hub = tx
            .identity_providers()
            .get_by_alias(ctx, &HUB.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        let acme = Organization::new(
            OrganizationId::generate(),
            ctx,
            ACME_NAME,
            ACME.parse().unwrap(),
        )
        .with_identity_provider(hub.id, IdentityProviderLink::default());
        tx.organizations().create(acme).await.unwrap();
    })
    .await;

    let anyone = login_page(&app, OPENID).await;
    let for_acme = login_page(&app, ACME_SCOPE).await;

    assert!(offers(&anyone, CORP) && !offers(&anyone, HUB), "{anyone}");
    assert!(
        offers(&for_acme, CORP) && offers(&for_acme, HUB),
        "{for_acme}"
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
    assert_eq!(status, StatusCode::SEE_OTHER);
    let at_provider = location(&headers);
    assert!(at_provider.as_str().starts_with(idp.issuer()));
    returned_from(&app, &idp, ("corp", "u-1"), &at_provider, cookies(&headers)).await;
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

#[tokio::test]
async fn browsers_sign_in_through_an_oauth2_provider() {
    let idp = upstream().await;
    let app = server(&idp).await;
    let query = authorization(&[(param::IDP_HINT, HUB)]);
    let (status, headers, body) = send(
        &app,
        Request::get(format!("{PROTOCOL}/auth?{query}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    let at_provider = location(&headers);
    assert!(at_provider.as_str().starts_with(idp.issuer()));
    assert!(
        !at_provider
            .query_pairs()
            .any(|(name, _)| name == param::NONCE),
        "OAuth 2.0 logins carry no nonce"
    );
    returned_from(
        &app,
        &idp,
        (HUB, HUB_SUBJECT),
        &at_provider,
        cookies(&headers),
    )
    .await;
}

/// Posts `token` to the back-channel logout endpoint of `corp`.
async fn backchannel_logout(app: &Router, token: &str) -> StatusCode {
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair(param::LOGOUT_TOKEN, token)
        .finish();
    send(
        app,
        Request::post(CORP_BACKCHANNEL_LOGOUT)
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .body(Body::from(form))
            .unwrap(),
    )
    .await
    .0
}

#[tokio::test]
async fn providers_log_users_out_over_the_back_channel() {
    let idp = upstream().await;
    let app = server(&idp).await;
    let query = authorization(&[(param::IDP_HINT, "corp")]);
    let (_, headers, _) = send(
        &app,
        Request::get(format!("{PROTOCOL}/auth?{query}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    returned_from(
        &app,
        &idp,
        ("corp", "u-1"),
        &location(&headers),
        cookies(&headers),
    )
    .await;

    assert_eq!(
        backchannel_logout(&app, NOT_A_TOKEN).await,
        StatusCode::BAD_REQUEST
    );
    let token = idp.logout_token("u-1", true);
    assert_eq!(backchannel_logout(&app, &token).await, StatusCode::OK);
    assert_eq!(
        backchannel_logout(&app, &token).await,
        StatusCode::BAD_REQUEST,
        "a logout token is taken once"
    );
}

#[tokio::test]
async fn answers_posted_by_the_browser_continue_as_queries() {
    let idp = upstream().await;
    let app = server(&idp).await;
    let query = authorization(&[(param::IDP_HINT, "corp")]);
    let (_, headers, _) = send(
        &app,
        Request::get(format!("{PROTOCOL}/auth?{query}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    let jar = cookies(&headers);
    let back = idp.sign_in(&location(&headers), "u-1").await;
    let (status, posted, _) = send(
        &app,
        Request::post(back.path())
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .body(Body::from(back.query().unwrap().to_owned()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let next = location(&posted);
    assert_eq!(next.path(), back.path());
    let resent: BTreeSet<(String, String)> = next.query_pairs().into_owned().collect();
    let answered: BTreeSet<(String, String)> = back.query_pairs().into_owned().collect();
    assert_eq!(resent, answered);
    let (status, headers, body) = send(
        &app,
        Request::get(format!("{}?{}", next.path(), next.query().unwrap()))
            .header(COOKIE, jar)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    assert!(location(&headers).as_str().starts_with(REDIRECT_URI));
}
