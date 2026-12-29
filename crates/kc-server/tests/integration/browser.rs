use crate::common::complete_profile;
use std::collections::BTreeSet;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE,
    X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use kc_core::{default_keys, provision_tenant};
use kc_crypto::{PasswordHashing, s256_challenge};
use kc_media::MediaType;
use kc_model::realm::ImageSlots;
use kc_model::realm::{
    CredentialPolicies, EventSettings, Layout, Localization, LoginEventStorage, SeedColor,
    ThemeSettings,
};
use kc_model::{
    Client, ClientId, ClientIdentifier, Credential, CredentialData, CredentialId, EventKind,
    GrantType, Locale, OidcSettings, Realm, RealmId, Tenant, TenantId, Timestamp, User, UserId,
};
use kc_model::{ImageDigest, ImageOwner, ImageSlot, ImageType, ThemeImage};
use kc_oidc::vocabulary::{param, pkce, response_type};
use kc_server::config::{CacheConfig, StorageConfig};
use kc_server::{AppState, ServerConfig, app, open_store};
use kc_storage::{LoginEventQuery, Store};
use kc_theme::vocabulary::asset;
use kc_theme::{PageRenderer, RealmStyle};
use tower::ServiceExt;
use url::Url;

const PROTOCOL: &str = "/t/acme/realms/main/protocol/openid-connect";
const REDIRECT_URI: &str = "https://app.example/cb";
const PASSWORD: &str = "correct horse battery staple";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const ACTION_ATTRIBUTE: &str = "action=\"";
const TOKEN_VALUE: &str = "name=\"form_token\" value=\"";
const FORM_TOKEN: &str = "form_token";
const SEC_FETCH_SITE: &str = "sec-fetch-site";
const CROSS_SITE: &str = "cross-site";
const SAME_ORIGIN: &str = "same-origin";
const ORIGIN_HEADER: &str = "origin";
const EVIL_ORIGIN: &str = "https://evil.example";
const OPAQUE_ORIGIN: &str = "null";

async fn server() -> Router {
    server_with(|realm| realm).await
}

async fn server_with(change: impl FnOnce(Realm) -> Realm) -> Router {
    setup_with(change).await.app
}

/// The server with its store, the tenant and the realm (changed by `change`).
struct Setup {
    app: Router,
    store: Arc<dyn Store>,
    tenant: Tenant,
    realm: Realm,
}

async fn setup_with(change: impl FnOnce(Realm) -> Realm) -> Setup {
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
    let realm = tx.realms().update(change(realm)).await.unwrap();
    let client = realm.defaults.client_scopes.iter().fold(
        Client::new(
            ClientId::generate(),
            realm.context(),
            "spa".parse().unwrap(),
        )
        .with_oidc(OidcSettings {
            grant_types: [GrantType::AuthorizationCode, GrantType::RefreshToken].into(),
            redirect_uris: BTreeSet::from([Url::parse(REDIRECT_URI).unwrap()]),
            ..OidcSettings::default()
        }),
        |client, (id, binding)| client.with_scope(*id, *binding),
    );
    tx.clients().create(client).await.unwrap();
    let tv = realm.defaults.client_scopes.iter().fold(
        Client::new(ClientId::generate(), realm.context(), "tv".parse().unwrap()).with_oidc(
            OidcSettings {
                grant_types: [GrantType::DeviceCode, GrantType::RefreshToken].into(),
                ..OidcSettings::default()
            },
        ),
        |client, (id, binding)| client.with_scope(*id, *binding),
    );
    tx.clients().create(tv).await.unwrap();
    let first_party = realm.defaults.client_scopes.iter().fold(
        Client::new(
            ClientId::generate(),
            realm.context(),
            "app".parse().unwrap(),
        )
        .with_oidc(OidcSettings {
            grant_types: [GrantType::AuthorizationCode, GrantType::RefreshToken].into(),
            redirect_uris: BTreeSet::from([Url::parse(REDIRECT_URI).unwrap()]),
            headless_login: kc_model::HeadlessLogin::Enabled,
            ..OidcSettings::default()
        }),
        |client, (id, binding)| client.with_scope(*id, *binding),
    );
    tx.clients().create(first_party).await.unwrap();
    let user = tx
        .users()
        .create(complete_profile(User::new(
            UserId::generate(),
            realm.context(),
            "jane".parse().unwrap(),
            now,
        )))
        .await
        .unwrap();
    tx.credentials()
        .create(Credential::new(
            CredentialId::generate(),
            realm.context(),
            user.id,
            CredentialData::Password(PasswordHashing::default().hash(PASSWORD).unwrap()),
            now,
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    Setup {
        app: app(AppState::new(store.clone(), ServerConfig::default())),
        store,
        tenant,
        realm,
    }
}

struct Response {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

async fn send(app: &Router, request: Request<Body>) -> Response {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    Response {
        status,
        headers,
        body: String::from_utf8_lossy(&bytes).into_owned(),
    }
}

/// `name=value` pairs of the response's cookies, for the next request's `Cookie` header.
fn cookies(response: &Response) -> Vec<String> {
    response
        .headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|value| value.split(';').next())
        .map(str::to_owned)
        .collect()
}

fn encoded(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

/// The value following `marker` in `html`, up to the closing quote.
fn value_after<'a>(html: &'a str, marker: &str) -> Option<&'a str> {
    html.split(marker)
        .nth(1)
        .and_then(|rest| rest.split(ATTRIBUTE_END).next())
}

/// The form's action, as a request path.
fn form_action(html: &str) -> String {
    let action = value_after(html, ACTION_ATTRIBUTE).expect("the page has a form");
    let url = Url::parse(
        &action
            .replace(ESCAPED_SLASH, SLASH)
            .replace(ESCAPED_AMPERSAND, AMPERSAND),
    )
    .unwrap();
    url.path().to_owned()
}

/// `pairs` and the page's form token, as a form body.
fn answer(html: &str, pairs: &[(&str, &str)]) -> String {
    let token = value_after(html, TOKEN_VALUE).expect("the form carries the page's token");
    encoded(&[pairs, &[(FORM_TOKEN, token)]].concat())
}

#[tokio::test]
async fn browsers_sign_in_and_clients_exchange_the_code() {
    let app = server().await;
    let challenge = s256_challenge(VERIFIER);
    let query = encoded(&[
        (param::CLIENT_ID, "spa"),
        (param::RESPONSE_TYPE, response_type::CODE),
        (param::REDIRECT_URI, REDIRECT_URI),
        (param::SCOPE, "openid"),
        (param::STATE, "st"),
        (param::CODE_CHALLENGE, &challenge),
        (param::CODE_CHALLENGE_METHOD, pkce::S256),
    ]);
    let page = send(
        &app,
        Request::get(format!("{PROTOCOL}/auth?{query}"))
            .header("accept-language", "pl-PL,pl;q=0.9")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Zaloguj się na swoje konto"));
    assert!(page.headers.contains_key("x-frame-options"));
    assert_eq!(page.headers["referrer-policy"], "same-origin");
    assert!(
        !page.headers.contains_key("strict-transport-security"),
        "the realm's HSTS is never sent, and the server's only over https"
    );
    let jar = cookies(&page);
    assert!(jar.iter().any(|cookie| cookie.starts_with("KC_BINDING=")));

    let answered = send(
        &app,
        Request::post(form_action(&page.body))
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .header("origin", "null")
            .header("sec-fetch-site", "same-origin")
            .header(COOKIE, jar.join("; "))
            .body(Body::from(answer(
                &page.body,
                &[("username", "jane"), ("password", PASSWORD)],
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(answered.status, StatusCode::SEE_OTHER, "{}", answered.body);
    let location = Url::parse(answered.headers[LOCATION].to_str().unwrap()).unwrap();
    assert!(location.as_str().starts_with(REDIRECT_URI));
    let code = location
        .query_pairs()
        .find(|(name, _)| name == param::CODE)
        .map(|(_, value)| value.into_owned())
        .unwrap();
    assert!(
        cookies(&answered)
            .iter()
            .any(|cookie| cookie.starts_with("KC_IDENTITY="))
    );

    let token = send(
        &app,
        Request::post(format!("{PROTOCOL}/token"))
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .header("origin", "https://app.example")
            .body(Body::from(encoded(&[
                (param::GRANT_TYPE, GrantType::AuthorizationCode.as_str()),
                (param::CLIENT_ID, "spa"),
                (param::CODE, &code),
                (param::REDIRECT_URI, REDIRECT_URI),
                (param::CODE_VERIFIER, VERIFIER),
            ])))
            .unwrap(),
    )
    .await;
    assert_eq!(token.status, StatusCode::OK, "{}", token.body);
    assert!(token.body.contains("id_token"));
    assert_eq!(
        token.headers["access-control-allow-origin"],
        "https://app.example"
    );
}

#[tokio::test]
async fn cors_is_granted_only_to_the_client_origins() {
    let app = server().await;
    let preflight = send(
        &app,
        Request::options(format!("{PROTOCOL}/token"))
            .header("origin", "https://app.example")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(preflight.status, StatusCode::NO_CONTENT);
    assert!(
        preflight
            .headers
            .contains_key("access-control-allow-methods")
    );
    let foreign = send(
        &app,
        Request::post(format!("{PROTOCOL}/token"))
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .header("origin", "https://evil.example")
            .body(Body::from(encoded(&[
                (param::GRANT_TYPE, GrantType::AuthorizationCode.as_str()),
                (param::CLIENT_ID, "spa"),
                (param::CODE, "nope"),
                (param::REDIRECT_URI, REDIRECT_URI),
            ])))
            .unwrap(),
    )
    .await;
    assert_eq!(foreign.status, StatusCode::BAD_REQUEST);
    assert!(!foreign.headers.contains_key("access-control-allow-origin"));
}

#[tokio::test]
async fn answers_need_the_realm_s_origin_and_the_page_s_token() {
    let app = server().await;
    let page = send(
        &app,
        Request::get(format!("{PROTOCOL}/auth?{}", login_query(&[])))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    let jar = cookies(&page).join(COOKIE_SEPARATOR);
    let post = |headers: &[(&str, &str)], body: String| {
        headers
            .iter()
            .fold(
                Request::post(form_action(&page.body)),
                |request, (name, value)| request.header(*name, *value),
            )
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .header(COOKIE, jar.as_str())
            .body(Body::from(body))
            .unwrap()
    };
    let credentials = answer(&page.body, &[("username", "jane"), ("password", PASSWORD)]);
    let foreign: [&[(&str, &str)]; 3] = [
        &[(ORIGIN_HEADER, EVIL_ORIGIN)],
        &[(ORIGIN_HEADER, OPAQUE_ORIGIN), (SEC_FETCH_SITE, CROSS_SITE)],
        &[(SEC_FETCH_SITE, CROSS_SITE)],
    ];
    for headers in foreign {
        let refused = send(&app, post(headers, credentials.clone())).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{headers:?}");
    }
    let tokenless = send(
        &app,
        post(
            &[],
            encoded(&[("username", "jane"), ("password", PASSWORD)]),
        ),
    )
    .await;
    assert_eq!(tokenless.status, StatusCode::BAD_REQUEST);

    let accepted = send(&app, post(&[(SEC_FETCH_SITE, SAME_ORIGIN)], credentials)).await;
    assert_eq!(accepted.status, StatusCode::SEE_OTHER, "{}", accepted.body);
}

#[tokio::test]
async fn pushed_requests_are_used_once() {
    let app = server().await;
    let challenge = s256_challenge(VERIFIER);
    let pushed = send(
        &app,
        Request::post(format!("{PROTOCOL}/ext/par/request"))
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .body(Body::from(encoded(&[
                (param::CLIENT_ID, "spa"),
                (param::RESPONSE_TYPE, response_type::CODE),
                (param::REDIRECT_URI, REDIRECT_URI),
                (param::CODE_CHALLENGE, &challenge),
                (param::CODE_CHALLENGE_METHOD, pkce::S256),
            ])))
            .unwrap(),
    )
    .await;
    assert_eq!(pushed.status, StatusCode::CREATED, "{}", pushed.body);
    let body: serde_json::Value = serde_json::from_str(&pushed.body).unwrap();
    let request_uri = body["request_uri"].as_str().unwrap();
    assert!(request_uri.starts_with("urn:ietf:params:oauth:request_uri:"));

    let query = encoded(&[(param::CLIENT_ID, "spa"), (param::REQUEST_URI, request_uri)]);
    let authorize = || {
        Request::get(format!("{PROTOCOL}/auth?{query}"))
            .body(Body::empty())
            .unwrap()
    };
    assert_eq!(send(&app, authorize()).await.status, StatusCode::OK);
    assert_eq!(
        send(&app, authorize()).await.status,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn devices_are_approved_in_the_browser() {
    let app = server().await;
    let started = send(
        &app,
        Request::post(format!("{PROTOCOL}/auth/device"))
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .body(Body::from(encoded(&[
                (param::CLIENT_ID, "tv"),
                (param::SCOPE, "openid"),
            ])))
            .unwrap(),
    )
    .await;
    assert_eq!(started.status, StatusCode::OK, "{}", started.body);
    let authorization: serde_json::Value = serde_json::from_str(&started.body).unwrap();
    let device_code = authorization["device_code"].as_str().unwrap().to_owned();
    let user_code = authorization["user_code"].as_str().unwrap().to_owned();
    let poll = || {
        Request::post(format!("{PROTOCOL}/token"))
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .body(Body::from(encoded(&[
                (param::GRANT_TYPE, GrantType::DeviceCode.as_str()),
                (param::CLIENT_ID, "tv"),
                (param::DEVICE_CODE, &device_code),
            ])))
            .unwrap()
    };
    let unconfirmed = send(&app, poll()).await;
    assert!(
        !unconfirmed.body.contains("access_token"),
        "{}",
        unconfirmed.body
    );
    let early = send(&app, poll()).await;
    assert!(early.body.contains("slow_down"), "{}", early.body);

    let entry = send(
        &app,
        Request::get("/t/acme/realms/main/device")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert!(entry.body.contains("user_code"));
    let page = send(
        &app,
        Request::get(format!(
            "/t/acme/realms/main/device?{}",
            encoded(&[(param::USER_CODE, &user_code)])
        ))
        .body(Body::empty())
        .unwrap(),
    )
    .await;
    assert_eq!(page.status, StatusCode::OK);
    let jar = cookies(&page);
    let confirm = send(
        &app,
        Request::post(form_action(&page.body))
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .header(COOKIE, jar.join("; "))
            .body(Body::from(answer(
                &page.body,
                &[("username", "jane"), ("password", PASSWORD)],
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(confirm.status, StatusCode::OK, "{}", confirm.body);
    assert!(!confirm.body.contains("Device connected"));
    let unconfirmed = send(&app, poll()).await;
    assert!(
        !unconfirmed.body.contains("access_token"),
        "{}",
        unconfirmed.body
    );
    let jar = [jar, cookies(&confirm)].concat();
    let approved = send(
        &app,
        Request::post(form_action(&confirm.body))
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .header(COOKIE, jar.join("; "))
            .body(Body::from(answer(&confirm.body, &[("consent", "accept")])))
            .unwrap(),
    )
    .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    assert!(approved.body.contains("Device connected"));

    let tokens = send(&app, poll()).await;
    assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.body);
    assert!(tokens.body.contains("refresh_token"));
}

fn json_request(path: &str, body: &serde_json::Value) -> Request<Body> {
    Request::post(format!("{PROTOCOL}{path}"))
        .header(CONTENT_TYPE, MediaType::Json.as_str())
        .body(Body::from(body.to_string()))
        .unwrap()
}

#[tokio::test]
async fn first_party_apps_sign_in_without_a_browser() {
    let app = server().await;
    let challenge = s256_challenge(VERIFIER);
    let start = |client: &str| {
        json_request(
            "/headless/start",
            &serde_json::json!({
                "client_id": client,
                "response_type": "code",
                "redirect_uri": REDIRECT_URI,
                "scope": "openid",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }),
        )
    };
    let refused = send(&app, start("spa")).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);

    let started = send(&app, start("app")).await;
    assert_eq!(started.status, StatusCode::OK, "{}", started.body);
    let started: serde_json::Value = serde_json::from_str(&started.body).unwrap();
    assert_eq!(started["status"], "challenge");
    assert_eq!(started["challenge"]["type"], "credentials");
    let answer = |shown: &serde_json::Value, password: &str| {
        json_request(
            "/headless/continue",
            &serde_json::json!({
                "session": started["session"],
                "session_token": started["session_token"],
                "step": shown["step"],
                "step_token": shown["step_token"],
                "fields": { "username": "jane", "password": password },
            }),
        )
    };
    let wrong: serde_json::Value =
        serde_json::from_str(&send(&app, answer(&started, "nope")).await.body).unwrap();
    assert_eq!(wrong["message"], "invalidUserMessage");
    let done: serde_json::Value =
        serde_json::from_str(&send(&app, answer(&wrong, PASSWORD)).await.body).unwrap();
    assert_eq!(done["status"], "authorized", "{done}");
    let code = done["code"].as_str().unwrap();

    let token = send(
        &app,
        Request::post(format!("{PROTOCOL}/token"))
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .body(Body::from(encoded(&[
                (param::GRANT_TYPE, GrantType::AuthorizationCode.as_str()),
                (param::CLIENT_ID, "app"),
                (param::CODE, code),
                (param::REDIRECT_URI, REDIRECT_URI),
                (param::CODE_VERIFIER, VERIFIER),
            ])))
            .unwrap(),
    )
    .await;
    assert_eq!(token.status, StatusCode::OK, "{}", token.body);
    assert!(token.body.contains("id_token"));

    let stolen = json_request(
        "/headless/continue",
        &serde_json::json!({
            "session": started["session"],
            "session_token": "guessed",
            "step": started["step"],
            "step_token": started["step_token"],
            "fields": {},
        }),
    );
    let stolen: serde_json::Value = serde_json::from_str(&send(&app, stolen).await.body).unwrap();
    assert_eq!(stolen["status"], "failed");
}

#[tokio::test]
async fn passkey_login_pages_allow_only_the_hashed_webauthn_script() {
    let query = encoded(&[
        (param::CLIENT_ID, "spa"),
        (param::RESPONSE_TYPE, response_type::CODE),
        (param::REDIRECT_URI, REDIRECT_URI),
        (param::CODE_CHALLENGE, &s256_challenge(VERIFIER)),
        (param::CODE_CHALLENGE_METHOD, pkce::S256),
    ]);
    let nonce = |page: &Response| {
        page.body
            .split(NONCE_ATTRIBUTE)
            .nth(1)
            .and_then(|rest| rest.split(ATTRIBUTE_END).next())
            .map(str::to_owned)
    };
    let script_policy = |page: &Response| {
        let allowed = format!("{SCRIPT_SRC_NONCE}{}'", nonce(page).unwrap_or_default());
        page.headers
            .get_all(CONTENT_SECURITY_POLICY)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .any(|value| value.contains(&allowed))
    };
    let login = |app: Router| {
        let query = query.clone();
        async move {
            send(
                &app,
                Request::get(format!("{PROTOCOL}/auth?{query}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
        }
    };
    let passkeys = login(
        server_with(|realm| Realm {
            credentials: CredentialPolicies {
                passkeys_enabled: true,
                ..realm.credentials
            },
            ..realm
        })
        .await,
    )
    .await;
    assert_eq!(passkeys.status, StatusCode::OK);
    let script = theme_asset(asset::WEBAUTHN).path();
    assert!(
        passkeys
            .body
            .replace(ESCAPED_SLASH, SLASH)
            .contains(&format!(r#"<script src="{RESOURCES}/{script}" nonce=""#))
    );
    assert!(
        script_policy(&passkeys),
        "the script carries the nonce the policy allows"
    );
    let plain = login(server().await).await;
    assert!(!plain.body.contains(SCRIPT_TAG), "no script runs");
    assert!(
        !plain.body.contains(NONCE_ATTRIBUTE),
        "nothing inline needs the nonce"
    );
}

const RESOURCES: &str = "/t/acme/realms/main/resources";
const STYLESHEET_LINK: &str = r#"<link rel="stylesheet" href=""#;
const IMMUTABLE: &str = "public, max-age=31536000, immutable";
const STYLE_SELF: &str = "style-src 'self'";

fn theme_asset(name: &str) -> kc_theme::Asset {
    kc_theme::Theme::built_in()
        .unwrap()
        .asset(name)
        .unwrap()
        .clone()
}

#[tokio::test]
async fn login_pages_load_their_stylesheet_from_the_realm_s_resources_by_digest() {
    let app = server().await;
    let query = encoded(&[
        (param::CLIENT_ID, "spa"),
        (param::RESPONSE_TYPE, response_type::CODE),
        (param::REDIRECT_URI, REDIRECT_URI),
        (param::CODE_CHALLENGE, &s256_challenge(VERIFIER)),
        (param::CODE_CHALLENGE_METHOD, pkce::S256),
    ]);
    let page = send(
        &app,
        Request::get(format!("{PROTOCOL}/auth?{query}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(page.status, StatusCode::OK);
    let body = page.body.replace(ESCAPED_SLASH, SLASH);
    let href = body
        .split(STYLESHEET_LINK)
        .nth(1)
        .and_then(|rest| rest.split(ATTRIBUTE_END).next())
        .unwrap()
        .to_owned();
    let stylesheet = theme_asset(asset::STYLESHEET);
    assert_eq!(href, format!("{RESOURCES}/{}", stylesheet.path()));
    assert!(
        page.headers
            .get_all(CONTENT_SECURITY_POLICY)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .any(|value| value.contains(STYLE_SELF))
    );

    let get = |path: String| {
        let app = app.clone();
        async move { send(&app, Request::get(path).body(Body::empty()).unwrap()).await }
    };
    let loaded = get(href).await;
    assert_eq!(loaded.status, StatusCode::OK);
    assert_eq!(
        loaded.headers[CONTENT_TYPE],
        MediaType::Css.as_str(),
        "{:?}",
        loaded.headers
    );
    assert_eq!(loaded.headers[CACHE_CONTROL], IMMUTABLE);
    assert_eq!(loaded.headers[X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(loaded.body.as_bytes(), stylesheet.content());

    let other_release = get(format!(
        "{RESOURCES}/0123456789abcdef/{}",
        asset::STYLESHEET
    ))
    .await;
    assert_eq!(
        other_release.status,
        StatusCode::OK,
        "a page of another release"
    );
    assert_eq!(other_release.headers[CACHE_CONTROL], "no-cache");
    assert_eq!(other_release.body.as_bytes(), stylesheet.content());

    let missing = get(format!("{RESOURCES}/{}/missing.css", stylesheet.digest())).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
}

const TEAL: &str = "#0f766e";
const CENTERED: &str = r#"data-layout="centered""#;
const OTHER_DIGEST: &str = "0123456789abcdef";
const REVALIDATE: &str = "no-cache";

async fn login_page(app: &Router) -> Response {
    let query = encoded(&[
        (param::CLIENT_ID, "spa"),
        (param::RESPONSE_TYPE, response_type::CODE),
        (param::REDIRECT_URI, REDIRECT_URI),
        (param::CODE_CHALLENGE, &s256_challenge(VERIFIER)),
        (param::CODE_CHALLENGE_METHOD, pkce::S256),
    ]);
    send(
        app,
        Request::get(format!("{PROTOCOL}/auth?{query}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await
}

async fn fetched(app: &Router, path: String) -> Response {
    send(app, Request::get(path).body(Body::empty()).unwrap()).await
}

#[tokio::test]
async fn login_pages_follow_the_realm_s_layout_and_load_its_stylesheet() {
    let theme = ThemeSettings {
        layout: Layout::Centered,
        seed: Some(SeedColor::parse(TEAL).unwrap()),
        ..ThemeSettings::default()
    };
    let style = RealmStyle::of(&theme).unwrap();
    let app = server_with(|realm| Realm { theme, ..realm }).await;

    let page = login_page(&app).await;
    assert_eq!(page.status, StatusCode::OK);
    let body = page.body.replace(ESCAPED_SLASH, SLASH);
    assert!(body.contains(CENTERED), "{body}");
    let href = format!("{RESOURCES}/{}", style.path());
    assert!(body.contains(&format!("{STYLESHEET_LINK}{href}")), "{body}");

    let loaded = fetched(&app, href).await;
    assert_eq!(loaded.status, StatusCode::OK);
    assert_eq!(loaded.headers[CONTENT_TYPE], MediaType::Css.as_str());
    assert_eq!(loaded.headers[CACHE_CONTROL], IMMUTABLE);
    assert_eq!(loaded.headers[X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(loaded.body, style.content());

    let outdated = fetched(
        &app,
        format!("{RESOURCES}/{OTHER_DIGEST}/{}", asset::REALM_STYLESHEET),
    )
    .await;
    assert_eq!(outdated.status, StatusCode::OK, "a page of other settings");
    assert_eq!(outdated.headers[CACHE_CONTROL], REVALIDATE);
    assert_eq!(outdated.body, style.content());
}

#[tokio::test]
async fn realms_that_set_no_colour_link_no_stylesheet_and_serve_an_empty_one() {
    let app = server().await;
    let page = login_page(&app).await;
    assert!(
        !page.body.contains(asset::REALM_STYLESHEET),
        "{}",
        page.body
    );

    let stale = fetched(
        &app,
        format!("{RESOURCES}/{OTHER_DIGEST}/{}", asset::REALM_STYLESHEET),
    )
    .await;
    assert_eq!(stale.status, StatusCode::OK);
    assert_eq!(stale.headers[CONTENT_TYPE], MediaType::Css.as_str());
    assert_eq!(stale.headers[CACHE_CONTROL], REVALIDATE);
    assert_eq!(stale.body, "");
}

const LOGO_SVG: &[u8] =
    b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>";
const PANEL_JPEG: &[u8] = b"\xFF\xD8\xFF\xE0\0\x10JFIF";
const SANDBOXED: &str = "sandbox";

/// The server with the realm showing `images`, stored as they are.
async fn showing(images: &[(ImageSlot, ImageType, &[u8])]) -> (Router, Vec<ImageDigest>) {
    let setup = setup_with(|realm| realm).await;
    let tx = setup.store.begin(setup.tenant.context()).await.unwrap();
    let realm = tx
        .realms()
        .get(setup.realm.context())
        .await
        .unwrap()
        .unwrap();
    let stored: Vec<(ImageSlot, ThemeImage)> = images
        .iter()
        .map(|(slot, image_type, content)| {
            let digest = kc_crypto::sha256_hex(content).parse().unwrap();
            let image = ThemeImage::new(
                realm.context(),
                ImageOwner::Realm,
                digest,
                *image_type,
                content.to_vec(),
            );
            (*slot, image)
        })
        .collect();
    for (_, image) in &stored {
        tx.theme_images().put(image.clone()).await.unwrap();
    }
    let theme = stored
        .iter()
        .fold(realm.theme.clone(), |theme, (slot, image)| {
            theme.with_image(*slot, Some(image.digest.clone()))
        });
    let digests = stored.into_iter().map(|(_, image)| image.digest).collect();
    tx.realms().update(Realm { theme, ..realm }).await.unwrap();
    tx.commit().await.unwrap();
    (setup.app, digests)
}

#[tokio::test]
async fn login_pages_show_the_realm_s_logo_and_panel_picture_from_its_resources() {
    let (app, digests) = showing(&[
        (ImageSlot::Logo, ImageType::Svg, LOGO_SVG),
        (ImageSlot::Panel, ImageType::Jpeg, PANEL_JPEG),
    ])
    .await;
    let (logo, panel) = (&digests[0], &digests[1]);

    let page = login_page(&app).await;
    let body = page.body.replace(ESCAPED_SLASH, SLASH);
    let logo_href = format!("{RESOURCES}/{}/logo", logo.as_str());
    assert!(
        body.contains(&format!(r#"<img class="logo" src="{logo_href}""#)),
        "{body}"
    );
    let href = body
        .split(STYLESHEET_LINK)
        .nth(2)
        .and_then(|rest| rest.split(ATTRIBUTE_END).next())
        .unwrap()
        .to_owned();
    let style = fetched(&app, href).await;
    assert!(
        style
            .body
            .contains(&format!(r#"url("../{}/panel")"#, panel.as_str())),
        "{}",
        style.body
    );

    let loaded = fetched(&app, logo_href).await;
    assert_eq!(loaded.status, StatusCode::OK);
    assert_eq!(loaded.headers[CONTENT_TYPE], MediaType::Svg.as_str());
    assert_eq!(loaded.headers[CACHE_CONTROL], IMMUTABLE);
    assert_eq!(loaded.headers[X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert!(
        loaded.headers[CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains(SANDBOXED),
        "no script of an SVG runs"
    );
    assert_eq!(loaded.body.as_bytes(), LOGO_SVG);

    let outdated = fetched(&app, format!("{RESOURCES}/{OTHER_DIGEST}/logo")).await;
    assert_eq!(outdated.status, StatusCode::OK);
    assert_eq!(outdated.headers[CACHE_CONTROL], REVALIDATE);
    assert_eq!(outdated.body.as_bytes(), LOGO_SVG);
    let picture = fetched(&app, format!("{RESOURCES}/{}/panel", panel.as_str())).await;
    assert_eq!(picture.headers[CONTENT_TYPE], MediaType::Jpeg.as_str());
}

#[tokio::test]
async fn realms_without_images_have_none_to_serve() {
    let (app, _) = showing(&[]).await;
    let page = login_page(&app).await;
    assert!(!page.body.contains(r#"class="logo""#));
    for slot in ["logo", "panel"] {
        let missing = fetched(&app, format!("{RESOURCES}/{OTHER_DIGEST}/{slot}")).await;
        assert_eq!(missing.status, StatusCode::NOT_FOUND, "{slot}");
    }
}

const OPERATOR_CSS: &[u8] = b":root { --kc-seed: #0f766e; }";
const OPERATOR_LOGIN: &str =
    "{% extends \"base.html\" %}{% block content %}<p>Operator's login</p>{% endblock %}";

#[tokio::test]
async fn an_operator_theme_directory_replaces_built_in_files() {
    let directory = std::env::temp_dir().join(uuid::Uuid::now_v7().to_string());
    let templates = directory.join(kc_theme::vocabulary::directory::TEMPLATES);
    let statics = directory.join(kc_theme::vocabulary::directory::STATIC);
    tokio::fs::create_dir_all(&templates).await.unwrap();
    tokio::fs::create_dir_all(&statics).await.unwrap();
    tokio::fs::write(templates.join("login.html"), OPERATOR_LOGIN)
        .await
        .unwrap();
    tokio::fs::write(statics.join(asset::STYLESHEET), OPERATOR_CSS)
        .await
        .unwrap();
    let config = kc_server::config::ThemeConfig {
        directory: Some(directory.clone()),
        ..kc_server::config::ThemeConfig::default()
    };
    let theme = std::sync::Arc::new(kc_server::theme::initial(&config).await.unwrap());
    let setup = setup_with(|realm| realm).await;
    let app = app(
        AppState::new(setup.store.clone(), ServerConfig::default()).with_oidc(
            kc_server::OidcServices {
                theme,
                ..kc_server::OidcServices::default()
            },
        ),
    );

    let page = login_page(&app).await;
    assert!(
        page.body.contains("<p>Operator's login</p>"),
        "{}",
        page.body
    );
    let body = page.body.replace(ESCAPED_SLASH, SLASH);
    let href = body
        .split(STYLESHEET_LINK)
        .nth(1)
        .and_then(|rest| rest.split(ATTRIBUTE_END).next())
        .unwrap()
        .to_owned();
    assert_ne!(
        href,
        format!("{RESOURCES}/{}", theme_asset(asset::STYLESHEET).path())
    );
    let loaded = fetched(&app, href).await;
    assert_eq!(loaded.headers[CACHE_CONTROL], IMMUTABLE);
    assert_eq!(loaded.body.as_bytes(), OPERATOR_CSS);
    tokio::fs::remove_dir_all(directory).await.unwrap();
}

const ENGLISH: &str = "en";
const POLISH: &str = "pl";
const POLISH_TITLE: &str = "Zaloguj się na swoje konto";
const ENGLISH_TITLE: &str = "Sign in to your account";
const LOCALE_COOKIE: &str = "KC_LOCALE=";
const ESCAPED_SLASH: &str = "&#x2f;";
const ESCAPED_AMPERSAND: &str = "&amp;";
const HREF: &str = "href=\"";
const ATTRIBUTE_END: char = '"';
const NONCE_ATTRIBUTE: &str = "nonce=\"";
const SCRIPT_SRC_NONCE: &str = "script-src 'nonce-";
const SCRIPT_TAG: &str = "<script";
const SLASH: &str = "/";
const AMPERSAND: &str = "&";
const SPA: &str = "spa";
const OPENID: &str = "openid";
const COOKIE_SEPARATOR: &str = "; ";
/// Where the switcher's link to a locale names it.
const HREFLANG: &str = "hreflang=\"";
/// The switcher's link to the locale the page is shown in.
const CURRENT_ENGLISH: &str = "aria-current=\"true\">English";

fn localized(realm: Realm) -> Realm {
    Realm {
        localization: Some(Localization::new(
            Locale::parse(ENGLISH).unwrap(),
            [Locale::parse(POLISH).unwrap()],
        )),
        ..realm
    }
}

fn login_query(extra: &[(&str, &str)]) -> String {
    let challenge = s256_challenge(VERIFIER);
    encoded(
        &[
            (param::CLIENT_ID, SPA),
            (param::RESPONSE_TYPE, response_type::CODE),
            (param::REDIRECT_URI, REDIRECT_URI),
            (param::SCOPE, OPENID),
            (param::CODE_CHALLENGE, challenge.as_str()),
            (param::CODE_CHALLENGE_METHOD, pkce::S256),
        ]
        .into_iter()
        .chain(extra.iter().copied())
        .collect::<Vec<_>>(),
    )
}

/// The link of the locale switcher to `tag`, as a request path.
fn switch_to(html: &str, tag: &str) -> String {
    let marker = [HREFLANG, tag].concat();
    let before = &html[..html.find(&marker).expect("a link to the locale")];
    let href = &before[before.rfind(HREF).unwrap() + HREF.len()..];
    let url = href[..href.find(ATTRIBUTE_END).unwrap()]
        .replace(ESCAPED_SLASH, SLASH)
        .replace(ESCAPED_AMPERSAND, AMPERSAND);
    let url = Url::parse(&url).unwrap();
    url[url::Position::BeforePath..].to_owned()
}

#[tokio::test]
async fn users_pick_the_locale_of_the_login_pages() {
    let app = server_with(localized).await;
    let picked = send(
        &app,
        Request::get(format!(
            "{PROTOCOL}/auth?{}",
            login_query(&[(param::LOCALE, POLISH)])
        ))
        .body(Body::empty())
        .unwrap(),
    )
    .await;
    assert_eq!(picked.status, StatusCode::OK);
    assert!(picked.body.contains(POLISH_TITLE), "{}", picked.body);
    let jar = cookies(&picked);
    assert!(jar.iter().any(|cookie| cookie.starts_with(LOCALE_COOKIE)));

    let english = send(
        &app,
        Request::get(switch_to(&picked.body, ENGLISH))
            .header(COOKIE, jar.join(COOKIE_SEPARATOR))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(english.status, StatusCode::OK, "{}", english.body);
    assert!(english.body.contains(ENGLISH_TITLE), "{}", english.body);
    assert!(english.body.contains(CURRENT_ENGLISH));

    let asked = send(
        &app,
        Request::get(format!(
            "{PROTOCOL}/auth?{}",
            login_query(&[(param::UI_LOCALES, POLISH)])
        ))
        .body(Body::empty())
        .unwrap(),
    )
    .await;
    assert!(
        asked.body.contains(POLISH_TITLE),
        "the client asked for Polish"
    );
    assert!(
        !cookies(&asked)
            .iter()
            .any(|cookie| cookie.starts_with(LOCALE_COOKIE)),
        "only picked locales are remembered"
    );

    let unlocalized = server().await;
    let ignored = send(
        &unlocalized,
        Request::get(format!(
            "{PROTOCOL}/auth?{}",
            login_query(&[(param::LOCALE, POLISH)])
        ))
        .body(Body::empty())
        .unwrap(),
    )
    .await;
    assert!(ignored.body.contains(ENGLISH_TITLE));
    assert!(
        !ignored.body.contains(HREFLANG),
        "no switcher without localization"
    );
}

fn storing_events(realm: Realm) -> Realm {
    Realm {
        events: EventSettings {
            login_events: Some(LoginEventStorage::default()),
            ..realm.events.clone()
        },
        ..realm
    }
}

#[tokio::test]
async fn pushed_requests_are_recorded() {
    let setup = setup_with(storing_events).await;
    let challenge = s256_challenge(VERIFIER);
    let pushed = send(
        &setup.app,
        Request::post(format!("{PROTOCOL}/ext/par/request"))
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .body(Body::from(encoded(&[
                (param::CLIENT_ID, SPA),
                (param::RESPONSE_TYPE, response_type::CODE),
                (param::REDIRECT_URI, REDIRECT_URI),
                (param::CODE_CHALLENGE, &challenge),
                (param::CODE_CHALLENGE_METHOD, pkce::S256),
            ])))
            .unwrap(),
    )
    .await;
    assert_eq!(pushed.status, StatusCode::CREATED, "{}", pushed.body);
    let tx = setup.store.begin(setup.tenant.context()).await.unwrap();
    let events = tx
        .events()
        .login_events(
            setup.realm.context(),
            &LoginEventQuery::default(),
            kc_storage::Page::ALL,
        )
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    assert!(events.iter().any(|event| {
        event.kind == EventKind::PushedAuthorizationRequest
            && event.client_id == Some(ClientIdentifier::parse(SPA).unwrap())
    }));
}

const ISSUER: &str = "http://localhost:8080/t/acme/realms/main";
const SIGNER: &str = "signer";
const SIGNED_STATE: &str = "signed-state";
const REQUEST_OBJECT_LIFETIME_SECONDS: i64 = 300;

#[tokio::test]
async fn authorization_requests_come_as_signed_request_objects() {
    let setup = setup_with(|realm| realm).await;
    let now = Timestamp::now();
    let stored = kc_crypto::generate_key(
        kc_model::RealmKeyId::generate(),
        setup.realm.context(),
        kc_model::KeyAlgorithm::Es256,
        now,
    )
    .unwrap();
    let key = kc_crypto::SigningKey::load(&stored).unwrap();
    let keys = kc_crypto::JwkSet {
        keys: vec![key.public_jwk().unwrap()],
    };
    let client = Client::new(
        ClientId::generate(),
        setup.realm.context(),
        SIGNER.parse().unwrap(),
    )
    .with_oidc(OidcSettings {
        grant_types: [GrantType::AuthorizationCode].into(),
        redirect_uris: BTreeSet::from([Url::parse(REDIRECT_URI).unwrap()]),
        request_objects: kc_model::RequestObjects {
            requirement: kc_model::RequestObjectRequirement::Required,
            ..kc_model::RequestObjects::default()
        },
        ..OidcSettings::default()
    })
    .with_authentication(kc_model::ClientAuthentication::PrivateKeyJwt(
        kc_model::JwksSource::Inline(serde_json::to_string(&keys).unwrap()),
    ));
    let tx = setup.store.begin(setup.tenant.context()).await.unwrap();
    tx.clients().create(client).await.unwrap();
    tx.commit().await.unwrap();

    let challenge = s256_challenge(VERIFIER);
    let claims = serde_json::json!({
        "iss": SIGNER,
        "aud": ISSUER,
        "client_id": SIGNER,
        "exp": now.unix_seconds() + REQUEST_OBJECT_LIFETIME_SECONDS,
        "response_type": response_type::CODE,
        "redirect_uri": REDIRECT_URI,
        "state": SIGNED_STATE,
        "code_challenge": challenge,
        "code_challenge_method": pkce::S256,
    });
    let object = kc_crypto::sign(
        &kc_crypto::JwsHeader::for_key(&key),
        claims.to_string().as_bytes(),
        &key,
    )
    .unwrap();
    let authorize = |pairs: &[(&str, &str)]| {
        Request::get(format!("{PROTOCOL}/auth?{}", encoded(pairs)))
            .body(Body::empty())
            .unwrap()
    };
    let signed = send(
        &setup.app,
        authorize(&[(param::CLIENT_ID, SIGNER), (param::REQUEST, &object)]),
    )
    .await;
    assert_eq!(signed.status, StatusCode::OK, "{}", signed.body);

    let plain = send(
        &setup.app,
        authorize(&[
            (param::CLIENT_ID, SIGNER),
            (param::RESPONSE_TYPE, response_type::CODE),
            (param::REDIRECT_URI, REDIRECT_URI),
            (param::CODE_CHALLENGE, &challenge),
            (param::CODE_CHALLENGE_METHOD, pkce::S256),
        ]),
    )
    .await;
    assert_eq!(plain.status, StatusCode::BAD_REQUEST);
}

const LOGIN_REQUIRED: &str = "login_required";
const QUERY_JWT: &str = "query.jwt";
const NO_PROMPT: &str = "none";
const RESPONSE: &str = "response";
const ERROR: &str = "error";
const AUDIENCE: &str = "aud";

#[tokio::test]
async fn jwt_response_modes_sign_the_authorization_response() {
    let app = server().await;
    let challenge = s256_challenge(VERIFIER);
    let query = encoded(&[
        (param::CLIENT_ID, SPA),
        (param::RESPONSE_TYPE, response_type::CODE),
        (param::REDIRECT_URI, REDIRECT_URI),
        (param::CODE_CHALLENGE, &challenge),
        (param::CODE_CHALLENGE_METHOD, pkce::S256),
        (param::PROMPT, NO_PROMPT),
        (param::RESPONSE_MODE, QUERY_JWT),
    ]);
    let refused = send(
        &app,
        Request::get(format!("{PROTOCOL}/auth?{query}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    let location = Url::parse(refused.headers[LOCATION].to_str().unwrap()).unwrap();
    let pairs: Vec<(String, String)> = location.query_pairs().into_owned().collect();
    assert!(pairs.iter().all(|(name, _)| name != ERROR), "{location}");
    let response = pairs
        .iter()
        .find(|(name, _)| name == RESPONSE)
        .map(|(_, value)| value.clone())
        .unwrap();
    let jws = kc_crypto::UnverifiedJws::parse(&response).unwrap();
    let claims: serde_json::Value = serde_json::from_slice(jws.untrusted_payload()).unwrap();
    assert_eq!(claims[ERROR], LOGIN_REQUIRED);
    assert_eq!(claims[AUDIENCE], SPA);
}
