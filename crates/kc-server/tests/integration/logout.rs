use crate::common::complete_profile;
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_ORIGIN, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, LOCATION,
    ORIGIN as ORIGIN_HEADER, SET_COOKIE,
};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::post;
use http_body_util::BodyExt;
use kc_core::{default_keys, provision_tenant};
use kc_crypto::{PasswordHashing, UnverifiedJws, s256_challenge};
use kc_media::MediaType;
use kc_model::{
    BackchannelLogout, Client, ClientId, Credential, CredentialData, CredentialId, GrantType,
    OidcSettings, RealmId, Tenant, TenantId, Timestamp, User, UserId,
};
use kc_oidc::vocabulary::{logout_event, param, pkce, response_type, token_type};
use kc_server::config::{BackchannelLogoutConfig, CacheConfig, StorageConfig};
use kc_server::{AppState, OidcServices, ServerConfig, app, open_store};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tower::ServiceExt;
use url::Url;

/// Fetch metadata: what the browser loads the answer into.
const SEC_FETCH_DEST: &str = "sec-fetch-dest";
const PROTOCOL: &str = "/t/acme/realms/main/protocol/openid-connect";
const CONFIRM: &str = "/t/acme/realms/main/login-actions/logout";
const ISSUER: &str = "http://localhost:8080/t/acme/realms/main";
const ORIGIN: &str = "http://localhost:8080";
const REDIRECT_URI: &str = "https://app.example/cb";
const SCRIPT_SRC_NONCE: &str = "script-src 'nonce-";
const LOGGED_OUT: &str = "https://app.example/logged-out";
const FRONTCHANNEL_URL: &str = "https://web.example/frontchannel-logout";
const STATE: &str = "af0ifjsldkj";
const PASSWORD: &str = "correct horse battery staple";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const ACTION_ATTRIBUTE: &str = "action=\"";
const TOKEN_VALUE: &str = "name=\"form_token\" value=\"";
const FORM_TOKEN: &str = "form_token";
const ATTRIBUTE_END: char = '"';
const ESCAPED_SLASH: &str = "&#x2f;";
const SLASH: &str = "/";
const CONFIRMATION_MARKER: &str = r#"name="confirmation" value=""#;
const CLEARED_IDENTITY: &str = "KC_IDENTITY=;";
const EXPIRED: &str = "Max-Age=0";
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(10);
const APP_ORIGIN: &str = "https://app.example";

/// A realm with the user `jane` and the client `spa`, whose logout settings `logout` adds.
async fn server(logout: OidcSettings, config: ServerConfig) -> Router {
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
            grant_types: [GrantType::AuthorizationCode, GrantType::RefreshToken].into(),
            redirect_uris: BTreeSet::from([Url::parse(REDIRECT_URI).unwrap()]),
            post_logout_redirect_uris: BTreeSet::from([Url::parse(LOGGED_OUT).unwrap()]),
            ..logout
        }),
        |client, (id, binding)| client.with_scope(*id, *binding),
    );
    tx.clients().create(client).await.unwrap();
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
    let oidc = OidcServices::for_config(&config).unwrap();
    app(AppState::new(store, config).with_oidc(oidc))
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

fn header_values<'a>(response: &'a Response, name: &str) -> Vec<&'a str> {
    response
        .headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect()
}

/// `name=value` pairs of the response's cookies, for the next request's `Cookie` header.
fn cookies(response: &Response) -> Vec<String> {
    header_values(response, SET_COOKIE.as_str())
        .into_iter()
        .filter_map(|value| value.split(';').next())
        .map(str::to_owned)
        .collect()
}

fn clears_identity(response: &Response) -> bool {
    header_values(response, SET_COOKIE.as_str())
        .iter()
        .any(|cookie| cookie.starts_with(CLEARED_IDENTITY) && cookie.contains(EXPIRED))
}

fn encoded(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

/// Undoes the escaping minijinja applies inside attribute values.
fn unescaped(html: &str) -> String {
    html.replace("&#x2f;", "/").replace("&amp;", "&")
}

/// The JSON payload of a JWT, unverified.
fn payload(token: &str) -> Value {
    serde_json::from_slice(UnverifiedJws::parse(token).unwrap().untrusted_payload()).unwrap()
}

/// A browser signed in to `spa`, and the client's tokens.
struct SignedIn {
    cookies: String,
    id_token: String,
    refresh_token: String,
}

impl SignedIn {
    fn sid(&self) -> String {
        payload(&self.id_token)["sid"].as_str().unwrap().to_owned()
    }
}

async fn sign_in(app: &Router) -> SignedIn {
    let challenge = s256_challenge(VERIFIER);
    let query = encoded(&[
        (param::CLIENT_ID, "spa"),
        (param::RESPONSE_TYPE, response_type::CODE),
        (param::REDIRECT_URI, REDIRECT_URI),
        (param::SCOPE, "openid"),
        (param::CODE_CHALLENGE, &challenge),
        (param::CODE_CHALLENGE_METHOD, pkce::S256),
    ]);
    let page = send(
        app,
        Request::get(format!("{PROTOCOL}/auth?{query}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    let answered = send(
        app,
        Request::post(form_action(&page.body))
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .header(COOKIE, cookies(&page).join("; "))
            .body(Body::from(answer(
                &page.body,
                &[("username", "jane"), ("password", PASSWORD)],
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(answered.status, StatusCode::SEE_OTHER, "{}", answered.body);
    let code = Url::parse(answered.headers[LOCATION].to_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(name, _)| name == param::CODE)
        .map(|(_, value)| value.into_owned())
        .unwrap();
    let tokens = send(
        app,
        Request::post(format!("{PROTOCOL}/token"))
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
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
    assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.body);
    let tokens: Value = serde_json::from_str(&tokens.body).unwrap();
    SignedIn {
        cookies: cookies(&page)
            .into_iter()
            .chain(cookies(&answered))
            .collect::<Vec<_>>()
            .join("; "),
        id_token: tokens["id_token"].as_str().unwrap().to_owned(),
        refresh_token: tokens["refresh_token"].as_str().unwrap().to_owned(),
    }
}

async fn log_out(app: &Router, browser: &SignedIn, params: &[(&str, &str)]) -> Response {
    send(
        app,
        Request::get(format!("{PROTOCOL}/logout?{}", encoded(params)))
            .header(COOKIE, &browser.cookies)
            .body(Body::empty())
            .unwrap(),
    )
    .await
}

async fn refresh(app: &Router, browser: &SignedIn) -> StatusCode {
    send(
        app,
        Request::post(format!("{PROTOCOL}/token"))
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .body(Body::from(encoded(&[
                (param::GRANT_TYPE, GrantType::RefreshToken.as_str()),
                (param::CLIENT_ID, "spa"),
                (param::REFRESH_TOKEN, &browser.refresh_token),
            ])))
            .unwrap(),
    )
    .await
    .status
}

/// The value following `marker` in `html`, up to the closing quote.
fn value_after<'a>(html: &'a str, marker: &str) -> Option<&'a str> {
    html.split(marker)
        .nth(1)
        .and_then(|rest| rest.split(ATTRIBUTE_END).next())
}

/// The path the page's first form posts to.
fn form_action(html: &str) -> String {
    let action = value_after(html, ACTION_ATTRIBUTE).expect("the page has a form");
    Url::parse(&action.replace(ESCAPED_SLASH, SLASH))
        .unwrap()
        .path()
        .to_owned()
}

/// `pairs` and the page's form token, as a form body.
fn answer(html: &str, pairs: &[(&str, &str)]) -> String {
    let token = value_after(html, TOKEN_VALUE).expect("the form carries the page's token");
    encoded(&[pairs, &[(FORM_TOKEN, token)]].concat())
}

#[tokio::test]
async fn hinted_logout_redirects_with_state_and_clears_the_cookie() {
    let app = server(OidcSettings::default(), ServerConfig::default()).await;
    let browser = sign_in(&app).await;
    assert_eq!(refresh(&app, &browser).await, StatusCode::OK);

    let response = log_out(
        &app,
        &browser,
        &[
            (param::ID_TOKEN_HINT, &browser.id_token),
            (param::POST_LOGOUT_REDIRECT_URI, LOGGED_OUT),
            (param::STATE, STATE),
        ],
    )
    .await;

    assert_eq!(response.status, StatusCode::SEE_OTHER, "{}", response.body);
    assert_eq!(
        response.headers[LOCATION],
        format!("{LOGGED_OUT}?state={STATE}")
    );
    assert!(clears_identity(&response));
    assert_eq!(refresh(&app, &browser).await, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn an_id_token_hint_without_the_sessions_cookie_ends_nothing() {
    let app = server(OidcSettings::default(), ServerConfig::default()).await;
    let browser = sign_in(&app).await;
    let query = encoded(&[
        (param::ID_TOKEN_HINT, &browser.id_token),
        (param::POST_LOGOUT_REDIRECT_URI, LOGGED_OUT),
    ]);

    let elsewhere = send(
        &app,
        Request::get(format!("{PROTOCOL}/logout?{query}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;

    assert_eq!(elsewhere.status, StatusCode::OK, "{}", elsewhere.body);
    assert_eq!(
        refresh(&app, &browser).await,
        StatusCode::OK,
        "whoever holds an ID token does not end its session"
    );
}

#[tokio::test]
async fn hinted_logouts_loaded_into_a_page_ask_for_confirmation() {
    let app = server(OidcSettings::default(), ServerConfig::default()).await;
    let browser = sign_in(&app).await;
    let query = encoded(&[
        (param::ID_TOKEN_HINT, &browser.id_token),
        (param::POST_LOGOUT_REDIRECT_URI, LOGGED_OUT),
    ]);

    let embedded = send(
        &app,
        Request::get(format!("{PROTOCOL}/logout?{query}"))
            .header(COOKIE, &browser.cookies)
            .header(SEC_FETCH_DEST, "image")
            .body(Body::empty())
            .unwrap(),
    )
    .await;

    assert_eq!(embedded.status, StatusCode::OK, "{}", embedded.body);
    assert!(
        unescaped(&embedded.body).contains(&format!(r#"action="{ISSUER}/login-actions/logout""#))
    );
    assert!(!clears_identity(&embedded));
    assert_eq!(refresh(&app, &browser).await, StatusCode::OK);

    let navigated = send(
        &app,
        Request::get(format!("{PROTOCOL}/logout?{query}"))
            .header(COOKIE, &browser.cookies)
            .header(SEC_FETCH_DEST, "document")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        navigated.status,
        StatusCode::SEE_OTHER,
        "{}",
        navigated.body
    );
    assert_eq!(refresh(&app, &browser).await, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn logout_without_a_hint_asks_for_confirmation() {
    let app = server(OidcSettings::default(), ServerConfig::default()).await;
    let browser = sign_in(&app).await;

    let asked = log_out(
        &app,
        &browser,
        &[
            (param::CLIENT_ID, "spa"),
            (param::POST_LOGOUT_REDIRECT_URI, LOGGED_OUT),
        ],
    )
    .await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
    let page = unescaped(&asked.body);
    assert!(page.contains(&format!(r#"action="{ISSUER}/login-actions/logout""#)));
    assert!(!clears_identity(&asked));
    let confirmation = page
        .split(CONFIRMATION_MARKER)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("the page has a confirmation form");
    let confirm = |origin: &str| {
        Request::post(CONFIRM)
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .header("origin", origin)
            .header(COOKIE, &browser.cookies)
            .body(Body::from(encoded(&[("confirmation", confirmation)])))
            .unwrap()
    };

    let forged = send(&app, confirm("https://evil.example")).await;
    assert_eq!(forged.status, StatusCode::BAD_REQUEST);
    assert_eq!(refresh(&app, &browser).await, StatusCode::OK);

    let confirmed = send(&app, confirm(ORIGIN)).await;
    assert_eq!(
        confirmed.status,
        StatusCode::SEE_OTHER,
        "{}",
        confirmed.body
    );
    assert_eq!(confirmed.headers[LOCATION], LOGGED_OUT);
    assert!(clears_identity(&confirmed));
    assert_eq!(refresh(&app, &browser).await, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn invalid_logout_requests_show_an_error_page() {
    let app = server(OidcSettings::default(), ServerConfig::default()).await;
    let browser = sign_in(&app).await;
    let response = log_out(
        &app,
        &browser,
        &[
            (param::CLIENT_ID, "spa"),
            (param::POST_LOGOUT_REDIRECT_URI, "https://evil.example/"),
        ],
    )
    .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert!(!response.headers.contains_key(LOCATION));
    assert_eq!(refresh(&app, &browser).await, StatusCode::OK);
}

#[tokio::test]
async fn frontchannel_clients_are_loaded_in_iframes_before_the_redirect() {
    let app = server(
        OidcSettings {
            frontchannel_logout_url: Some(Url::parse(FRONTCHANNEL_URL).unwrap()),
            ..OidcSettings::default()
        },
        ServerConfig::default(),
    )
    .await;
    let browser = sign_in(&app).await;

    let response = log_out(
        &app,
        &browser,
        &[
            (param::ID_TOKEN_HINT, &browser.id_token),
            (param::POST_LOGOUT_REDIRECT_URI, LOGGED_OUT),
            (param::STATE, STATE),
        ],
    )
    .await;

    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    assert!(clears_identity(&response));
    let page = unescaped(&response.body);
    let iframe =
        Url::parse_with_params(FRONTCHANNEL_URL, [("iss", ISSUER), ("sid", &browser.sid())])
            .unwrap();
    assert!(page.contains(&format!(r#"<iframe src="{iframe}""#)));
    assert!(page.contains(&format!(r#"href="{LOGGED_OUT}?state={STATE}""#)));
    let policies = header_values(&response, CONTENT_SECURITY_POLICY.as_str());
    assert!(
        policies
            .iter()
            .any(|policy| policy.contains("frame-src 'self' https://web.example")),
        "{policies:?}"
    );
    assert!(
        policies
            .iter()
            .any(|policy| policy.contains(SCRIPT_SRC_NONCE))
    );
}

/// Passes on the bodies of the logout requests it receives.
async fn backchannel_client() -> (Url, mpsc::UnboundedReceiver<String>) {
    async fn receive(State(bodies): State<mpsc::UnboundedSender<String>>, body: String) {
        bodies.send(body).unwrap();
    }
    let (bodies, received) = mpsc::unbounded_channel();
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let router = Router::new()
        .route("/backchannel-logout", post(receive))
        .with_state(bodies);
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let url = Url::parse(&format!("http://{address}/backchannel-logout")).unwrap();
    (url, received)
}

#[tokio::test]
async fn backchannel_clients_receive_a_logout_token() {
    let (url, mut received) = backchannel_client().await;
    let config = ServerConfig {
        outbound: crate::common::loopback(),
        backchannel_logout: Some(BackchannelLogoutConfig {
            allow_http: true,
            ..BackchannelLogoutConfig::default()
        }),
        ..ServerConfig::default()
    };
    let app = server(
        OidcSettings {
            backchannel_logout: Some(BackchannelLogout {
                url,
                session_required: true,
                revoke_offline_sessions: false,
            }),
            ..OidcSettings::default()
        },
        config,
    )
    .await;
    let browser = sign_in(&app).await;

    let response = log_out(&app, &browser, &[(param::ID_TOKEN_HINT, &browser.id_token)]).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.body);

    let body = tokio::time::timeout(DELIVERY_TIMEOUT, received.recv())
        .await
        .expect("the client is told in time")
        .unwrap();
    let token = url::form_urlencoded::parse(body.as_bytes())
        .find(|(name, _)| name == param::LOGOUT_TOKEN)
        .map(|(_, value)| value.into_owned())
        .expect("the body carries a logout token");
    let jws = UnverifiedJws::parse(&token).unwrap();
    assert_eq!(jws.header().typ.as_deref(), Some(token_type::LOGOUT));
    let claims = payload(&token);
    assert_eq!(claims["iss"], ISSUER);
    assert_eq!(claims["aud"], "spa");
    assert_eq!(claims["sid"], browser.sid());
    assert!(claims["events"][logout_event::BACKCHANNEL_LOGOUT].is_object());
    assert!(claims.get("nonce").is_none());
}

/// Logs out with `refresh_token` as the client `spa`, from the client's origin.
async fn log_out_with(app: &Router, refresh_token: &str) -> Response {
    send(
        app,
        Request::post(format!("{PROTOCOL}/logout"))
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .header(ORIGIN_HEADER, APP_ORIGIN)
            .body(Body::from(encoded(&[
                (param::CLIENT_ID, "spa"),
                (param::REFRESH_TOKEN, refresh_token),
            ])))
            .unwrap(),
    )
    .await
}

#[tokio::test]
async fn refresh_tokens_log_their_session_out() {
    let (url, mut received) = backchannel_client().await;
    let config = ServerConfig {
        outbound: crate::common::loopback(),
        backchannel_logout: Some(BackchannelLogoutConfig {
            allow_http: true,
            ..BackchannelLogoutConfig::default()
        }),
        ..ServerConfig::default()
    };
    let app = server(
        OidcSettings {
            backchannel_logout: Some(BackchannelLogout {
                url,
                session_required: true,
                revoke_offline_sessions: false,
            }),
            ..OidcSettings::default()
        },
        config,
    )
    .await;
    let browser = sign_in(&app).await;

    let invalid = log_out_with(&app, &browser.id_token).await;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST, "{}", invalid.body);
    assert_eq!(
        serde_json::from_str::<Value>(&invalid.body).unwrap()["error"],
        "invalid_grant"
    );

    let response = log_out_with(&app, &browser.refresh_token).await;
    assert_eq!(response.status, StatusCode::NO_CONTENT, "{}", response.body);
    assert_eq!(
        header_values(&response, ACCESS_CONTROL_ALLOW_ORIGIN.as_str()),
        [APP_ORIGIN]
    );
    let body = tokio::time::timeout(DELIVERY_TIMEOUT, received.recv())
        .await
        .expect("the client is told in time")
        .unwrap();
    assert!(body.starts_with(param::LOGOUT_TOKEN));
    assert_eq!(refresh(&app, &browser).await, StatusCode::BAD_REQUEST);

    let again = log_out_with(&app, &browser.refresh_token).await;
    assert_eq!(again.status, StatusCode::NO_CONTENT, "{}", again.body);
}
