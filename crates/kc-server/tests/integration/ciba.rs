//! Client-initiated backchannel authentication over HTTP, with a recording authentication
//! channel in place of the user's device.

use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use chrono::Utc;
use http_body_util::BodyExt;
use kc_core::{default_keys, provision_tenant};
use kc_crypto::hash_secret;
use kc_media::MediaType;
use kc_model::realm::{CibaDeliveryMode, EventSettings, LoginEventStorage};
use kc_model::{
    Client, ClientAuthentication, ClientCiba, ClientId, ClientIdentifier, ClientSecret, EventKind,
    GrantType, LoginEvent, OidcSettings, Realm, RealmId, StoredSecret, Tenant, TenantId, User,
    UserId,
};
use kc_oidc::OAuthErrorKind;
use kc_oidc::grant::ciba::{
    AuthenticationChannel, BindingMessage, ChannelDelivery, ChannelRequest, ClientNotifier,
    NoAuthenticationChannel, Ping,
};
use kc_oidc::logout::BackchannelOutcome;
use kc_oidc::vocabulary::{ciba, metadata, param, scheme, separator};
use kc_server::config::{CacheConfig, StorageConfig};
use kc_server::{AppState, OidcServices, ServerConfig, app, open_store};
use kc_storage::{LoginEventQuery, Page, Store};
use serde_json::{Value, json};
use tokio::sync::{Mutex, mpsc};
use tower::ServiceExt;

const PUBLIC_URL: &str = "http://localhost:8080";
const REALM_PATH: &str = "/t/acme/realms/main";
const OIDC: &str = "/protocol/openid-connect";
const DISCOVERY: &str = "/.well-known/openid-configuration";
const BACKCHANNEL: &str = "/ext/ciba/auth";
const CALLBACK: &str = "/ext/ciba/auth/callback";
const TOKEN: &str = "/token";
const NO_STORE: &str = "no-store";
const TENANT: &str = "acme";
const REALM: &str = "main";
const BANK: &str = "bank";
const SECRET: &str = "bank-secret";
const JANE: &str = "jane";
const JANE_EMAIL: &str = "jane@example.com";
const NOBODY: &str = "nobody";
const OPENID: &str = "openid";
const MESSAGE: &str = "W4SCT";
const NOT_A_MESSAGE: &str = "<script>";
const USER_CODE: &str = "1234";

/// Members of the responses.
mod member {
    pub(super) const ERROR: &str = "error";
    pub(super) const EXPIRES_IN: &str = "expires_in";
    pub(super) const INTERVAL: &str = "interval";
    pub(super) const ACCESS_TOKEN: &str = "access_token";
    pub(super) const REFRESH_TOKEN: &str = "refresh_token";
    pub(super) const ID_TOKEN: &str = "id_token";
    pub(super) const GRANT_TYPES: &str = "grant_types_supported";
    pub(super) const ENDPOINT: &str = "backchannel_authentication_endpoint";
    pub(super) const DELIVERY_MODES: &str = "backchannel_token_delivery_modes_supported";
    pub(super) const USER_CODE: &str = "backchannel_user_code_parameter_supported";
}

const NOTIFICATION_ENDPOINT: &str = "https://bank.example/ciba/notify";
const NOTIFICATION_TOKEN: &str = "8d67dc78-7faa-4d41-aabd-67707b374255";

/// Stands in for the clients' notification endpoints: takes every ping.
struct RecordingNotifier {
    pings: mpsc::UnboundedSender<Ping>,
}

#[async_trait]
impl ClientNotifier for RecordingNotifier {
    async fn ping(&self, ping: &Ping) -> BackchannelOutcome {
        self.pings.send(ping.clone()).unwrap();
        BackchannelOutcome::Delivered
    }
}

/// Stands in for the user's authentication device: passes on every request and answers with
/// `delivery`.
struct RecordingChannel {
    delivery: ChannelDelivery,
    requests: mpsc::UnboundedSender<ChannelRequest>,
}

#[async_trait]
impl AuthenticationChannel for RecordingChannel {
    async fn request_authentication(&self, request: &ChannelRequest) -> ChannelDelivery {
        self.requests.send(request.clone()).unwrap();
        self.delivery
    }
}

struct Setup {
    app: Router,
    store: Arc<dyn Store>,
    tenant: Tenant,
    realm: Realm,
    requests: Mutex<mpsc::UnboundedReceiver<ChannelRequest>>,
    pings: Mutex<mpsc::UnboundedReceiver<Ping>>,
}

/// A realm storing login events with the bank, a confidential client with the CIBA grant, and
/// the user jane; the channel delivers every request.
async fn setup() -> Setup {
    setup_with(|requests| {
        Arc::new(RecordingChannel {
            delivery: ChannelDelivery::Delivered,
            requests,
        })
    })
    .await
}

async fn setup_with(
    channel: impl FnOnce(mpsc::UnboundedSender<ChannelRequest>) -> Arc<dyn AuthenticationChannel>,
) -> Setup {
    let store = open_store(&StorageConfig::Memory, Some(CacheConfig::default()))
        .await
        .unwrap();
    let now = Utc::now();
    let tenant = Tenant::new(TenantId::generate(), TENANT.parse().unwrap(), now);
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), now)
        .await
        .unwrap();
    let (tenant, realm) = provision_tenant(
        store.as_ref(),
        tenant,
        realm_id,
        REALM.parse().unwrap(),
        keys,
    )
    .await
    .unwrap();
    let tx = store.begin(tenant.context()).await.unwrap();
    let realm = tx
        .realms()
        .update(Realm {
            events: EventSettings {
                login_events: Some(LoginEventStorage::default()),
                ..realm.events.clone()
            },
            ..realm
        })
        .await
        .unwrap();
    let bank = realm.defaults.client_scopes.iter().fold(
        Client::new(ClientId::generate(), realm.context(), BANK.parse().unwrap())
            .with_oidc(OidcSettings {
                grant_types: [GrantType::Ciba, GrantType::RefreshToken].into(),
                ..OidcSettings::default()
            })
            .with_authentication(ClientAuthentication::ClientSecret(ClientSecret::new(
                StoredSecret {
                    hash: hash_secret(SECRET),
                    expires_at: None,
                },
            ))),
        |client, (id, binding)| client.with_scope(*id, *binding),
    );
    tx.clients().create(bank).await.unwrap();
    tx.users()
        .create(
            User::new(
                UserId::generate(),
                realm.context(),
                JANE.parse().unwrap(),
                now,
            )
            .with_email(JANE_EMAIL.parse().unwrap(), true),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let (sender, requests) = mpsc::unbounded_channel();
    let (notifications, pings) = mpsc::unbounded_channel();
    let oidc = OidcServices {
        channel: channel(sender),
        client_notifier: Arc::new(RecordingNotifier {
            pings: notifications,
        }),
        ..OidcServices::default()
    };
    Setup {
        app: app(AppState::new(store.clone(), ServerConfig::default()).with_oidc(oidc)),
        store,
        tenant,
        realm,
        requests: Mutex::new(requests),
        pings: Mutex::new(pings),
    }
}

struct Response {
    status: StatusCode,
    no_store: bool,
    body: Value,
}

impl Response {
    fn error(&self) -> &str {
        self.body[member::ERROR].as_str().unwrap_or_default()
    }

    fn auth_req_id(&self) -> String {
        self.body[param::AUTH_REQ_ID].as_str().unwrap().to_owned()
    }
}

impl Setup {
    async fn send(&self, request: Request<Body>) -> Response {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let no_store = response
            .headers()
            .get(CACHE_CONTROL)
            .is_some_and(|value| value == NO_STORE);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        Response {
            status,
            no_store,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        }
    }

    /// A form post to the protocol endpoint `path`, authenticated as the bank.
    async fn post(&self, path: &str, params: &[(&str, &str)]) -> Response {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([(param::CLIENT_ID, BANK), (param::CLIENT_SECRET, SECRET)])
            .extend_pairs(params)
            .finish();
        self.send(
            Request::post([REALM_PATH, OIDC, path].concat())
                .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
                .body(Body::from(body))
                .unwrap(),
        )
        .await
    }

    /// Asks for the approval of the user `login_hint` names, with the parameters `extra`.
    async fn ask(&self, login_hint: &str, extra: &[(&str, &str)]) -> Response {
        let params = [(param::SCOPE, OPENID), (param::LOGIN_HINT, login_hint)];
        self.post(BACKCHANNEL, &[params.as_slice(), extra].concat())
            .await
    }

    async fn poll(&self, auth_req_id: &str) -> Response {
        self.post(
            TOKEN,
            &[
                (param::GRANT_TYPE, GrantType::Ciba.as_str()),
                (param::AUTH_REQ_ID, auth_req_id),
            ],
        )
        .await
    }

    /// The authentication device's answer, authenticated by `token` when given.
    async fn call_back(&self, token: Option<&str>, body: &Value) -> Response {
        let request = Request::post([REALM_PATH, OIDC, CALLBACK].concat())
            .header(CONTENT_TYPE, MediaType::Json.as_str());
        let request = match token {
            Some(token) => request.header(
                AUTHORIZATION,
                [scheme::BEARER, &separator::SCHEME.to_string(), token].concat(),
            ),
            None => request,
        };
        self.send(request.body(Body::from(body.to_string())).unwrap())
            .await
    }

    async fn recorded(&self) -> ChannelRequest {
        self.requests.lock().await.recv().await.unwrap()
    }

    /// Switches the bank to the ping mode.
    async fn ping_mode(&self) {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let bank = tx
            .clients()
            .get_by_client_id(self.realm.context(), &BANK.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        let settings = OidcSettings {
            ciba: ClientCiba {
                delivery_mode: Some(CibaDeliveryMode::Ping),
                notification_endpoint: Some(NOTIFICATION_ENDPOINT.parse().unwrap()),
            },
            ..bank.oidc().unwrap().clone()
        };
        tx.clients().update(bank.with_oidc(settings)).await.unwrap();
        tx.commit().await.unwrap();
    }

    async fn login_events(&self) -> Vec<LoginEvent> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let events = tx
            .events()
            .login_events(self.realm.context(), &LoginEventQuery::default(), Page::ALL)
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        events
    }
}

#[tokio::test]
async fn discovery_advertises_both_delivery_modes() {
    let setup = setup().await;
    let metadata = setup
        .send(
            Request::get([REALM_PATH, DISCOVERY].concat())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .body;
    assert_eq!(
        metadata[member::ENDPOINT],
        [PUBLIC_URL, REALM_PATH, OIDC, BACKCHANNEL].concat()
    );
    assert_eq!(
        metadata[member::DELIVERY_MODES],
        json!([
            metadata::BACKCHANNEL_DELIVERY_POLL,
            metadata::BACKCHANNEL_DELIVERY_PING
        ])
    );
    assert_eq!(metadata[member::USER_CODE], false);
    assert!(
        metadata[member::GRANT_TYPES]
            .as_array()
            .unwrap()
            .contains(&json!(GrantType::Ciba.as_str()))
    );
}

#[tokio::test]
async fn clients_poll_while_the_authentication_device_asks_the_user() {
    let setup = setup().await;
    let asked = setup
        .ask(JANE_EMAIL, &[(param::BINDING_MESSAGE, MESSAGE)])
        .await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
    assert!(asked.no_store);
    let policy = &setup.realm.oauth.ciba;
    assert_eq!(asked.body[member::EXPIRES_IN], policy.expires_in.as_secs());
    assert_eq!(asked.body[member::INTERVAL], policy.interval.as_secs());
    let auth_req_id = asked.auth_req_id();

    let device = setup.recorded().await;
    assert_eq!(device.login_hint.as_str(), JANE);
    assert_eq!(device.client_id.as_str(), BANK);
    assert_eq!(
        device.binding_message.as_ref().map(BindingMessage::as_str),
        Some(MESSAGE)
    );
    assert_eq!(
        device.callback_uri,
        [PUBLIC_URL, REALM_PATH, OIDC, CALLBACK].concat()
    );

    let pending = setup.poll(&auth_req_id).await;
    assert_eq!(pending.status, StatusCode::BAD_REQUEST);
    assert_eq!(pending.error(), OAuthErrorKind::AuthorizationPending.code());
    let early = setup.poll(&auth_req_id).await;
    assert_eq!(early.error(), OAuthErrorKind::SlowDown.code());

    let approval = json!({"status": "SUCCEED"});
    let anonymous = setup.call_back(None, &approval).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    let token = device.token.expose();
    let approved = setup.call_back(Some(token), &approval).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    let again = setup.call_back(Some(token), &approval).await;
    assert_eq!(again.status, StatusCode::UNAUTHORIZED);
    assert_eq!(again.error(), OAuthErrorKind::InvalidToken.code());

    let tokens = setup.poll(&auth_req_id).await;
    assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.body);
    assert!(tokens.no_store);
    for issued in [
        member::ACCESS_TOKEN,
        member::REFRESH_TOKEN,
        member::ID_TOKEN,
    ] {
        assert!(tokens.body[issued].is_string(), "{issued}: {}", tokens.body);
    }
    let used = setup.poll(&auth_req_id).await;
    assert_eq!(used.error(), OAuthErrorKind::ExpiredToken.code());

    let events = setup.login_events().await;
    assert!(
        events.iter().any(|event| event.kind == EventKind::Login
            && event.client_id.as_ref().map(ClientIdentifier::as_str) == Some(BANK)
            && event.session_id.is_some()
            && event.error.is_none()),
        "{events:?}"
    );
}

#[tokio::test]
async fn turned_down_and_invalid_requests_get_no_tokens() {
    let setup = setup().await;
    let asked = setup.ask(JANE, &[]).await;
    let auth_req_id = asked.auth_req_id();
    let token = setup.recorded().await.token;
    let garbled = setup
        .call_back(Some(token.expose()), &json!({"status": "MAYBE"}))
        .await;
    assert_eq!(garbled.error(), OAuthErrorKind::InvalidRequest.code());
    let cancelled = setup
        .call_back(Some(token.expose()), &json!({"status": "CANCELLED"}))
        .await;
    assert_eq!(cancelled.status, StatusCode::OK, "{}", cancelled.body);
    let denied = setup.poll(&auth_req_id).await;
    assert_eq!(denied.error(), OAuthErrorKind::AccessDenied.code());
    let events = setup.login_events().await;
    assert!(
        events.iter().any(|event| event.kind == EventKind::Login
            && event.error.as_deref() == Some(ciba::event_error::NOT_ALLOWED)),
        "{events:?}"
    );

    for (login_hint, extra, refused) in [
        (NOBODY, None, OAuthErrorKind::UnknownUserId),
        (
            JANE,
            Some((param::USER_CODE, USER_CODE)),
            OAuthErrorKind::InvalidRequest,
        ),
        (
            JANE,
            Some((param::BINDING_MESSAGE, NOT_A_MESSAGE)),
            OAuthErrorKind::InvalidBindingMessage,
        ),
    ] {
        let response = setup.ask(login_hint, extra.as_slice()).await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST);
        assert_eq!(response.error(), refused.code(), "{}", response.body);
    }
}

#[tokio::test]
async fn requests_the_device_cannot_be_told_about_are_withdrawn() {
    let unreachable = setup_with(|_| Arc::new(NoAuthenticationChannel)).await;
    let response = unreachable.ask(JANE, &[]).await;
    assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response.error(),
        OAuthErrorKind::TemporarilyUnavailable.code()
    );

    let refusing = setup_with(|requests| {
        Arc::new(RecordingChannel {
            delivery: ChannelDelivery::Refused,
            requests,
        })
    })
    .await;
    assert_eq!(
        refusing.ask(JANE, &[]).await.status,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let token = refusing.recorded().await.token;
    let approval = refusing
        .call_back(Some(token.expose()), &json!({"status": "SUCCEED"}))
        .await;
    assert_eq!(approval.error(), OAuthErrorKind::InvalidToken.code());
    assert_eq!(
        refusing.ask(JANE, &[]).await.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "a withdrawn request does not stand in the way of the next"
    );
}

#[tokio::test]
async fn a_second_request_for_a_user_who_has_not_decided_is_refused_without_a_prompt() {
    let setup = setup().await;
    let asked = setup.ask(JANE, &[]).await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
    let token = setup.recorded().await.token;

    let again = setup.ask(JANE, &[]).await;
    assert_eq!(again.error(), OAuthErrorKind::AccessDenied.code());
    assert!(
        setup.requests.lock().await.try_recv().is_err(),
        "the authentication device is not called again"
    );

    let cancelled = setup
        .call_back(Some(token.expose()), &json!({"status": "CANCELLED"}))
        .await;
    assert_eq!(cancelled.status, StatusCode::OK, "{}", cancelled.body);
    assert_eq!(setup.ask(JANE, &[]).await.status, StatusCode::OK);
}

#[tokio::test]
async fn ping_clients_are_told_once_the_device_decides() {
    let setup = setup().await;
    let polling = setup
        .ask(
            JANE,
            &[(param::CLIENT_NOTIFICATION_TOKEN, NOTIFICATION_TOKEN)],
        )
        .await;
    assert_eq!(polling.error(), OAuthErrorKind::InvalidRequest.code());

    setup.ping_mode().await;
    let tokenless = setup.ask(JANE, &[]).await;
    assert_eq!(tokenless.status, StatusCode::BAD_REQUEST);
    assert_eq!(tokenless.error(), OAuthErrorKind::InvalidRequest.code());
    let asked = setup
        .ask(
            JANE,
            &[(param::CLIENT_NOTIFICATION_TOKEN, NOTIFICATION_TOKEN)],
        )
        .await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
    let auth_req_id = asked.auth_req_id();
    let token = setup.recorded().await.token;
    let approved = setup
        .call_back(Some(token.expose()), &json!({"status": "SUCCEED"}))
        .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);

    let ping = setup.pings.lock().await.recv().await.unwrap();
    assert_eq!(ping.endpoint.as_str(), NOTIFICATION_ENDPOINT);
    assert_eq!(ping.token.expose(), NOTIFICATION_TOKEN);
    assert_eq!(ping.auth_req_id, auth_req_id);
    let tokens = setup.poll(&auth_req_id).await;
    assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.body);
    assert!(tokens.body[member::ACCESS_TOKEN].is_string());
}
