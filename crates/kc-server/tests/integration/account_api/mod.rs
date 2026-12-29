//! The account API over HTTP, with tokens from browser logins.

mod access;
mod applications;
mod authenticators;
mod credentials;
mod deletion;
mod linked_accounts;
mod organizations;
mod profile;
mod sessions;

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::LazyLock;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE, USER_AGENT};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::BodyExt;
use kc_core::{built_in_client_role, default_keys, provision_tenant};
use kc_crypto::{PasswordHashing, s256_challenge};
use kc_media::MediaType;
use kc_model::realm::{EventSettings, LoginEventStorage};
use kc_model::vocabulary::account;
use kc_model::{
    Client, ClientId, Credential, CredentialData, CredentialId, EventKind, GrantType, OidcSettings,
    Realm, RealmId, Tenant, TenantId, Timestamp, User, UserId,
};
use kc_oidc::vocabulary::{param, pkce, response_type};
use kc_openapi::testkit::Contract;
use kc_server::config::{AccountConfig, HttpConfig, ProxyConfig, StorageConfig};
use kc_server::{AppState, Extensions, ServerConfig, app, open_store};
use kc_storage::{LoginEventQuery, Page, Store};
use serde_json::Value;
use tower::ServiceExt;
use url::Url;

const PROTOCOL: &str = "/t/acme/realms/main/protocol/openid-connect";
/// Where the routes of the tenant `acme` start.
const TENANT: &str = "/t/acme";
const ACCOUNT: &str = "/t/acme/realms/main/account/v1";
const DOCUMENT: &str = "/account/v1/openapi.json";
const DOCUMENTED_PATH: &str = "/realms/{realm}/account/v1";
const REDIRECT_URI: &str = "https://app.example/cb";
const APP_ORIGIN: &str = "https://app.example";
const OTHER_ORIGIN: &str = "https://evil.example";
const PASSWORD: &str = "correct horse battery staple";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const ACTION_ATTRIBUTE: &str = "action=\"";
const TOKEN_VALUE: &str = "name=\"form_token\" value=\"";
const FORM_TOKEN: &str = "form_token";
const ATTRIBUTE_END: char = '"';
const ESCAPED_SLASH: &str = "&#x2f;";
const SLASH: &str = "/";
const BEARER: &str = "Bearer ";
/// Where the test's browser connects from.
const CLIENT_ADDRESS: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
const CLIENT_PORT: u16 = 50_123;
const PROXY_ADDRESS: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
const PROXY_NETWORK: &str = "10.0.0.0/16";
/// An address the client puts into `X-Forwarded-For` itself.
const CLAIMED_ADDRESS: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
const X_FORWARDED_FOR: &str = "x-forwarded-for";
const HOP_SEPARATOR: &str = ", ";
const BROWSER: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0";
/// Carries every `account` role, each mapped to it.
const SPA: &str = "spa";
/// Has full scope and no `account` role mapped to it.
const EVERYTHING: &str = "everything";
/// Carries only the `view-profile` role.
const VIEWER: &str = "viewer";
/// Carries no `account` role, so its tokens are not for the account API.
const NOBODY: &str = "nobody";
const JANE: &str = "jane";
const JANE_EMAIL: &str = "jane@example.com";
const MAX_EMAIL: &str = "max@example.com";

static CONTRACT: LazyLock<Contract> =
    LazyLock::new(|| Contract::new(kc_account_api::openapi().unwrap()));

struct Server {
    app: Router,
    store: std::sync::Arc<dyn Store>,
    tenant: Tenant,
    realm: Realm,
}

struct Response {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Response {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap()
    }

    fn fields(&self) -> Vec<String> {
        self.json()["errors"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|error| error["field"].as_str().map(str::to_owned))
            .collect()
    }

    fn codes(&self) -> Vec<String> {
        self.json()["errors"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|error| error["code"].as_str().map(str::to_owned))
            .collect()
    }
}

fn client(realm: &Realm, client_id: &str) -> Client {
    realm.defaults.client_scopes.iter().fold(
        Client::new(
            ClientId::generate(),
            realm.context(),
            client_id.parse().unwrap(),
        )
        .with_oidc(OidcSettings {
            grant_types: [GrantType::AuthorizationCode].into(),
            redirect_uris: BTreeSet::from([Url::parse(REDIRECT_URI).unwrap()]),
            ..OidcSettings::default()
        }),
        |client, (id, binding)| client.with_scope(*id, *binding),
    )
}

fn user(realm: &Realm, username: &str, email: &str) -> User {
    User::new(
        UserId::generate(),
        realm.context(),
        username.parse().unwrap(),
        Timestamp::now(),
    )
    .with_email(kc_model::Email::parse(email).unwrap(), true)
}

/// How requests reach the server.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Network {
    /// From [`CLIENT_ADDRESS`] itself.
    Direct,
    /// Through a trusted proxy, which forwards [`CLIENT_ADDRESS`] after an address the client
    /// claims.
    BehindProxy,
}

async fn server() -> Server {
    server_at(Network::Direct).await
}

/// The clients [`SPA`], [`EVERYTHING`], [`VIEWER`] and [`NOBODY`] of `realm`.
fn clients(realm: &Realm) -> [Client; 4] {
    let role = |name: &str| built_in_client_role(realm.id, account::CLIENT_ID, name);
    let carrying = |client_id: &str, roles: &[&str]| Client {
        full_scope_allowed: false,
        scope_mappings: roles.iter().map(|name| role(name)).collect(),
        ..client(realm, client_id)
    };
    [
        carrying(
            SPA,
            &[
                account::role::VIEW_PROFILE,
                account::role::MANAGE_ACCOUNT,
                account::role::DELETE_ACCOUNT,
            ],
        ),
        client(realm, EVERYTHING).with_full_scope(),
        carrying(VIEWER, &[account::role::VIEW_PROFILE]),
        carrying(NOBODY, &[]),
    ]
}

/// `acme/main` storing login events, with the clients [`SPA`], [`VIEWER`] and [`NOBODY`], the
/// user `jane` with a password and the user `max`, reached over `network`.
async fn server_at(network: Network) -> Server {
    server_built(network, Extensions::default(), |realm| realm).await
}

/// The server of [`server_at`] with `extensions`, its realm changed by `change`.
async fn server_built(
    network: Network,
    extensions: Extensions,
    change: impl FnOnce(Realm) -> Realm,
) -> Server {
    let store = open_store(&StorageConfig::Memory, None).await.unwrap();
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
    let realm = tx
        .realms()
        .update(change(Realm {
            events: EventSettings {
                login_events: Some(LoginEventStorage::default()),
                ..realm.events.clone()
            },
            ..realm
        }))
        .await
        .unwrap();
    for client in clients(&realm) {
        tx.clients().create(client).await.unwrap();
    }
    let jane = tx
        .users()
        .create(user(&realm, JANE, JANE_EMAIL).with_name("Jane", "Doe"))
        .await
        .unwrap();
    tx.users()
        .create(user(&realm, "max", MAX_EMAIL))
        .await
        .unwrap();
    tx.credentials()
        .create(Credential::new(
            CredentialId::generate(),
            realm.context(),
            jane.id,
            CredentialData::Password(PasswordHashing::default().hash(PASSWORD).unwrap()),
            now,
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let config = ServerConfig {
        account: AccountConfig { openapi: true },
        ..ServerConfig::default()
    };
    let app = match network {
        Network::Direct => {
            app(AppState::new(store.clone(), config).with_extensions(extensions)).layer(
                MockConnectInfo(SocketAddr::new(CLIENT_ADDRESS, CLIENT_PORT)),
            )
        }
        Network::BehindProxy => {
            let config = ServerConfig {
                http: HttpConfig {
                    proxies: ProxyConfig {
                        trusted: [PROXY_NETWORK.parse().unwrap()].into(),
                        ..ProxyConfig::default()
                    },
                    ..config.http.clone()
                },
                ..config
            };
            app(AppState::new(store.clone(), config).with_extensions(extensions))
                .layer(axum::middleware::map_request(forwarded))
                .layer(MockConnectInfo(SocketAddr::new(PROXY_ADDRESS, CLIENT_PORT)))
        }
    };
    Server {
        app,
        store,
        tenant,
        realm,
    }
}

/// `request` as the proxy passes it on: with the address the client claims and its own.
async fn forwarded(mut request: Request<Body>) -> Request<Body> {
    let hops = [CLAIMED_ADDRESS.to_string(), CLIENT_ADDRESS.to_string()].join(HOP_SEPARATOR);
    request
        .headers_mut()
        .insert(X_FORWARDED_FOR, hops.parse().unwrap());
    request
}

fn encoded(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

fn value_after<'a>(html: &'a str, marker: &str) -> Option<&'a str> {
    html.split(marker)
        .nth(1)
        .and_then(|rest| rest.split(ATTRIBUTE_END).next())
}

fn cookies(response: &Response) -> String {
    response
        .headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|value| value.split(';').next())
        .collect::<Vec<_>>()
        .join("; ")
}

impl Server {
    /// Sends `request`; answers of the account API must be what its document describes.
    async fn send(&self, request: Request<Body>) -> Response {
        let method = request.method().clone();
        let path = request.uri().to_string();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8_lossy(&bytes).into_owned();
        if let Some(path) = path.strip_prefix(TENANT) {
            let json = serde_json::from_str(&body).unwrap_or(Value::Null);
            CONTRACT.check(&method, path, status, &json, bytes.is_empty());
        }
        Response {
            status,
            headers,
            body,
        }
    }

    /// Jane's access token for `client`, from a login with the authorization code grant.
    async fn token(&self, client: &str) -> String {
        let challenge = s256_challenge(VERIFIER);
        let query = encoded(&[
            (param::CLIENT_ID, client),
            (param::RESPONSE_TYPE, response_type::CODE),
            (param::REDIRECT_URI, REDIRECT_URI),
            (param::SCOPE, "openid"),
            (param::CODE_CHALLENGE, &challenge),
            (param::CODE_CHALLENGE_METHOD, pkce::S256),
        ]);
        let page = self
            .send(
                Request::get(format!("{PROTOCOL}/auth?{query}"))
                    .header(USER_AGENT, BROWSER)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        let action = value_after(&page.body, ACTION_ATTRIBUTE).unwrap();
        let action = Url::parse(&action.replace(ESCAPED_SLASH, SLASH)).unwrap();
        let form_token = value_after(&page.body, TOKEN_VALUE).unwrap();
        let answered = self
            .send(
                Request::post(action.path())
                    .header(USER_AGENT, BROWSER)
                    .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
                    .header(COOKIE, cookies(&page))
                    .body(Body::from(encoded(&[
                        ("username", JANE),
                        ("password", PASSWORD),
                        (FORM_TOKEN, form_token),
                    ])))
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
        let tokens = self
            .send(
                Request::post(format!("{PROTOCOL}/token"))
                    .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
                    .body(Body::from(encoded(&[
                        (param::GRANT_TYPE, GrantType::AuthorizationCode.as_str()),
                        (param::CLIENT_ID, client),
                        (param::CODE, &code),
                        (param::REDIRECT_URI, REDIRECT_URI),
                        (param::CODE_VERIFIER, VERIFIER),
                    ])))
                    .unwrap(),
            )
            .await;
        assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.body);
        tokens.json()["access_token"].as_str().unwrap().to_owned()
    }

    async fn account(&self, method: Method, token: &str, body: Option<Value>) -> Response {
        self.call(method, ACCOUNT, token, body).await
    }

    /// A request to `uri` with `token` and `body` as JSON.
    async fn call(&self, method: Method, uri: &str, token: &str, body: Option<Value>) -> Response {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(AUTHORIZATION, [BEARER, token].concat())
            .header(CONTENT_TYPE, MediaType::Json.as_str());
        let body = body.map_or_else(Body::empty, |body| Body::from(body.to_string()));
        self.send(request.body(body).unwrap()).await
    }

    async fn login_events(&self, kind: EventKind) -> usize {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let events = tx
            .events()
            .login_events(
                self.realm.context(),
                &LoginEventQuery {
                    kinds: [kind].into(),
                    ..LoginEventQuery::default()
                },
                Page::ALL,
            )
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        events.len()
    }
}
