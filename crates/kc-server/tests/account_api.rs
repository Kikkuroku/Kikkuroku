//! The account API over HTTP, with tokens from browser logins.

use std::collections::BTreeSet;

use axum::Router;
use axum::body::Body;
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_ORIGIN, AUTHORIZATION, CONTENT_TYPE, COOKIE, LOCATION, ORIGIN, SET_COOKIE,
    WWW_AUTHENTICATE,
};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use chrono::Utc;
use http_body_util::BodyExt;
use kc_core::{built_in_client_role, default_keys, provision_tenant};
use kc_crypto::{PasswordHashing, s256_challenge};
use kc_model::realm::{AccountSettings, EventSettings, LoginEventStorage};
use kc_model::vocabulary::account;
use kc_model::{
    AuthenticationLevel, Client, ClientId, Credential, CredentialData, CredentialId, EventKind,
    GrantType, OidcSettings, Realm, RealmId, Tenant, TenantId, User, UserId,
};
use kc_oidc::vocabulary::{param, pkce, response_type};
use kc_server::config::{AccountConfig, StorageConfig};
use kc_server::{AppState, ServerConfig, app, open_store};
use kc_storage::{LoginEventQuery, Page, Store};
use serde_json::{Value, json};
use tower::ServiceExt;
use url::Url;

const PROTOCOL: &str = "/t/acme/realms/main/protocol/openid-connect";
const ACCOUNT: &str = "/t/acme/realms/main/account/v1";
const DOCUMENT: &str = "/account/v1/openapi.json";
const DOCUMENTED_PATH: &str = "/realms/{realm}/account/v1";
const REDIRECT_URI: &str = "https://app.example/cb";
const APP_ORIGIN: &str = "https://app.example";
const OTHER_ORIGIN: &str = "https://evil.example";
const PASSWORD: &str = "correct horse battery staple";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const FORM: &str = "application/x-www-form-urlencoded";
const JSON: &str = "application/json";
const ACTION_ATTRIBUTE: &str = "action=\"";
const TOKEN_VALUE: &str = "name=\"form_token\" value=\"";
const FORM_TOKEN: &str = "form_token";
const ATTRIBUTE_END: char = '"';
const ESCAPED_SLASH: &str = "&#x2f;";
const SLASH: &str = "/";
const BEARER: &str = "Bearer ";
/// Has every `account` role it is granted.
const SPA: &str = "spa";
/// Carries only the `view-profile` role.
const VIEWER: &str = "viewer";
/// Carries no `account` role, so its tokens are not for the account API.
const NOBODY: &str = "nobody";
const JANE: &str = "jane";
const JANE_EMAIL: &str = "jane@example.com";
const MAX_EMAIL: &str = "max@example.com";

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
        Utc::now(),
    )
    .with_email(kc_model::Email::parse(email).unwrap(), true)
}

/// `acme/main` storing login events, with the clients [`SPA`], [`VIEWER`] and [`NOBODY`], the
/// user `jane` with a password and the user `max`.
async fn server() -> Server {
    let store = open_store(&StorageConfig::Memory, None).await.unwrap();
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
    let view_profile =
        built_in_client_role(realm.id, account::CLIENT_ID, account::role::VIEW_PROFILE);
    for client in [
        client(&realm, SPA),
        Client {
            full_scope_allowed: false,
            scope_mappings: BTreeSet::from([view_profile]),
            ..client(&realm, VIEWER)
        },
        Client {
            full_scope_allowed: false,
            ..client(&realm, NOBODY)
        },
    ] {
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
    Server {
        app: app(AppState::new(store.clone(), config)),
        store,
        tenant,
        realm,
    }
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
    async fn send(&self, request: Request<Body>) -> Response {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        Response {
            status,
            headers,
            body: String::from_utf8_lossy(&body).into_owned(),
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
                    .header(CONTENT_TYPE, FORM)
                    .header(COOKIE, cookies(&page))
                    .body(Body::from(encoded(&[
                        ("username", JANE),
                        ("password", PASSWORD),
                        (FORM_TOKEN, form_token),
                    ])))
                    .unwrap(),
            )
            .await;
        assert_eq!(answered.status, StatusCode::FOUND, "{}", answered.body);
        let code = Url::parse(answered.headers[LOCATION].to_str().unwrap())
            .unwrap()
            .query_pairs()
            .find(|(name, _)| name == param::CODE)
            .map(|(_, value)| value.into_owned())
            .unwrap();
        let tokens = self
            .send(
                Request::post(format!("{PROTOCOL}/token"))
                    .header(CONTENT_TYPE, FORM)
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
        let request = Request::builder()
            .method(method)
            .uri(ACCOUNT)
            .header(AUTHORIZATION, [BEARER, token].concat())
            .header(CONTENT_TYPE, JSON);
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

#[tokio::test]
async fn users_read_and_replace_their_profile() {
    let server = server().await;
    let token = server.token(SPA).await;

    let read = server.account(Method::GET, &token, None).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    let account = read.json();
    assert_eq!(account["attributes"]["username"], json!([JANE]));
    assert_eq!(account["attributes"]["email"], json!([JANE_EMAIL]));
    assert_eq!(account["emailVerified"], true);
    let names: Vec<&str> = account["metadata"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|attribute| attribute["name"].as_str())
        .collect();
    assert!(names.contains(&"firstName"), "{names:?}");

    let mut attributes = account["attributes"].clone();
    attributes["firstName"] = json!(["Janet"]);
    attributes["lastName"] = json!(["Smith"]);
    let replaced = server
        .account(
            Method::PUT,
            &token,
            Some(json!({ "attributes": attributes })),
        )
        .await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.body);
    assert_eq!(replaced.json()["attributes"]["firstName"], json!(["Janet"]));
    assert_eq!(
        server.account(Method::GET, &token, None).await.json()["attributes"]["lastName"],
        json!(["Smith"])
    );
    assert_eq!(server.login_events(EventKind::UpdateProfile).await, 1);
}

#[tokio::test]
async fn invalid_and_taken_values_are_refused_on_their_attributes() {
    let server = server().await;
    let token = server.token(SPA).await;
    let account = server.account(Method::GET, &token, None).await.json();
    let with_email = |email: &str| {
        let mut attributes = account["attributes"].clone();
        attributes["email"] = json!([email]);
        json!({ "attributes": attributes })
    };

    let invalid = server
        .account(Method::PUT, &token, Some(with_email("not an address")))
        .await;
    let in_use = server
        .account(Method::PUT, &token, Some(with_email(MAX_EMAIL)))
        .await;

    assert_eq!(invalid.status, StatusCode::BAD_REQUEST, "{}", invalid.body);
    assert_eq!(invalid.fields(), ["attributes.email"]);
    assert_eq!(in_use.status, StatusCode::CONFLICT, "{}", in_use.body);
    assert_eq!(in_use.fields(), ["attributes.email"]);
    assert_eq!(server.login_events(EventKind::UpdateProfile).await, 0);
}

#[tokio::test]
async fn tokens_need_the_account_audience_and_a_role_allowing_the_operation() {
    let server = server().await;

    let missing = server
        .send(Request::get(ACCOUNT).body(Body::empty()).unwrap())
        .await;
    assert_eq!(missing.status, StatusCode::UNAUTHORIZED);
    assert!(missing.headers.contains_key(WWW_AUTHENTICATE));
    let nobody = server.token(NOBODY).await;
    assert_eq!(
        server.account(Method::GET, &nobody, None).await.status,
        StatusCode::UNAUTHORIZED
    );

    let viewer = server.token(VIEWER).await;
    let read = server.account(Method::GET, &viewer, None).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    let replace = server
        .account(
            Method::PUT,
            &viewer,
            Some(json!({ "attributes": read.json()["attributes"] })),
        )
        .await;
    assert_eq!(replace.status, StatusCode::FORBIDDEN, "{}", replace.body);
}

#[tokio::test]
async fn browsers_read_answers_from_the_origins_of_the_tokens_client_only() {
    let server = server().await;
    let token = server.token(SPA).await;
    let from = |origin: &str| {
        Request::get(ACCOUNT)
            .header(AUTHORIZATION, [BEARER, token.as_str()].concat())
            .header(ORIGIN, origin)
            .body(Body::empty())
            .unwrap()
    };

    let preflight = server
        .send(
            Request::builder()
                .method(Method::OPTIONS)
                .uri(ACCOUNT)
                .header(ORIGIN, APP_ORIGIN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    let allowed = server.send(from(APP_ORIGIN)).await;
    let other = server.send(from(OTHER_ORIGIN)).await;

    assert_eq!(preflight.status, StatusCode::NO_CONTENT);
    assert_eq!(preflight.headers[ACCESS_CONTROL_ALLOW_ORIGIN], APP_ORIGIN);
    assert_eq!(allowed.status, StatusCode::OK);
    assert_eq!(allowed.headers[ACCESS_CONTROL_ALLOW_ORIGIN], APP_ORIGIN);
    assert_eq!(other.status, StatusCode::OK);
    assert!(!other.headers.contains_key(ACCESS_CONTROL_ALLOW_ORIGIN));
}

#[tokio::test]
async fn the_openapi_document_describes_the_api() {
    let server = server().await;

    let document = server
        .send(Request::get(DOCUMENT).body(Body::empty()).unwrap())
        .await;

    assert_eq!(document.status, StatusCode::OK);
    let operation = &document.json()["paths"][DOCUMENTED_PATH]["put"];
    assert_eq!(
        operation["x-required-roles"],
        json!([account::role::MANAGE_ACCOUNT])
    );
    assert!(document.json()["servers"].is_array());
}

const GOLD: &str = "gold";
const GOLD_LEVEL: AuthenticationLevel = AuthenticationLevel::new(2);

impl Server {
    async fn grant_deletion(&self) {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let jane = tx
            .users()
            .get_by_username(self.realm.context(), &JANE.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        let role = built_in_client_role(
            self.realm.id,
            account::CLIENT_ID,
            account::role::DELETE_ACCOUNT,
        );
        tx.users()
            .grant_role(self.realm.context(), jane.id, role)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    /// Makes deletion need the level `gold`, which a password login does not reach.
    async fn require_gold(&self) {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let realm = tx
            .realms()
            .get(self.realm.context())
            .await
            .unwrap()
            .unwrap();
        tx.realms()
            .update(Realm {
                acr_levels: [(GOLD.parse().unwrap(), GOLD_LEVEL)].into_iter().collect(),
                account: AccountSettings {
                    level: Some(GOLD.parse().unwrap()),
                    ..realm.account.clone()
                },
                ..realm
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    async fn jane_exists(&self) -> bool {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let jane = tx
            .users()
            .get_by_username(self.realm.context(), &JANE.parse().unwrap())
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        jane.is_some()
    }
}

#[tokio::test]
async fn users_with_the_role_delete_their_account_after_a_recent_login() {
    let server = server().await;
    let token = server.token(SPA).await;
    let refused = server.account(Method::DELETE, &token, None).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);

    server.grant_deletion().await;
    let token = server.token(SPA).await;
    let deleted = server.account(Method::DELETE, &token, None).await;

    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.body);
    assert!(!server.jane_exists().await);
    assert_eq!(server.login_events(EventKind::DeleteAccount).await, 1);
}

#[tokio::test]
async fn sensitive_operations_ask_for_a_step_up_the_session_lacks() {
    let server = server().await;
    server.grant_deletion().await;
    server.require_gold().await;
    let token = server.token(SPA).await;

    let refused = server.account(Method::DELETE, &token, None).await;

    assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.body);
    assert_eq!(
        refused.headers[WWW_AUTHENTICATE],
        r#"Bearer error="insufficient_user_authentication", max_age="300", acr_values="gold""#
    );
    assert!(server.jane_exists().await);
    let document = server
        .send(Request::get(DOCUMENT).body(Body::empty()).unwrap())
        .await
        .json();
    assert_eq!(
        document["paths"][DOCUMENTED_PATH]["delete"]["x-step-up"],
        true
    );
    assert!(document["paths"][DOCUMENTED_PATH]["get"]["x-step-up"].is_null());
}
