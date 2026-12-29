use std::num::NonZeroU32;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use kc_core::{default_keys, provision_tenant};
use kc_crypto::generate_secret;
use kc_media::MediaType;
use kc_model::{
    ClientInitialAccess, ClientInitialAccessId, InitialAccessToken, Limit, RealmContext, RealmId,
    Tenant, TenantId, TenantLimits, Timestamp,
};
use kc_server::config::{CacheConfig, StorageConfig};
use kc_server::{AppState, ServerConfig, app, open_store};
use kc_storage::Store;
use serde_json::{Value, json};
use tower::ServiceExt;

#[cfg(feature = "postgres")]
mod race;

const TENANT: &str = "acme";
const REALM_NAME: &str = "main";
const REALM: &str = "/t/acme/realms/main";
const ISSUER: &str = "http://localhost:8080/t/acme/realms/main";
const REGISTRATIONS: &str = "/clients-registrations/openid-connect";
const DISCOVERY: &str = "/.well-known/openid-configuration";
const BEARER: &str = "Bearer ";
const NO_STORE: &str = "no-store";
const REDIRECT_URI: &str = "https://app.example/callback";
const CLIENT_NAME: &str = "Reports";
const RENAMED: &str = "Quarterly reports";
const NOT_JSON: &str = "redirect_uris";

/// Members of client information responses.
mod member {
    pub(super) const CLIENT_ID: &str = "client_id";
    pub(super) const CLIENT_SECRET: &str = "client_secret";
    pub(super) const CLIENT_NAME: &str = "client_name";
    pub(super) const TOKEN: &str = "registration_access_token";
    pub(super) const MANAGED_AT: &str = "registration_client_uri";
    pub(super) const REGISTRATION_ENDPOINT: &str = "registration_endpoint";
}
const SEPARATOR: &str = "/";
const ERROR: &str = "error";
const INVALID_CLIENT_METADATA: &str = "invalid_client_metadata";
const INSUFFICIENT_SCOPE: &str = "insufficient_scope";

/// A server whose realm has an initial access token for one registration.
async fn server() -> (Router, String) {
    configured(ServerConfig::default()).await
}

/// [`server`] with `config`.
async fn configured(config: ServerConfig) -> (Router, String) {
    let store = open_store(&StorageConfig::Memory, Some(CacheConfig::default()))
        .await
        .unwrap();
    provisioned(store, config).await
}

/// A server on `store`, whose realm gets an initial access token for one registration.
async fn provisioned(store: Arc<dyn Store>, config: ServerConfig) -> (Router, String) {
    let realm = realm_on(store.as_ref()).await;
    let token = issued(store.as_ref(), realm).await;
    (app(AppState::new(store, config)), token)
}

/// The tenant `acme` with its realm `main`, provisioned on `store`.
async fn realm_on(store: &dyn Store) -> RealmContext {
    let now = Timestamp::now();
    let tenant = Tenant::new(TenantId::generate(), TENANT.parse().unwrap(), now);
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), now)
        .await
        .unwrap();
    let (_, realm) = provision_tenant(store, tenant, realm_id, REALM_NAME.parse().unwrap(), keys)
        .await
        .unwrap();
    realm.context()
}

/// A new initial access token of `realm` for one registration.
async fn issued(store: &dyn Store, realm: RealmContext) -> String {
    let (secret, hash) = generate_secret().unwrap();
    let access = ClientInitialAccess::new(
        ClientInitialAccessId::generate(),
        realm,
        hash,
        NonZeroU32::MIN,
        Timestamp::now(),
        None,
    );
    let token = InitialAccessToken {
        id: access.id,
        secret,
    };
    let tx = store.begin(realm.tenant()).await.unwrap();
    tx.client_initial_access().create(access).await.unwrap();
    tx.commit().await.unwrap();
    token.to_string()
}

struct Answer {
    status: StatusCode,
    cache_control: Option<String>,
    body: Value,
}

async fn send(app: &Router, request: Request<Body>) -> Answer {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let cache_control = response
        .headers()
        .get(CACHE_CONTROL)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    Answer {
        status,
        cache_control,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

fn request(method: Method, uri: &str, token: Option<&str>, body: Option<String>) -> Request<Body> {
    let builder = Request::builder().method(method).uri(uri);
    let builder = match token {
        Some(token) => builder.header(AUTHORIZATION, [BEARER, token].concat()),
        None => builder,
    };
    match body {
        Some(body) => builder
            .header(CONTENT_TYPE, MediaType::Json.as_str())
            .body(Body::from(body)),
        None => builder.body(Body::empty()),
    }
    .unwrap()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

#[tokio::test]
async fn clients_register_and_manage_themselves() {
    let (app, initial) = server().await;
    let metadata = json!({"redirect_uris": [REDIRECT_URI], "client_name": CLIENT_NAME});
    let collection = [REALM, REGISTRATIONS].concat();

    let anonymous = send(
        &app,
        request(Method::POST, &collection, None, Some(metadata.to_string())),
    )
    .await;
    assert_eq!(anonymous.status, StatusCode::FORBIDDEN);
    assert_eq!(anonymous.body[ERROR], INSUFFICIENT_SCOPE);

    let created = send(
        &app,
        request(
            Method::POST,
            &collection,
            Some(&initial),
            Some(metadata.to_string()),
        ),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.cache_control.as_deref(), Some(NO_STORE));
    let client_id = text(&created.body[member::CLIENT_ID]).to_owned();
    let managed = [ISSUER, REGISTRATIONS, SEPARATOR, &client_id].concat();
    assert_eq!(created.body[member::MANAGED_AT], managed);
    assert!(created.body[member::CLIENT_SECRET].is_string());
    let path = [collection.as_str(), SEPARATOR, &client_id].concat();

    let token = text(&created.body[member::TOKEN]).to_owned();
    let read = send(&app, request(Method::GET, &path, Some(&token), None)).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    assert_eq!(read.body[member::CLIENT_NAME], CLIENT_NAME);
    assert!(read.body.get(member::CLIENT_SECRET).is_none());
    assert_eq!(read.body[member::TOKEN], token);
    let replaced = json!({
        "client_id": client_id,
        "redirect_uris": [REDIRECT_URI],
        "client_name": RENAMED,
    });
    let malformed = send(
        &app,
        request(Method::PUT, &path, Some(&token), Some(NOT_JSON.to_owned())),
    )
    .await;
    assert_eq!(malformed.status, StatusCode::BAD_REQUEST);
    assert_eq!(malformed.body[ERROR], INVALID_CLIENT_METADATA);
    let updated = send(
        &app,
        request(Method::PUT, &path, Some(&token), Some(replaced.to_string())),
    )
    .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.body);
    assert_eq!(updated.body[member::CLIENT_NAME], RENAMED);
    let stale = send(&app, request(Method::GET, &path, Some(&token), None)).await;
    assert_eq!(stale.status, StatusCode::UNAUTHORIZED);

    let token = text(&updated.body[member::TOKEN]).to_owned();
    let deleted = send(&app, request(Method::DELETE, &path, Some(&token), None)).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let gone = send(&app, request(Method::GET, &path, Some(&token), None)).await;
    assert_eq!(gone.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn registrations_stop_at_the_tenant_s_client_quota() {
    let (app, initial) = configured(ServerConfig {
        limits: TenantLimits {
            clients: Some(Limit::At(0)),
            ..TenantLimits::default()
        },
        ..ServerConfig::default()
    })
    .await;
    let metadata = json!({"redirect_uris": [REDIRECT_URI]});
    let refused = send(
        &app,
        request(
            Method::POST,
            &[REALM, REGISTRATIONS].concat(),
            Some(&initial),
            Some(metadata.to_string()),
        ),
    )
    .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    assert_eq!(refused.body[ERROR], INSUFFICIENT_SCOPE);
}

#[tokio::test]
async fn discovery_names_the_registration_endpoint() {
    let (app, _) = server().await;
    let discovery = send(
        &app,
        Request::get([REALM, DISCOVERY].concat())
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        discovery.body[member::REGISTRATION_ENDPOINT],
        [ISSUER, REGISTRATIONS].concat()
    );
}

const CIBA_GRANT: &str = "urn:openid:params:grant-type:ciba";
const PING: &str = "ping";
const PUSH: &str = "push";
const NOTIFICATION_ENDPOINT: &str = "https://bank.example/ciba/notify";
const DELIVERY_MODE: &str = "backchannel_token_delivery_mode";
const NOTIFICATION: &str = "backchannel_client_notification_endpoint";

#[tokio::test]
async fn ciba_clients_register_their_token_delivery() {
    let collection = [REALM, REGISTRATIONS].concat();
    let register = async |metadata: Value| {
        let (app, initial) = server().await;
        send(
            &app,
            request(
                Method::POST,
                &collection,
                Some(&initial),
                Some(metadata.to_string()),
            ),
        )
        .await
    };
    let pinged = register(json!({
        "grant_types": [CIBA_GRANT],
        DELIVERY_MODE: PING,
        NOTIFICATION: NOTIFICATION_ENDPOINT,
    }))
    .await;
    assert_eq!(pinged.status, StatusCode::CREATED, "{}", pinged.body);
    assert_eq!(pinged.body[DELIVERY_MODE], PING);
    assert_eq!(pinged.body[NOTIFICATION], NOTIFICATION_ENDPOINT);

    for refused in [
        json!({"grant_types": [CIBA_GRANT], DELIVERY_MODE: PUSH}),
        json!({"grant_types": [CIBA_GRANT], DELIVERY_MODE: PING}),
    ] {
        let answer = register(refused).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.body);
        assert_eq!(answer.body[ERROR], INVALID_CLIENT_METADATA);
    }
}
