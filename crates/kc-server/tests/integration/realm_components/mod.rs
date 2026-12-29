//! Components realms install through the admin API, run by the server's registries.
#![cfg(feature = "wasm")]

mod actions;
mod admin;
mod health;
mod limits;
mod mappers;
mod pool;
mod routes;
mod sinks;
mod steps;
mod transfer;
mod usage;
mod validators;

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use kc_core::{built_in_client_role, built_in_scope, default_keys, provision_tenant};
use kc_crypto::hash_secret;
use kc_media::MediaType;
use kc_model::vocabulary::{grant_type, management, scope};
use kc_model::{
    Client, ClientAuthentication, ClientId, ClientSecret, GrantType, OidcSettings, Realm, RealmId,
    ScopeBinding, StoredSecret, Tenant, TenantId, Timestamp, User, UserId, UserOrigin,
};
use kc_oidc::vocabulary::param;
use kc_server::components::{self, StoredShares};
use kc_server::config::{ComponentsConfig, RealmComponentsConfig, StorageConfig};
use kc_server::extension::configure;
use kc_server::{AppState, ServerConfig, app, open_store};
use kc_storage::Store;
use serde_json::{Value, json};
use tower::ServiceExt;

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../kc-wasm/tests/fixtures/test-mapper.wasm"
);
const TENANT: &str = "acme";
const REALM: &str = "main";
const MODULES: &str = "/t/acme/admin/v1/realms/main/extension-modules";
const EXTENSIONS: &str = "/t/acme/admin/v1/realms/main/extensions";
const OPERATOR: &str = "operator";
const SECRET: &str = "operator-secret";
const NAME: &str = "acme-mapper";

/// A server and a token of a client whose service account administers `acme/main`.
struct Server {
    app: Router,
    token: String,
}

fn enabled(config: ComponentsConfig) -> ComponentsConfig {
    ComponentsConfig {
        realms: RealmComponentsConfig {
            enabled: true,
            ..config.realms
        },
        ..config
    }
}

fn config(configure_components: impl FnOnce(ComponentsConfig) -> ComponentsConfig) -> ServerConfig {
    ServerConfig {
        components: configure_components(ComponentsConfig::default()),
        ..ServerConfig::default()
    }
}

/// The state of an instance over `store`, running the components realms install as `config`
/// says.
fn state(store: Arc<dyn Store>, config: ServerConfig) -> AppState {
    let extensions = configure(&config, &[]).unwrap();
    let shares = Arc::new(StoredShares::new(Arc::clone(&store), config.limits));
    let realms = components::realms(&config, &extensions, shares).unwrap();
    AppState::new(store, config)
        .with_realm_components(realms)
        .with_extensions(extensions)
}

fn instance(store: Arc<dyn Store>, config: ServerConfig) -> Router {
    app(state(store, config))
}

/// The admin path of `acme/main` ending in `suffix`.
fn realm_path(suffix: &str) -> String {
    format!("/t/{TENANT}/admin/v1/realms/{REALM}/{suffix}")
}

/// The tenant `tenant` with the realm `main`, whose client [`OPERATOR`] has a service account
/// administering it.
async fn provision(store: &dyn Store, tenant: &str) -> Realm {
    let now = Timestamp::now();
    let tenant = Tenant::new(TenantId::generate(), tenant.parse().unwrap(), now);
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), now)
        .await
        .unwrap();
    let (tenant, realm) = provision_tenant(store, tenant, realm_id, REALM.parse().unwrap(), keys)
        .await
        .unwrap();
    let ctx = realm.context();
    let tx = store.begin(tenant.context()).await.unwrap();
    let client = tx
        .clients()
        .create(
            Client::new(ClientId::generate(), ctx, OPERATOR.parse().unwrap())
                .with_oidc(OidcSettings {
                    grant_types: BTreeSet::from([GrantType::ClientCredentials]),
                    ..OidcSettings::default()
                })
                .with_full_scope()
                .with_scope(
                    built_in_scope(realm.id, scope::ADMIN_API),
                    ScopeBinding::Default,
                )
                .with_authentication(ClientAuthentication::ClientSecret(ClientSecret::new(
                    StoredSecret {
                        hash: hash_secret(SECRET),
                        expires_at: None,
                    },
                ))),
        )
        .await
        .unwrap();
    let account = tx
        .users()
        .create(
            User::new(
                UserId::generate(),
                ctx,
                format!("service-account-{OPERATOR}").parse().unwrap(),
                now,
            )
            .with_origin(UserOrigin::ServiceAccount(client.id)),
        )
        .await
        .unwrap();
    tx.users()
        .grant_role(
            ctx,
            account.id,
            built_in_client_role(
                realm.id,
                management::CLIENT_ID,
                management::role::REALM_ADMIN,
            ),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    realm
}

/// What the token endpoint of `tenant/main` answers `client`'s client credentials grant.
async fn token_response(
    app: &Router,
    tenant: &str,
    client: &str,
    secret: &str,
) -> (StatusCode, Value) {
    let form = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            (param::GRANT_TYPE, grant_type::CLIENT_CREDENTIALS),
            (param::CLIENT_ID, client),
            (param::CLIENT_SECRET, secret),
        ])
        .finish();
    send(
        app,
        Request::post(format!(
            "/t/{tenant}/realms/{REALM}/protocol/openid-connect/token"
        ))
        .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
        .body(Body::from(form))
        .unwrap(),
    )
    .await
}

/// The admin of `acme/main` on `app`.
async fn administered(app: Router) -> Server {
    let (status, body) = token_response(&app, TENANT, OPERATOR, SECRET).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    Server {
        app,
        token: body["access_token"].as_str().unwrap().to_owned(),
    }
}

/// The tenant `acme` on a server of its own, running the components realms install as
/// `configure` says.
async fn server(configure_components: impl FnOnce(ComponentsConfig) -> ComponentsConfig) -> Server {
    let store = open_store(&StorageConfig::Memory, None).await.unwrap();
    provision(store.as_ref(), TENANT).await;
    administered(instance(store, config(configure_components))).await
}

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

impl Server {
    async fn call(
        &self,
        method: Method,
        uri: &str,
        body: Option<(MediaType, Vec<u8>)>,
    ) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(AUTHORIZATION, format!("Bearer {}", self.token));
        let request = match body {
            Some((media, bytes)) => request
                .header(CONTENT_TYPE, media.as_str())
                .body(Body::from(bytes)),
            None => request.body(Body::empty()),
        }
        .unwrap();
        send(&self.app, request).await
    }

    async fn upload(&self, bytes: Vec<u8>) -> (StatusCode, Value) {
        self.call(Method::POST, MODULES, Some((MediaType::Wasm, bytes)))
            .await
    }

    async fn json(&self, method: Method, uri: &str, body: &Value) -> (StatusCode, Value) {
        self.call(
            method,
            uri,
            Some((MediaType::Json, body.to_string().into_bytes())),
        )
        .await
    }

    async fn get(&self, uri: &str) -> (StatusCode, Value) {
        self.call(Method::GET, uri, None).await
    }

    /// Uploads the test component and installs it as [`NAME`] with `settings`.
    async fn install(&self, settings: &Value) {
        let (status, uploaded) = self.upload(fixture().await).await;
        assert_eq!(status, StatusCode::CREATED, "{uploaded}");
        let hash = uploaded["hash"].as_str().unwrap();
        let (status, body) = self
            .json(
                Method::POST,
                EXTENSIONS,
                &installation(NAME, hash, settings),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }

    /// Changes the installation [`NAME`] to `enabled` with `settings`.
    async fn reinstall(&self, enabled: bool, settings: &Value) {
        let (_, installed) = self.get(&extension(NAME)).await;
        let (status, body) = self
            .json(
                Method::PUT,
                &extension(NAME),
                &json!({"name": NAME, "module": installed["module"], "enabled": enabled, "settings": settings}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}

async fn fixture() -> Vec<u8> {
    tokio::fs::read(FIXTURE).await.unwrap()
}

fn installation(name: &str, module: &str, settings: &Value) -> Value {
    json!({"name": name, "module": module, "settings": settings})
}

fn module(hash: &str) -> String {
    format!("{MODULES}/{hash}")
}

fn extension(name: &str) -> String {
    format!("{EXTENSIONS}/{name}")
}
