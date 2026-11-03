#![cfg(feature = "wasm")]

use std::collections::BTreeSet;

use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Method, Request, StatusCode};
use chrono::Utc;
use http_body_util::BodyExt;
use kc_core::{built_in_client_role, built_in_scope, default_keys, provision_tenant};
use kc_crypto::{fingerprint, hash_secret};
use kc_media::MediaType;
use kc_model::vocabulary::{grant_type, management, scope};
use kc_model::{
    Client, ClientAuthentication, ClientId, ClientSecret, GrantType, OidcSettings, RealmId,
    ScopeBinding, StoredSecret, Tenant, TenantId, User, UserId, UserOrigin,
};
use kc_oidc::vocabulary::param;
use kc_server::components;
use kc_server::config::{ComponentsConfig, RealmComponentsConfig, StorageConfig};
use kc_server::extension::configure;
use kc_server::{AppState, ServerConfig, app, open_store};
use serde_json::{Value, json};
use tower::ServiceExt;

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../kc-wasm/tests/fixtures/test-mapper.wasm"
);
const TOKEN_ENDPOINT: &str = "/t/acme/realms/main/protocol/openid-connect/token";
const MODULES: &str = "/t/acme/admin/v1/realms/main/extension-modules";
const EXTENSIONS: &str = "/t/acme/admin/v1/realms/main/extensions";
const TENANT: &str = "acme";
const REALM: &str = "main";
const OPERATOR: &str = "operator";
const SECRET: &str = "operator-secret";
const NAME: &str = "acme-mapper";
const API_KEY: &str = "an api key of acme";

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

/// The tenant `acme` whose realm `main` has a client whose service account administers it, on
/// a server running the components realms install as `configure` says.
async fn server(configure_components: impl FnOnce(ComponentsConfig) -> ComponentsConfig) -> Server {
    let config = ServerConfig {
        components: configure_components(ComponentsConfig::default()),
        ..ServerConfig::default()
    };
    let extensions = configure(&config, &[]).unwrap();
    let realm_components = components::realms(&config.components, &extensions).unwrap();
    let store = open_store(&StorageConfig::Memory, None).await.unwrap();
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
    let app = app(AppState::new(store, config)
        .with_realm_components(realm_components)
        .with_extensions(extensions));
    let form = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            (param::GRANT_TYPE, grant_type::CLIENT_CREDENTIALS),
            (param::CLIENT_ID, OPERATOR),
            (param::CLIENT_SECRET, SECRET),
        ])
        .finish();
    let (status, body) = send(
        &app,
        Request::post(TOKEN_ENDPOINT)
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .body(Body::from(form))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    Server {
        app,
        token: body["access_token"].as_str().unwrap().to_owned(),
    }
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

#[tokio::test]
async fn a_realm_installs_an_uploaded_component() {
    let server = server(enabled).await;
    let bytes = fixture().await;
    let hash = fingerprint(&bytes);

    let (status, uploaded) = server.upload(bytes.clone()).await;

    assert_eq!(status, StatusCode::CREATED, "{uploaded}");
    assert_eq!(uploaded["hash"], hash);
    assert_eq!(uploaded["size"], bytes.len());
    assert_eq!(uploaded["name"], "test-mapper");
    assert_eq!(uploaded["version"], "0.1.0");
    assert_eq!(
        uploaded["points"],
        json!([
            "protocol-mapper",
            "idp-mapper",
            "profile-validator",
            "event-sink"
        ])
    );
    assert_eq!(uploaded["hosts"], json!(["127.0.0.1", "*.example.com"]));
    assert_eq!(uploaded["secretSettings"], json!(["apiKey"]));
    assert_eq!(
        uploaded["installationSchema"]["required"],
        json!(["prefix"])
    );
    assert_eq!(server.get(&module(&hash)).await, (StatusCode::OK, uploaded));

    let (status, created) = server
        .json(
            Method::POST,
            EXTENSIONS,
            &installation(NAME, &hash, &json!({"prefix": "acme-", "API_KEY": API_KEY})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(
        created,
        json!({
            "name": NAME,
            "module": hash,
            "enabled": true,
            "settings": {"prefix": "acme-"},
            "secretSettings": ["apiKey"],
        })
    );
    assert!(!created.to_string().contains(API_KEY));
    assert_eq!(
        server.get(EXTENSIONS).await,
        (StatusCode::OK, json!([created]))
    );

    let (status, updated) = server
        .json(
            Method::PUT,
            &extension(NAME),
            &json!({"name": NAME, "module": hash, "enabled": false, "settings": {"prefix": "eu-"}}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["settings"], json!({"prefix": "eu-"}));
    assert_eq!(updated["secretSettings"], json!(["apiKey"]));
    assert_eq!(
        server.get(&extension(NAME)).await,
        (StatusCode::OK, updated)
    );

    let (status, _) = server.call(Method::DELETE, &extension(NAME), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(server.get(&extension(NAME)).await.0, StatusCode::NOT_FOUND);
    assert_eq!(server.get(&module(&hash)).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn installations_are_checked_against_the_component_s_schema() {
    let server = server(enabled).await;
    let (_, uploaded) = server.upload(fixture().await).await;
    let hash = uploaded["hash"].as_str().unwrap();

    let refused = [
        json!({}),
        json!({"prefix": 7}),
        json!({"prefix": "acme-", "colour": "red"}),
        json!({"prefix": "acme-", "apiKey": ["not", "text"]}),
    ];
    let answers = futures::future::join_all(refused.iter().map(|settings| async {
        server
            .json(
                Method::POST,
                EXTENSIONS,
                &installation(NAME, hash, settings),
            )
            .await
    }))
    .await;

    answers
        .iter()
        .zip(&refused)
        .for_each(|((status, body), settings)| {
            assert_eq!(*status, StatusCode::BAD_REQUEST, "{settings}: {body}");
            assert!(
                body["errors"][0]["field"]
                    .as_str()
                    .is_some_and(|field| field.starts_with("settings")),
                "{settings}: {body}"
            );
        });
    assert_eq!(server.get(EXTENSIONS).await, (StatusCode::OK, json!([])));
}

#[tokio::test]
async fn realms_cannot_take_the_names_of_the_server_s_providers() {
    let server = server(enabled).await;
    let (_, uploaded) = server.upload(fixture().await).await;
    let hash = uploaded["hash"].as_str().unwrap();

    for name in ["log", "email", "webhook"] {
        let (status, body) = server
            .json(
                Method::POST,
                EXTENSIONS,
                &installation(name, hash, &json!({"prefix": "acme-"})),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}: {body}");
        assert_eq!(body["errors"][0]["field"], "name", "{name}: {body}");
    }
}

#[tokio::test]
async fn modules_that_are_no_components_or_too_large_are_refused() {
    let server = server(|config| {
        let config = enabled(config);
        ComponentsConfig {
            realms: RealmComponentsConfig {
                module_max_bytes: 4096,
                ..config.realms
            },
            ..config
        }
    })
    .await;

    let (status, body) = server.upload(fixture().await).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.to_string().contains("4096"), "{body}");
    let (status, body) = server.upload(b"\0asm\x0d\0\x01\0garbage".to_vec()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["errors"][0]["field"], "module", "{body}");
    let (status, _) = server
        .call(
            Method::POST,
            MODULES,
            Some((MediaType::Json, b"{}".to_vec())),
        )
        .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

#[tokio::test]
async fn servers_run_no_components_of_realms_unless_enabled() {
    let server = server(|config| config).await;

    let (status, body) = server.upload(fixture().await).await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body.to_string().contains("no components of realms"),
        "{body}"
    );
    assert_eq!(server.get(EXTENSIONS).await, (StatusCode::OK, json!([])));
}
