use std::collections::BTreeMap;
use std::future::{self, Future};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::{Method, StatusCode};
use futures::stream::{self, StreamExt};
use kc_cache::{CacheConfig, CachedStore, InvalidationBus, LocalBus};
use kc_crypto::{UnverifiedJws, hash_secret};
use kc_model::{
    Client, ClientAuthentication, ClientId, ClientSecret, CustomMapping, GrantType, Mapping,
    OidcSettings, ProtocolMapper, Realm, StoredSecret, StringMap, Timestamp, TokenTarget, User,
    UserId, UserOrigin,
};
use kc_server::config::StorageConfig;
use kc_server::open_store;
use kc_server::telemetry::Metrics;
use kc_storage::Store;
use kc_storage_memory::MemoryStore;
use serde_json::{Value, json};

use super::{
    NAME, TENANT, administered, config, enabled, extension, instance, provision, token_response,
};

const OTHER_TENANT: &str = "beta";
pub(super) const BACKEND: &str = "backend";
pub(super) const BACKEND_SECRET: &str = "backend-secret";
const API_KEY: &str = "an api key of acme";
const ATTEMPTS: u32 = 200;
const PAUSE: Duration = Duration::from_millis(10);

/// The client [`BACKEND`] of `realm`, whose access tokens the realm's mapper [`NAME`] maps with
/// `behaviour`; its service account is in the team `red`.
pub(super) async fn backend(store: &dyn Store, realm: &Realm, behaviour: &str) {
    let mapper = ProtocolMapper::new(
        Mapping::Custom(CustomMapping {
            provider: NAME.parse().unwrap(),
            config: StringMap::from([("behaviour".to_owned(), behaviour.to_owned())]),
        }),
        [TokenTarget::AccessToken],
    );
    let client = Client {
        protocol_mappers: BTreeMap::from([(NAME.parse().unwrap(), mapper)]),
        ..Client::new(
            ClientId::generate(),
            realm.context(),
            BACKEND.parse().unwrap(),
        )
        .with_oidc(OidcSettings {
            grant_types: [GrantType::ClientCredentials].into(),
            ..OidcSettings::default()
        })
        .with_authentication(ClientAuthentication::ClientSecret(ClientSecret::new(
            StoredSecret {
                hash: hash_secret(BACKEND_SECRET),
                expires_at: None,
            },
        )))
    };
    let tx = store.begin(realm.context().tenant()).await.unwrap();
    let client = tx.clients().create(client).await.unwrap();
    tx.users()
        .create(
            User::new(
                UserId::generate(),
                realm.context(),
                format!("service-account-{BACKEND}").parse().unwrap(),
                Timestamp::now(),
            )
            .with_origin(UserOrigin::ServiceAccount(client.id))
            .with_attribute("team", ["red".to_owned()]),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

/// The claims of the access token `app` issues [`BACKEND`] of `tenant/main`, or the error.
async fn mapped(app: &Router, tenant: &str) -> (StatusCode, Value) {
    let (status, body) = token_response(app, tenant, BACKEND, BACKEND_SECRET).await;
    let claims = body["access_token"].as_str().map_or(body.clone(), |token| {
        serde_json::from_slice(UnverifiedJws::parse(token).unwrap().untrusted_payload()).unwrap()
    });
    (status, claims)
}

async fn team(app: &Router, tenant: &str) -> Value {
    let (status, claims) = mapped(app, tenant).await;
    assert_eq!(status, StatusCode::OK, "{claims}");
    claims["team"].clone()
}

/// Whether `probe` holds within [`ATTEMPTS`] tries [`PAUSE`] apart.
async fn eventually<F: Future<Output = bool>>(probe: impl Fn() -> F) -> bool {
    stream::iter(0..ATTEMPTS)
        .then(|_| async {
            tokio::time::sleep(PAUSE).await;
            probe().await
        })
        .any(future::ready)
        .await
}

#[tokio::test]
async fn a_realm_s_component_maps_the_tokens_of_its_clients() {
    let store = open_store(&StorageConfig::Memory, None).await.unwrap();
    let realm = provision(store.as_ref(), TENANT).await;
    backend(store.as_ref(), &realm, "claim").await;
    let admin = administered(instance(Arc::clone(&store), config(enabled))).await;
    assert_eq!(team(&admin.app, TENANT).await, Value::Null, "not installed");

    admin
        .install(&json!({"prefix": "acme-", "apiKey": API_KEY}))
        .await;
    let (status, claims) = mapped(&admin.app, TENANT).await;
    assert_eq!(status, StatusCode::OK, "{claims}");
    assert_eq!(claims["team"], "acme-red");
    assert_eq!(
        claims["keyed"], true,
        "the secret setting reached the component"
    );
    assert!(
        claims["aud"].to_string().contains("test-audience"),
        "{claims}"
    );

    admin.reinstall(true, &json!({"prefix": "eu-"})).await;
    let (_, claims) = mapped(&admin.app, TENANT).await;
    assert_eq!(claims["team"], "eu-red");
    assert_eq!(claims["keyed"], true, "the secret was kept");

    admin.reinstall(false, &json!({"prefix": "eu-"})).await;
    assert_eq!(team(&admin.app, TENANT).await, Value::Null, "disabled");
    admin.reinstall(true, &json!({"prefix": "eu-"})).await;
    assert_eq!(team(&admin.app, TENANT).await, "eu-red");
    let (status, _) = admin.call(Method::DELETE, &extension(NAME), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(team(&admin.app, TENANT).await, Value::Null, "removed");
}

#[tokio::test]
async fn a_failing_realm_component_fails_the_token_request() {
    let store = open_store(&StorageConfig::Memory, None).await.unwrap();
    let realm = provision(store.as_ref(), TENANT).await;
    backend(store.as_ref(), &realm, "fail").await;
    let metrics = Metrics::install().unwrap();
    let admin = administered(instance(Arc::clone(&store), config(enabled))).await;
    admin.install(&json!({"prefix": "acme-"})).await;

    let (status, body) = mapped(&admin.app, TENANT).await;

    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["error"], "server_error");
    assert_eq!(body["error_description"], "a protocol mapper failed");
    let exposition = metrics.render();
    assert!(
        exposition.lines().any(|line| {
            line.starts_with("kc_component_calls_total")
                && [
                    r#"origin="realm""#,
                    r#"point="protocol-mapper""#,
                    r#"outcome="unavailable""#,
                ]
                .iter()
                .all(|label| line.contains(label))
        }),
        "the failed call is counted"
    );
}

#[tokio::test]
async fn tenants_run_their_own_installations_of_a_module() {
    let store = open_store(&StorageConfig::Memory, None).await.unwrap();
    let acme = provision(store.as_ref(), TENANT).await;
    let beta = provision(store.as_ref(), OTHER_TENANT).await;
    backend(store.as_ref(), &acme, "claim").await;
    backend(store.as_ref(), &beta, "claim").await;
    let app = instance(Arc::clone(&store), config(enabled));
    let admin = administered(app.clone()).await;

    admin.install(&json!({"prefix": "acme-"})).await;

    assert_eq!(team(&app, TENANT).await, "acme-red");
    assert_eq!(
        team(&app, OTHER_TENANT).await,
        Value::Null,
        "the name means nothing in another tenant"
    );
}

#[tokio::test]
async fn every_instance_runs_what_a_realm_installs_on_one() {
    let storage = MemoryStore::new();
    let bus: Arc<dyn InvalidationBus> = Arc::new(LocalBus::new());
    let stores = [(); 2]
        .map(|()| CachedStore::with_bus(storage.clone(), CacheConfig::default(), Arc::clone(&bus)));
    for store in &stores {
        tokio::spawn(store.apply_invalidations());
    }
    let realm = provision(&stores[0], TENANT).await;
    backend(&stores[0], &realm, "claim").await;
    let [first, second] = stores.map(|store| {
        let store: Arc<dyn Store> = Arc::new(store);
        instance(store, config(enabled))
    });
    let admin = administered(first).await;
    assert_eq!(team(&second, TENANT).await, Value::Null, "not installed");

    admin.install(&json!({"prefix": "acme-"})).await;
    assert!(eventually(|| async { team(&second, TENANT).await == "acme-red" }).await);
    admin.reinstall(true, &json!({"prefix": "eu-"})).await;
    assert!(eventually(|| async { team(&second, TENANT).await == "eu-red" }).await);
    admin.reinstall(false, &json!({"prefix": "eu-"})).await;
    assert!(eventually(|| async { team(&second, TENANT).await == Value::Null }).await);
}
