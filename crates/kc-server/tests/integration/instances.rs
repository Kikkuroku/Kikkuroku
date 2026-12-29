//! Several instances over one storage, as behind a load balancer: each follows the
//! invalidations the others publish.

use std::collections::BTreeSet;
use std::future::{self, Future};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::header::CONTENT_TYPE;
use axum::http::{Request, StatusCode};
use futures::stream::{self, StreamExt};
use http_body_util::BodyExt;
use kc_cache::{CacheConfig, CachedStore, InvalidationBus, LocalBus};
use kc_core::{default_keys, new_key, provision_tenant, rotation};
use kc_crypto::{UnverifiedJws, hash_secret};
use kc_media::MediaType;
use kc_model::{
    Client, ClientAuthentication, ClientId, ClientSecret, GrantType, InstanceId, JobName,
    KeyAlgorithm, OidcSettings, RealmContext, RealmId, StoredSecret, Tenant, TenantId, Timestamp,
    User, UserId, UserOrigin,
};
use kc_server::jobs::{self, job};
use kc_server::{AppState, ServerConfig, app};
use kc_storage::Store;
use kc_storage_memory::MemoryStore;
use serde_json::Value;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

const PROTOCOL: &str = "/t/acme/realms/main/protocol/openid-connect";
const CLIENT: &str = "backend";
const SECRET: &str = "backend-secret";
const ATTEMPTS: u32 = 200;
const PAUSE: Duration = Duration::from_millis(10);
const PURGE_EVERY: Duration = Duration::from_millis(20);
const STOP_WITHIN: Duration = Duration::from_secs(5);

/// Whether the instances apply the invalidations of the bus.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Following {
    Bus,
    Nothing,
}

/// Two instances over one storage sharing a bus, as their stores and servers, with the realm
/// `acme/main` and the confidential client [`CLIENT`].
async fn instances(
    following: Following,
) -> ([CachedStore<MemoryStore>; 2], [Router; 2], RealmContext) {
    let storage = MemoryStore::new();
    let bus: Arc<dyn InvalidationBus> = Arc::new(LocalBus::new());
    let stores = [(); 2]
        .map(|()| CachedStore::with_bus(storage.clone(), CacheConfig::default(), Arc::clone(&bus)));
    for store in stores.iter().filter(|_| following == Following::Bus) {
        tokio::spawn(store.apply_invalidations());
    }
    let now = Timestamp::now();
    let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), now);
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), now)
        .await
        .unwrap();
    let (tenant, realm) =
        provision_tenant(&stores[0], tenant, realm_id, "main".parse().unwrap(), keys)
            .await
            .unwrap();
    let tx = stores[0].begin(tenant.context()).await.unwrap();
    let client = tx
        .clients()
        .create(
            Client::new(
                ClientId::generate(),
                realm.context(),
                CLIENT.parse().unwrap(),
            )
            .with_oidc(OidcSettings {
                grant_types: BTreeSet::from([GrantType::ClientCredentials]),
                ..OidcSettings::default()
            })
            .with_authentication(ClientAuthentication::ClientSecret(ClientSecret::new(
                StoredSecret {
                    hash: hash_secret(SECRET),
                    expires_at: None,
                },
            ))),
        )
        .await
        .unwrap();
    tx.users()
        .create(
            User::new(
                UserId::generate(),
                realm.context(),
                ["service-account-", CLIENT].concat().parse().unwrap(),
                now,
            )
            .with_origin(UserOrigin::ServiceAccount(client.id)),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let apps = stores.clone().map(|store| {
        let store: Arc<dyn Store> = Arc::new(store);
        app(AppState::new(store, ServerConfig::default()))
    });
    (stores, apps, realm.context())
}

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

async fn post_form(app: &Router, path: &str, form: String) -> Value {
    let (status, body) = send(
        app,
        Request::post(path)
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .body(Body::from(form))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

async fn token(app: &Router) -> String {
    let form = format!("grant_type=client_credentials&client_id={CLIENT}&client_secret={SECRET}");
    post_form(app, &format!("{PROTOCOL}/token"), form).await["access_token"]
        .as_str()
        .unwrap()
        .to_owned()
}

async fn active(app: &Router, token: &str) -> bool {
    let form = format!("token={token}&client_id={CLIENT}&client_secret={SECRET}");
    post_form(app, &format!("{PROTOCOL}/token/introspect"), form).await["active"] == true
}

async fn published_kids(app: &Router) -> BTreeSet<String> {
    let (status, jwks) = send(
        app,
        Request::get(format!("{PROTOCOL}/certs"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|key| key["kid"].as_str().map(str::to_owned))
        .collect()
}

fn kid(token: &str) -> String {
    UnverifiedJws::parse(token)
        .unwrap()
        .header()
        .kid
        .clone()
        .unwrap()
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

/// Rotates the realm's RS256 key through `store`.
async fn rotate(store: &CachedStore<MemoryStore>, realm: RealmContext) -> String {
    let tx = store.begin(realm.tenant()).await.unwrap();
    let keys = tx.keys().list(realm).await.unwrap();
    let fresh = new_key(realm, KeyAlgorithm::Rs256.into(), Timestamp::now())
        .await
        .unwrap();
    let rotated = rotation(&keys, fresh);
    for retired in rotated.retired {
        tx.keys().update(retired).await.unwrap();
    }
    let created = tx.keys().create(rotated.created).await.unwrap();
    tx.commit().await.unwrap();
    created.kid
}

#[tokio::test]
async fn a_key_rotated_on_one_instance_signs_and_verifies_on_every_instance() {
    let ([first, _], [one, other], realm) = instances(Following::Bus).await;
    let before = token(&one).await;
    assert!(active(&other, &before).await);
    assert!(published_kids(&other).await.contains(&kid(&before)));

    let rotated = rotate(&first, realm).await;
    let after = token(&one).await;
    assert_eq!(
        kid(&after),
        rotated,
        "the rotating instance signs with the new key"
    );
    assert!(
        eventually(|| async { published_kids(&other).await.contains(&rotated) }).await,
        "the other instance publishes the new key"
    );
    assert!(active(&other, &after).await, "and verifies what it signed");
    assert!(
        active(&other, &before).await,
        "tokens of the retired key stay valid"
    );
    let from_other = token(&other).await;
    assert_eq!(kid(&from_other), rotated, "and signs with it too");
}

#[tokio::test]
async fn an_instance_deaf_to_the_bus_keeps_its_cached_keys() {
    let ([first, _], [one, other], realm) = instances(Following::Nothing).await;
    let before = token(&one).await;
    let published = published_kids(&other).await;
    assert!(published.contains(&kid(&before)));

    let rotated = rotate(&first, realm).await;
    let after = token(&one).await;
    assert_eq!(kid(&after), rotated);
    assert_eq!(published_kids(&other).await, published, "cached");
    assert!(
        !active(&other, &after).await,
        "an unknown key verifies nothing"
    );
}

async fn purge_holder(store: &CachedStore<MemoryStore>) -> Option<InstanceId> {
    let sys = store.begin_system().await.unwrap();
    let lease = sys
        .job_leases()
        .get(&JobName::parse(job::PURGE).unwrap())
        .await
        .unwrap();
    sys.rollback().await.unwrap();
    lease.map(|lease| lease.holder)
}

#[tokio::test]
async fn one_instance_purges_and_hands_over_when_it_stops() {
    let ([first, second], _, _) = instances(Following::Bus).await;
    let ids = [InstanceId::generate(), InstanceId::generate()];
    let shutdown = CancellationToken::new();
    let purges = [&first, &second].into_iter().zip(ids).map(|(store, id)| {
        let store: Arc<dyn Store> = Arc::new(store.clone());
        jobs::spawn_purge(store, id, PURGE_EVERY, shutdown.clone())
    });
    let purges: Vec<_> = purges.collect();
    assert!(
        eventually(|| async { purge_holder(&first).await.is_some() }).await,
        "an instance took the purge"
    );
    let holder = purge_holder(&first).await.unwrap();
    assert!(ids.contains(&holder));
    tokio::time::sleep(PURGE_EVERY * 5).await;
    assert_eq!(purge_holder(&second).await, Some(holder), "and kept it");

    shutdown.cancel();
    for purge in purges {
        tokio::time::timeout(STOP_WITHIN, purge)
            .await
            .unwrap()
            .unwrap();
    }
    assert_eq!(purge_holder(&first).await, None, "released on shutdown");
}
