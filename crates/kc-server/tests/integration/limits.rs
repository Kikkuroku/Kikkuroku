//! Request rates per tenant: the server's defaults, each tenant's own limits, and changes that
//! every instance applies at once.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{
    ACCESS_CONTROL_REQUEST_METHOD, AUTHORIZATION, CONTENT_TYPE, ORIGIN, RETRY_AFTER,
};
use axum::http::{Request, StatusCode};
use kc_cache::{CacheConfig, CachedStore, InvalidationBus, LocalBus};
use kc_core::{built_in_client_role, built_in_scope, default_keys, provision_tenant};
use kc_crypto::hash_secret;
use kc_media::MediaType;
use kc_model::vocabulary::{management, scope};
use kc_model::{
    Client, ClientAuthentication, ClientId, ClientSecret, GrantType, Limit, OidcSettings, RealmId,
    RequestRate, ScopeBinding, StoredSecret, Tenant, TenantId, TenantLimits, Timestamp, User,
    UserId, UserOrigin,
};
use kc_server::{AppState, ServerConfig, app};
use kc_storage::Store;
use kc_storage_memory::MemoryStore;
use serde_json::Value;

use crate::pages::{get, send};

const DISCOVERY: &str = "/t/acme/realms/main/.well-known/openid-configuration";
const ADMIN_REALMS: &str = "/t/acme/admin/v1/realms";
const ADMIN_REALM: &str = "/t/acme/admin/v1/realms/main";
const OTHER_DISCOVERY: &str = "/t/globex/realms/main/.well-known/openid-configuration";
const TOKEN: &str = "/t/acme/realms/main/protocol/openid-connect/token";
const AUTOMATION: &str = "automation";
const SECRET: &str = "automation-secret";

fn rate(per_second: u32, burst: u32) -> Limit<RequestRate> {
    Limit::At(RequestRate {
        per_second: NonZeroU32::new(per_second).unwrap(),
        burst: NonZeroU32::new(burst).unwrap(),
    })
}

/// Instances over one storage with the tenants `acme` and `globex`, each with a realm `main`.
struct Cluster {
    storage: MemoryStore,
    bus: Arc<dyn InvalidationBus>,
    config: ServerConfig,
}

impl Cluster {
    async fn new(limits: TenantLimits) -> Self {
        let storage = MemoryStore::new();
        for name in ["acme", "globex"] {
            let tenant = Tenant::new(
                TenantId::generate(),
                name.parse().unwrap(),
                Timestamp::now(),
            );
            let realm_id = RealmId::generate();
            let keys = default_keys(tenant.context().realm(realm_id), Timestamp::now())
                .await
                .unwrap();
            provision_tenant(&storage, tenant, realm_id, "main".parse().unwrap(), keys)
                .await
                .unwrap();
        }
        Self {
            storage,
            bus: Arc::new(LocalBus::new()),
            config: ServerConfig {
                limits,
                ..ServerConfig::default()
            },
        }
    }

    /// A new instance, its store following the others' invalidations.
    fn instance(&self) -> (Arc<CachedStore<MemoryStore>>, Router) {
        let store = Arc::new(CachedStore::with_bus(
            self.storage.clone(),
            CacheConfig::default(),
            Arc::clone(&self.bus),
        ));
        tokio::spawn(store.apply_invalidations());
        let router = app(AppState::new(store.clone(), self.config.clone()));
        (store, router)
    }
}

/// Sets `acme`'s limits through `store`, as the admin API does.
async fn limit_acme(store: &dyn Store, limits: TenantLimits) {
    let sys = store.begin_system().await.unwrap();
    let acme = sys
        .tenants()
        .get_by_name(&"acme".parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    sys.tenants()
        .update(acme.with_limits(limits))
        .await
        .unwrap();
    sys.commit().await.unwrap();
}

async fn statuses(router: &Router, path: &str, count: usize) -> Vec<StatusCode> {
    let mut statuses = Vec::new();
    for _ in 0..count {
        statuses.push(send(router, get(path, &[])).await.status);
    }
    statuses
}

#[tokio::test]
async fn a_tenant_s_new_limits_apply_at_once_on_every_instance() {
    let cluster = Cluster::new(TenantLimits::default()).await;
    let (first, _) = cluster.instance();
    let (_, second) = cluster.instance();
    assert_eq!(
        statuses(&second, DISCOVERY, 5).await,
        [StatusCode::OK; 5],
        "unlimited by default"
    );

    limit_acme(
        first.as_ref(),
        TenantLimits {
            realm_requests: Some(rate(1, 2)),
            realm_requests_per_address: Some(Limit::Unlimited),
            ..TenantLimits::default()
        },
    )
    .await;
    tokio::task::yield_now().await;
    assert_eq!(
        statuses(&second, DISCOVERY, 3).await,
        [
            StatusCode::OK,
            StatusCode::OK,
            StatusCode::TOO_MANY_REQUESTS
        ]
    );
    let refused = send(&second, get(DISCOVERY, &[])).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.headers[RETRY_AFTER], "1");
    assert_eq!(
        statuses(&second, OTHER_DISCOVERY, 3).await,
        [StatusCode::OK; 3],
        "another tenant keeps its own rate"
    );

    limit_acme(
        first.as_ref(),
        TenantLimits {
            realm_requests: Some(Limit::Unlimited),
            ..TenantLimits::default()
        },
    )
    .await;
    tokio::task::yield_now().await;
    assert_eq!(
        statuses(&second, DISCOVERY, 3).await,
        [StatusCode::OK; 3],
        "lifted without a restart"
    );
}

#[tokio::test]
async fn the_server_s_defaults_apply_unless_a_tenant_has_its_own() {
    let cluster = Cluster::new(TenantLimits {
        realm_requests: Some(rate(1, 1)),
        admin_requests: Some(rate(1, 1)),
        ..TenantLimits::default()
    })
    .await;
    let (store, router) = cluster.instance();
    assert_eq!(
        statuses(&router, OTHER_DISCOVERY, 2).await,
        [StatusCode::OK, StatusCode::TOO_MANY_REQUESTS]
    );
    let admin = statuses(&router, ADMIN_REALMS, 2).await;
    assert_ne!(admin[0], StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(admin[1], StatusCode::TOO_MANY_REQUESTS, "the admin API");

    limit_acme(
        store.as_ref(),
        TenantLimits {
            realm_requests: Some(Limit::Unlimited),
            ..TenantLimits::default()
        },
    )
    .await;
    assert_eq!(statuses(&router, DISCOVERY, 3).await, [StatusCode::OK; 3]);
}

/// An access token of `acme`'s client `automation`, whose service account is a realm admin.
async fn admin_token(store: &dyn Store, router: &Router) -> String {
    let sys = store.begin_system().await.unwrap();
    let acme = sys
        .tenants()
        .get_by_name(&"acme".parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    sys.rollback().await.unwrap();
    let tx = store.begin(acme.context()).await.unwrap();
    let realm = tx
        .realms()
        .get_by_name(&"main".parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    let ctx = realm.context();
    let client = tx
        .clients()
        .create(
            Client::new(ClientId::generate(), ctx, AUTOMATION.parse().unwrap())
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
                format!("service-account-{AUTOMATION}").parse().unwrap(),
                Timestamp::now(),
            )
            .with_origin(UserOrigin::ServiceAccount(client.id)),
        )
        .await
        .unwrap();
    let realm_admin = built_in_client_role(
        realm.id,
        management::CLIENT_ID,
        management::role::REALM_ADMIN,
    );
    tx.users()
        .grant_role(ctx, account.id, realm_admin)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let form =
        format!("grant_type=client_credentials&client_id={AUTOMATION}&client_secret={SECRET}");
    let issued = send(
        router,
        Request::post(TOKEN)
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .body(Body::from(form))
            .unwrap(),
    )
    .await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    let body: Value = serde_json::from_str(&issued.body).unwrap();
    body["access_token"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn unauthenticated_requests_do_not_use_up_the_admins_rate() {
    let cluster = Cluster::new(TenantLimits {
        admin_requests: Some(rate(1, 1)),
        ..TenantLimits::default()
    })
    .await;
    let (store, router) = cluster.instance();
    let token = admin_token(store.as_ref(), &router).await;
    let anonymous = statuses(&router, ADMIN_REALM, 3).await;
    assert_eq!(
        anonymous,
        [
            StatusCode::UNAUTHORIZED,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::TOO_MANY_REQUESTS
        ]
    );
    let administered = || async {
        send(
            &router,
            Request::get(ADMIN_REALM)
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .status
    };
    assert_eq!(
        administered().await,
        StatusCode::OK,
        "the anonymous requests counted against their address"
    );
    assert_eq!(
        administered().await,
        StatusCode::TOO_MANY_REQUESTS,
        "authenticated ones against the tenant"
    );
}

const UI_ORIGIN: &str = "https://admin.example";

/// Requests nobody authenticated that the admin API answered with something other than 401
/// when it told anonymous requests by that status.
fn anonymous_requests() -> [(&'static str, Request<Body>); 3] {
    [
        (
            "a method the path does not serve",
            Request::patch(ADMIN_REALMS).body(Body::empty()).unwrap(),
        ),
        (
            "a realm name that is none",
            Request::get("/t/acme/admin/v1/realms/my%20realm")
                .body(Body::empty())
                .unwrap(),
        ),
        (
            "a preflight of the admin UI",
            Request::options(ADMIN_REALM)
                .header(ORIGIN, UI_ORIGIN)
                .header(ACCESS_CONTROL_REQUEST_METHOD, "GET")
                .body(Body::empty())
                .unwrap(),
        ),
    ]
}

#[tokio::test]
async fn anonymous_requests_use_up_no_admin_rate_whatever_their_answer() {
    for index in 0..anonymous_requests().len() {
        let mut cluster = Cluster::new(TenantLimits {
            admin_requests: Some(rate(1, 1)),
            ..TenantLimits::default()
        })
        .await;
        cluster.config.admin.ui = serde_json::from_value(serde_json::json!({
            "redirect_uris": [format!("{UI_ORIGIN}/callback")]
        }))
        .unwrap();
        let (store, router) = cluster.instance();
        let token = admin_token(store.as_ref(), &router).await;
        let mut answers = Vec::new();
        for _ in 0..3 {
            let (_, request) = anonymous_requests().into_iter().nth(index).unwrap();
            answers.push(send(&router, request).await.status);
        }
        let (what, _) = anonymous_requests().into_iter().nth(index).unwrap();
        assert_ne!(answers[0], StatusCode::TOO_MANY_REQUESTS, "{what}");
        assert_eq!(
            answers[1..],
            [StatusCode::TOO_MANY_REQUESTS; 2],
            "{what}: counted against the address"
        );
        let administered = send(
            &router,
            Request::get(ADMIN_REALM)
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(administered.status, StatusCode::OK, "{what}");
    }
}

#[tokio::test]
async fn authenticated_requests_count_against_the_tenant_whatever_their_answer() {
    let cluster = Cluster::new(TenantLimits {
        admin_requests: Some(rate(1, 1)),
        ..TenantLimits::default()
    })
    .await;
    let (store, router) = cluster.instance();
    let token = admin_token(store.as_ref(), &router).await;
    let asked = |path: String| {
        let (router, token) = (router.clone(), token.clone());
        async move {
            let request = Request::get(&path)
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap();
            send(&router, request).await.status
        }
    };
    let missing = format!("{ADMIN_REALM}/users/{}", UserId::generate());
    assert_eq!(asked(missing).await, StatusCode::NOT_FOUND);
    assert_eq!(
        asked(ADMIN_REALM.to_owned()).await,
        StatusCode::TOO_MANY_REQUESTS
    );
}

const PORT: u16 = 50_000;

/// `request` as sent from `address`.
fn from(address: &str, mut request: Request<Body>) -> Request<Body> {
    let peer = SocketAddr::new(address.parse().unwrap(), PORT);
    request.extensions_mut().insert(ConnectInfo(peer));
    request
}

/// What a flood is made of, and one request of it.
type Flood = (&'static str, fn() -> Request<Body>);

/// Requests one address floods a tenant's realm routes with, none of them authenticated.
fn floods() -> [Flood; 3] {
    [
        ("discovery", || get(DISCOVERY, &[])),
        ("a realm that does not exist", || {
            get("/t/acme/realms/none/protocol/openid-connect/certs", &[])
        }),
        ("a method the path does not serve", || {
            Request::delete(TOKEN).body(Body::empty()).unwrap()
        }),
    ]
}

#[tokio::test]
async fn one_address_cannot_use_up_the_tenant_s_realm_rate() {
    for (what, request) in floods() {
        let cluster = Cluster::new(TenantLimits {
            realm_requests: Some(rate(1, 4)),
            ..TenantLimits::default()
        })
        .await;
        let (_, router) = cluster.instance();
        let mut answers = Vec::new();
        for _ in 0..8 {
            answers.push(send(&router, from("203.0.113.7", request())).await.status);
        }
        let refused = answers
            .iter()
            .filter(|status| **status == StatusCode::TOO_MANY_REQUESTS)
            .count();
        assert_eq!(
            refused, 6,
            "{what}: half of the tenant's burst each, {answers:?}"
        );
        for other in ["203.0.113.8", "2001:db8:1::1"] {
            let served = send(&router, from(other, get(DISCOVERY, &[]))).await;
            assert_eq!(served.status, StatusCode::OK, "{what}: {other}");
        }
        let neighbour = send(&router, from("2001:db8:1::2", get(DISCOVERY, &[]))).await;
        assert_eq!(
            neighbour.status,
            StatusCode::TOO_MANY_REQUESTS,
            "{what}: the tenant's own rate still holds"
        );
    }
}

#[tokio::test]
async fn an_address_s_own_limit_applies_instead_of_its_half() {
    let cluster = Cluster::new(TenantLimits {
        realm_requests: Some(rate(1, 4)),
        realm_requests_per_address: Some(rate(1, 1)),
        ..TenantLimits::default()
    })
    .await;
    let (store, router) = cluster.instance();
    let asked = |address: &'static str| {
        let router = router.clone();
        async move {
            send(&router, from(address, get(DISCOVERY, &[])))
                .await
                .status
        }
    };
    assert_eq!(asked("203.0.113.7").await, StatusCode::OK);
    assert_eq!(asked("203.0.113.7").await, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(asked("203.0.113.8").await, StatusCode::OK);

    limit_acme(
        store.as_ref(),
        TenantLimits {
            realm_requests_per_address: Some(Limit::Unlimited),
            ..TenantLimits::default()
        },
    )
    .await;
    assert_eq!(
        asked("203.0.113.7").await,
        StatusCode::OK,
        "the tenant's own limit, applied at once"
    );
}
