//! Request rates per tenant: the server's defaults, each tenant's own limits, and changes that
//! every instance applies at once.

use std::num::NonZeroU32;
use std::sync::Arc;

use axum::Router;
use axum::http::StatusCode;
use axum::http::header::RETRY_AFTER;
use chrono::Utc;
use kc_cache::{CacheConfig, CachedStore, InvalidationBus, LocalBus};
use kc_core::{default_keys, provision_tenant};
use kc_model::{Limit, RealmId, RequestRate, Tenant, TenantId, TenantLimits};
use kc_server::config::LimitsConfig;
use kc_server::{AppState, ServerConfig, app};
use kc_storage::Store;
use kc_storage_memory::MemoryStore;

use crate::pages::{get, send};

const DISCOVERY: &str = "/t/acme/realms/main/.well-known/openid-configuration";
const ADMIN_REALMS: &str = "/t/acme/admin/v1/realms";
const OTHER_DISCOVERY: &str = "/t/globex/realms/main/.well-known/openid-configuration";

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
    async fn new(limits: LimitsConfig) -> Self {
        let storage = MemoryStore::new();
        for name in ["acme", "globex"] {
            let tenant = Tenant::new(TenantId::generate(), name.parse().unwrap(), Utc::now());
            let realm_id = RealmId::generate();
            let keys = default_keys(tenant.context().realm(realm_id), Utc::now())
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
    let cluster = Cluster::new(LimitsConfig::default()).await;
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
    let cluster = Cluster::new(LimitsConfig {
        realm_requests: Some(rate(1, 1)),
        admin_requests: Some(rate(1, 1)),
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
