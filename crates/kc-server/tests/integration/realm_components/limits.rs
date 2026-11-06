use std::num::NonZeroU64;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use kc_model::{Limit, TenantLimits};
use kc_server::config::StorageConfig;
use kc_server::open_store;
use kc_storage::Store;
use serde_json::json;
use tower::ServiceExt;

use super::{NAME, TENANT, administered, config, enabled, instance, provision};

async fn answer(app: &Router) -> StatusCode {
    let uri = format!("/t/{TENANT}/realms/main/ext/{NAME}/hello");
    let request = Request::get(uri).body(Body::empty()).unwrap();
    app.clone().oneshot(request).await.unwrap().status()
}

/// Gives the tenant `memory_mib` for each instance of its components.
async fn limit_memory(store: &dyn Store, memory_mib: Option<Limit<NonZeroU64>>) {
    let sys = store.begin_system().await.unwrap();
    let tenant = sys
        .tenants()
        .get_by_name(&TENANT.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    let limits = TenantLimits {
        extension_memory_mib: memory_mib,
        ..tenant.limits
    };
    sys.tenants()
        .update(kc_model::Tenant { limits, ..tenant })
        .await
        .unwrap();
    sys.commit().await.unwrap();
}

#[tokio::test]
async fn a_tenant_s_components_run_within_its_limits_as_they_stand() {
    let store = open_store(&StorageConfig::Memory, None).await.unwrap();
    provision(store.as_ref(), TENANT).await;
    let app = instance(Arc::clone(&store), config(enabled));
    administered(app.clone())
        .await
        .install(&json!({"prefix": "acme-"}))
        .await;
    assert_eq!(answer(&app).await, StatusCode::OK);

    limit_memory(store.as_ref(), NonZeroU64::new(1).map(Limit::At)).await;
    assert_eq!(
        answer(&app).await,
        StatusCode::BAD_GATEWAY,
        "the component needs more than 1 MiB to start"
    );
    limit_memory(store.as_ref(), Some(Limit::Unlimited)).await;
    assert_eq!(answer(&app).await, StatusCode::OK);
}
