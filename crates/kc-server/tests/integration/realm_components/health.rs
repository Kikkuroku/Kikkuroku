use std::num::NonZeroU32;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use kc_server::config::{ComponentsConfig, RealmComponentsConfig, StorageConfig};
use kc_server::telemetry::Metrics;
use kc_server::{app, management_app, open_store};
use serde_json::{Value, json};

use super::mappers::{BACKEND, BACKEND_SECRET, backend};
use super::{TENANT, administered, config, provision, send, state, token_response};

/// Components of realms running one call at a time.
fn one_slot(config: ComponentsConfig) -> ComponentsConfig {
    ComponentsConfig {
        realms: RealmComponentsConfig {
            enabled: true,
            concurrency: NonZeroU32::MIN,
            ..config.realms
        },
        ..config
    }
}

#[tokio::test]
async fn calls_waiting_for_a_slot_degrade_the_components_check() {
    let store = open_store(&StorageConfig::Memory, None).await.unwrap();
    let realm = provision(store.as_ref(), TENANT).await;
    backend(store.as_ref(), &realm, "loop").await;
    let state = state(store, config(one_slot));
    let public = app(state.clone());
    administered(public.clone())
        .await
        .install(&json!({"prefix": "acme-"}))
        .await;
    let management = management_app(state.clone(), Metrics::install().unwrap());
    let health = || {
        send(
            &management,
            Request::get("/health").body(Body::empty()).unwrap(),
        )
    };

    state.health_monitor().round(false).await;
    let (_, idle) = health().await;
    assert_eq!(check(&idle)["status"], "UP", "{idle}");

    let token = || token_response(&public, TENANT, BACKEND, BACKEND_SECRET);
    let _ = tokio::join!(token(), token());
    state.health_monitor().round(false).await;

    let (status, report) = health().await;
    assert_eq!(status, StatusCode::OK, "report-only: {report}");
    let components = check(&report);
    assert_eq!(components["status"], "DEGRADED", "{report}");
    assert_eq!(components["gate"], "report");
    assert!(
        components["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("realms 1")),
        "{report}"
    );
    state.health_monitor().round(false).await;
    let (_, again) = health().await;
    assert_eq!(check(&again)["status"], "UP", "counted once: {again}");
}

fn check(report: &Value) -> Value {
    report["checks"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|check| check["name"] == "components")
        .cloned()
        .unwrap_or(Value::Null)
}
