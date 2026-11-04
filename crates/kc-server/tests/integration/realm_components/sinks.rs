use std::sync::Arc;

use axum::http::{Method, StatusCode};
use kc_server::app;
use kc_server::config::{ComponentsConfig, StorageConfig};
use kc_server::jobs::EventOutboxJob;
use kc_server::open_store;
use serde_json::{Value, json};

use super::{NAME, Server, TENANT, administered, config, enabled, provision, realm_path, state};

/// The realm's events also go to its installation [`NAME`].
async fn listened(admin: &Server) -> (StatusCode, Value) {
    admin
        .json(
            Method::PUT,
            &realm_path("settings/events"),
            &json!({"listeners": [NAME]}),
        )
        .await
}

#[tokio::test]
async fn a_realm_s_component_receives_its_events_but_never_from_private_networks() {
    let store = open_store(&StorageConfig::Memory, None).await.unwrap();
    provision(store.as_ref(), TENANT).await;
    let state = state(
        Arc::clone(&store),
        config(|components| ComponentsConfig {
            allow_http: true,
            private_networks: true,
            ..enabled(components)
        }),
    );
    let job = EventOutboxJob::for_state(&state);
    let admin = administered(app(state)).await;
    admin.install(&json!({"prefix": ""})).await;
    let (status, body) = listened(&admin).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    job.round().await.unwrap();

    listened(&admin).await;
    let round = job.round().await.unwrap();
    assert_eq!((round.delivered, round.retried, round.given_up), (1, 0, 0));

    admin
        .reinstall(
            true,
            &json!({"prefix": "", "url": "http://127.0.0.1:9/events"}),
        )
        .await;
    let round = job.round().await.unwrap();
    assert_eq!(
        (round.delivered, round.retried, round.given_up),
        (0, 0, 1),
        "the private address is refused before anything is sent"
    );

    admin.reinstall(false, &json!({"prefix": ""})).await;
    let round = job.round().await.unwrap();
    assert_eq!(
        (round.delivered, round.retried, round.given_up),
        (0, 0, 0),
        "nothing is queued for a disabled installation"
    );
}
