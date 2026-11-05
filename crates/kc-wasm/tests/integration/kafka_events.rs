//! The guest crate's `kafka_events` example against a Kafka REST API v2 of the test's own.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use kc_model::{RealmId, TenantContext, TenantId};
use kc_wasm::{ComponentSink, HttpLimits, Limits, Runtime, WasmErrorKind};
use serde_json::{Value, json};
use tokio::net::TcpListener;

use crate::examples::example;
use crate::support::limits;

const RECORDS: &str = "application/vnd.kafka.json.v2+json";
const AUTHORIZATION: &str = "Basic a2Fma2E6c2VjcmV0";

/// A record the API took: its topic, `Content-Type`, `Authorization` and body.
type Produced = (String, String, Option<String>, Value);
/// The records the API took, in order.
type Records = Arc<Mutex<Vec<Produced>>>;

/// Answers by topic: `missing` does not exist, `failing` does not write, `busy` is down.
async fn produce(
    State(produced): State<Records>,
    Path(topic): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    produced.lock().unwrap().push((
        topic.clone(),
        header("content-type").unwrap_or_default(),
        header("authorization"),
        body,
    ));
    match topic.as_str() {
        "missing" => (
            StatusCode::NOT_FOUND,
            Json(json!({"error_code": 40403, "message": "Topic not found"})),
        ),
        "failing" => (
            StatusCode::OK,
            Json(json!({"offsets": [{"error_code": 2, "message": "Leader not available"}]})),
        ),
        "busy" => (StatusCode::SERVICE_UNAVAILABLE, Json(json!({}))),
        _ => (
            StatusCode::OK,
            Json(json!({"offsets": [{"partition": 0, "offset": 7}]})),
        ),
    }
}

async fn api() -> (Records, SocketAddr) {
    let produced = Arc::default();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/kafka/topics/{topic}", post(produce))
        .with_state(Arc::clone(&produced));
    tokio::spawn(async move { axum::serve(listener, app).await });
    (produced, address)
}

#[tokio::test]
async fn kafka_events_produces_records_keyed_by_realm() {
    let runtime = Runtime::new(Limits {
        http: HttpLimits {
            allow_http: true,
            private_networks: true,
            ..HttpLimits::default()
        },
        ..limits()
    })
    .unwrap();
    let component = example(&runtime, "kafka_events").await;
    assert_eq!(component.hosts(), ["{url}"]);
    assert_eq!(
        component.secret_settings(),
        ["authorization".to_owned()].into()
    );
    let (produced, address) = api().await;
    let installed = |installation: Value| {
        ComponentSink::new(Arc::clone(&runtime), Arc::clone(&component), &installation).unwrap()
    };
    let url = format!("http://localhost:{}/kafka/", address.port());
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    let event = |kind: &str, id: &str| {
        json!({"version": 1, "tenantId": realm.tenant_id().to_string(),
               "realmId": realm.realm_id().to_string(), "type": kind, "event": {"id": id}})
    };
    let deliver = |sink: ComponentSink, event: Value| async move {
        sink.deliver(realm, event.to_string()).await
    };

    let sink = installed(json!({"url": url, "topic": "events", "authorization": AUTHORIZATION}));
    deliver(sink, event("login", "e-1")).await.unwrap();
    let per_tenant = installed(json!({"url": url, "topic": "events", "topicPerTenant": true}));
    deliver(per_tenant, event("admin", "e-2")).await.unwrap();

    let key = format!("{}/{}", realm.tenant_id(), realm.realm_id());
    assert_eq!(
        *produced.lock().unwrap(),
        [
            (
                "events".to_owned(),
                RECORDS.to_owned(),
                Some(AUTHORIZATION.to_owned()),
                json!({"records": [{"key": key, "value": event("login", "e-1")}]})
            ),
            (
                format!("events.{}", realm.tenant_id()),
                RECORDS.to_owned(),
                None,
                json!({"records": [{"key": key, "value": event("admin", "e-2")}]})
            ),
        ]
    );
    for (topic, kind) in [
        ("missing", WasmErrorKind::Declined),
        ("failing", WasmErrorKind::Unavailable),
        ("busy", WasmErrorKind::Unavailable),
    ] {
        let sink = installed(json!({"url": url, "topic": topic}));
        let failed = deliver(sink, event("login", "e-3")).await.unwrap_err();
        assert_eq!(failed.kind(), kind, "{topic}: {failed}");
    }
}
