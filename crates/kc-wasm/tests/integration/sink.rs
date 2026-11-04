use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use kc_model::{RealmContext, RealmId, TenantContext, TenantId};
use kc_wasm::{ComponentSink, HttpLimits, Limits, Runtime, WasmErrorKind};
use serde_json::json;
use tokio::net::TcpListener;

use crate::support::{component, limits};

const EVENT: &str = r#"{"version":1,"type":"login","event":{"id":"e-1"}}"#;

/// What the receiver answers, and the bodies it got.
#[derive(Clone)]
struct Receiver {
    status: Arc<Mutex<StatusCode>>,
    received: Arc<Mutex<Vec<String>>>,
}

async fn receive(State(receiver): State<Receiver>, body: String) -> StatusCode {
    receiver.received.lock().unwrap().push(body);
    *receiver.status.lock().unwrap()
}

/// A receiver at `http://127.0.0.1:<port>/hook`.
async fn receiver() -> (Receiver, SocketAddr) {
    let receiver = Receiver {
        status: Arc::new(Mutex::new(StatusCode::NO_CONTENT)),
        received: Arc::default(),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/hook", post(receive))
        .with_state(receiver.clone());
    tokio::spawn(async move { axum::serve(listener, app).await });
    (receiver, address)
}

fn realm() -> RealmContext {
    TenantContext::new(TenantId::generate()).realm(RealmId::generate())
}

async fn sink(http: HttpLimits, url: &str) -> ComponentSink {
    let runtime = Runtime::new(Limits { http, ..limits() }).unwrap();
    let component = component(&runtime).await;
    ComponentSink::new(runtime, component, &json!({"prefix": "", "url": url})).unwrap()
}

fn local() -> HttpLimits {
    HttpLimits {
        allow_http: true,
        private_networks: true,
        ..HttpLimits::default()
    }
}

#[tokio::test]
async fn a_component_delivers_events_over_http() {
    let (receiver, address) = receiver().await;
    let sink = sink(local(), &format!("http://{address}/hook")).await;
    sink.deliver(realm(), EVENT.to_owned()).await.unwrap();
    assert_eq!(*receiver.received.lock().unwrap(), [EVENT]);

    *receiver.status.lock().unwrap() = StatusCode::SERVICE_UNAVAILABLE;
    let retried = sink.deliver(realm(), EVENT.to_owned()).await.unwrap_err();
    assert_eq!(retried.kind(), WasmErrorKind::Unavailable, "{retried}");
    *receiver.status.lock().unwrap() = StatusCode::BAD_REQUEST;
    let refused = sink.deliver(realm(), EVENT.to_owned()).await.unwrap_err();
    assert_eq!(refused.kind(), WasmErrorKind::Declined, "{refused}");
}

#[tokio::test]
async fn requests_go_only_where_the_rules_allow() {
    let (receiver, address) = receiver().await;
    let port = address.port();
    let refused = |reason: &'static str| {
        move |error: kc_wasm::WasmError| {
            assert_eq!(error.kind(), WasmErrorKind::Declined, "{error}");
            assert!(error.to_string().contains(reason), "{error}");
        }
    };

    refused("did not declare")(
        sink(local(), &format!("http://localhost:{port}/hook"))
            .await
            .deliver(realm(), EVENT.to_owned())
            .await
            .unwrap_err(),
    );
    refused("only https")(
        sink(
            HttpLimits::default(),
            &format!("http://127.0.0.1:{port}/hook"),
        )
        .await
        .deliver(realm(), EVENT.to_owned())
        .await
        .unwrap_err(),
    );
    refused("no address the server reaches")(
        sink(
            HttpLimits {
                allow_http: true,
                ..HttpLimits::default()
            },
            &format!("http://127.0.0.1:{port}/hook"),
        )
        .await
        .deliver(realm(), EVENT.to_owned())
        .await
        .unwrap_err(),
    );
    assert!(
        receiver.received.lock().unwrap().is_empty(),
        "nothing reached the receiver"
    );
}

#[tokio::test]
async fn extension_points_without_io_send_no_requests() {
    let runtime = Runtime::new(limits()).unwrap();
    let mapper = kc_wasm::ComponentMapper::new(
        Arc::clone(&runtime),
        component(&runtime).await,
        &json!({"prefix": ""}),
    )
    .unwrap();
    let error = kc_oidc::CustomMapper::map(
        &mapper,
        &crate::support::settings(&[("behaviour", "http")]),
        kc_oidc::MappedToken::default(),
        &crate::mapper::subject(),
    )
    .await
    .unwrap_err();
    assert!(
        error.to_string().contains("sends no HTTP requests"),
        "{error}"
    );
}
