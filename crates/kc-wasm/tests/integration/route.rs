use std::sync::Arc;

use axum::http::header::ACCEPT;
use kc_media::MediaType;
use kc_model::{RealmId, TenantContext, TenantId};
use kc_wasm::{ComponentRoute, RouteRequest, Runtime, WasmErrorKind};
use serde_json::{Value, json};

use crate::support::{component, limits};

async fn route(runtime: &Arc<Runtime>) -> ComponentRoute {
    ComponentRoute::new(
        Arc::clone(runtime),
        component(runtime).await,
        &json!({"prefix": "acme-", "url": "https://127.0.0.1/"}),
    )
    .unwrap()
}

fn request(method: &str, path: &str, body: &[u8], subject: Option<Value>) -> RouteRequest {
    RouteRequest {
        method: method.to_owned(),
        path: path.to_owned(),
        query: Some("lang=pl".to_owned()),
        headers: vec![(
            ACCEPT.as_str().to_owned(),
            MediaType::Json.as_str().to_owned(),
        )],
        body: body.to_vec(),
        subject,
    }
}

fn json_of(body: &[u8]) -> Value {
    serde_json::from_slice(body).unwrap()
}

#[tokio::test]
async fn routes_answer_with_the_installation_and_the_subject() {
    let runtime = Runtime::new(limits()).unwrap();
    let route = route(&runtime).await;
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());

    let anonymous = route
        .handle(realm, request("GET", "/hello", b"", None))
        .await
        .unwrap();
    assert_eq!(anonymous.status, 200);
    assert_eq!(
        json_of(&anonymous.body),
        json!({
            "prefix": "acme-",
            "realm": realm.realm_id().to_string(),
            "user": null,
            "query": "lang=pl",
        })
    );
    let signed_in = route
        .handle(
            realm,
            request("GET", "/hello", b"", Some(json!({"username": "jane"}))),
        )
        .await
        .unwrap();
    assert_eq!(json_of(&signed_in.body)["user"], "jane");

    let echoed = route
        .handle(realm, request("POST", "/echo", b"ping", None))
        .await
        .unwrap();
    assert_eq!(echoed.status, 201);
    assert_eq!(
        json_of(&echoed.body),
        json!({"method": "POST", "body": "ping", "headers": ["accept"]})
    );
    let sent = route
        .handle(realm, request("GET", "/http", b"", None))
        .await
        .unwrap();
    assert!(
        json_of(&sent.body)["sent"]
            .as_str()
            .is_some_and(|sent| sent.contains("Refused")),
        "private addresses stay out of reach"
    );
}

#[tokio::test]
async fn failing_or_unusable_answers_are_errors() {
    let runtime = Runtime::new(limits()).unwrap();
    let route = route(&runtime).await;
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    let failure = |path: &'static str| {
        let route = &route;
        async move {
            route
                .handle(realm, request("GET", path, b"", None))
                .await
                .map(|response| response.status)
                .map_err(|error| error.kind())
        }
    };

    assert_eq!(failure("/fail").await, Err(WasmErrorKind::Unavailable));
    assert_eq!(failure("/panic").await, Err(WasmErrorKind::Trapped));
    assert_eq!(failure("/big").await, Err(WasmErrorKind::Answer));
    assert_eq!(failure("/status").await, Err(WasmErrorKind::Answer));
    assert_eq!(failure("/elsewhere").await, Ok(404));
}
