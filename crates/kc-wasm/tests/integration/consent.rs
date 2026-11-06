//! The guest crate's `consent_record` example against a consent service of the test's own.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use kc_authn::component::{ActionCall, ActionComponent, ActionDecision};
use kc_model::StringMap;
use kc_wasm::{ComponentAction, HttpLimits, Limits, Runtime};
use serde_json::{Value, json};
use tokio::net::TcpListener;

use crate::authenticator::Login;
use crate::examples::example;
use crate::support::limits;

const TOKEN: &str = "t0ken";

/// The version of the terms each user accepted last.
type Consents = Arc<Mutex<BTreeMap<String, String>>>;

fn authorized(headers: &HeaderMap) -> bool {
    headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        == Some(format!("Bearer {TOKEN}").as_str())
}

async fn read(
    State(consents): State<Consents>,
    Path(user): Path<String>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    if !authorized(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({})));
    }
    match consents.lock().unwrap().get(&user) {
        Some(version) => (StatusCode::OK, Json(json!({"version": version}))),
        None => (StatusCode::NOT_FOUND, Json(json!({}))),
    }
}

async fn record(
    State(consents): State<Consents>,
    Path(user): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> StatusCode {
    if !authorized(&headers) {
        return StatusCode::UNAUTHORIZED;
    }
    let version = body["version"].as_str().unwrap_or_default().to_owned();
    consents.lock().unwrap().insert(user, version);
    StatusCode::NO_CONTENT
}

async fn service() -> (Consents, String) {
    let consents = Consents::default();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = Router::new()
        .route("/svc/consents/{user}", get(read).put(record))
        .with_state(Arc::clone(&consents));
    tokio::spawn(async move { axum::serve(listener, app).await });
    (consents, format!("http://localhost:{port}/svc"))
}

#[tokio::test]
async fn consent_record_asks_until_the_current_terms_are_accepted() {
    let (consents, url) = service().await;
    let runtime = Runtime::new(Limits {
        http: HttpLimits {
            allow_http: true,
            private_networks: true,
            ..HttpLimits::default()
        },
        ..limits()
    })
    .unwrap();
    let component = example(&runtime, "consent_record").await;
    assert!(component.performs_actions());
    let installation = json!({"url": url, "token": TOKEN, "version": "3", "notice": "Read them at https://acme.example/terms"});
    let action = ComponentAction::new(runtime, component, &installation).unwrap();
    let login = Login::new();
    let empty = StringMap::new();
    let call = || ActionCall {
        realm: login.realm,
        settings: &empty,
        client: &login.client,
        user: &login.user,
        locales: &[],
        state: &empty,
        parameter: None,
    };
    let id = login.user.id.to_string();

    assert!(action.triggered(call()).await.unwrap(), "no consent yet");
    consents.lock().unwrap().insert(id.clone(), "2".to_owned());
    assert!(
        action.triggered(call()).await.unwrap(),
        "an older version's"
    );
    let asked = action.challenge(call()).await.unwrap();
    assert!(
        matches!(&asked, ActionDecision::Challenge { page, .. }
            if page.message.as_deref() == Some("Read them at https://acme.example/terms")),
        "{asked:?}"
    );
    let declined = action.process(call(), &[]).await.unwrap();
    assert_eq!(declined, ActionDecision::Refused);
    let accepted = [("accept".to_owned(), "on".to_owned())];
    assert_eq!(
        action.process(call(), &accepted).await.unwrap(),
        ActionDecision::Completed
    );
    assert_eq!(
        consents.lock().unwrap().get(&id).map(String::as_str),
        Some("3")
    );
    assert!(
        !action.triggered(call()).await.unwrap(),
        "the current version's"
    );
}
