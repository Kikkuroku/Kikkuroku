//! The guest crate's `push_approval` example against an approval service of the test's own.

use std::sync::{Arc, Mutex};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use kc_authn::component::{StepComponent, StepDecision};
use kc_model::{Locale, StringMap};
use kc_wasm::{ComponentStep, HttpLimits, Limits, Runtime};
use serde_json::{Value, json};
use tokio::net::TcpListener;

use crate::authenticator::Login;
use crate::examples::example;
use crate::support::limits;

const TOKEN: &str = "t0ken";
const APPROVAL: &str = "a-1";

/// What the service was asked, and the statuses it answers, in order.
#[derive(Default)]
struct Service {
    asked: Vec<Value>,
    statuses: Vec<&'static str>,
}

type Shared = Arc<Mutex<Service>>;

fn authorized(headers: &HeaderMap) -> bool {
    headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        == Some(format!("Bearer {TOKEN}").as_str())
}

async fn ask(
    State(service): State<Shared>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    if !authorized(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({})));
    }
    service.lock().unwrap().asked.push(body);
    (StatusCode::CREATED, Json(json!({"id": APPROVAL})))
}

async fn status(
    State(service): State<Shared>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    let mut service = service.lock().unwrap();
    match service.statuses.first().copied() {
        Some(status) if authorized(&headers) && id == APPROVAL => {
            service.statuses.remove(0);
            (StatusCode::OK, Json(json!({"status": status})))
        }
        _ => (StatusCode::SERVICE_UNAVAILABLE, Json(json!({}))),
    }
}

async fn service(statuses: Vec<&'static str>) -> (Shared, String) {
    let shared: Shared = Arc::new(Mutex::new(Service {
        asked: Vec::new(),
        statuses,
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = Router::new()
        .route("/svc/approvals", post(ask))
        .route("/svc/approvals/{id}", get(status))
        .with_state(Arc::clone(&shared));
    tokio::spawn(async move { axum::serve(listener, app).await });
    (shared, format!("http://localhost:{port}/svc/"))
}

async fn approval(url: &str, token: &str) -> ComponentStep {
    let runtime = Runtime::new(Limits {
        http: HttpLimits {
            allow_http: true,
            private_networks: true,
            ..HttpLimits::default()
        },
        ..limits()
    })
    .unwrap();
    let component = example(&runtime, "push_approval").await;
    assert!(component.decides_steps() && component.requires_user());
    ComponentStep::new(runtime, component, &json!({"url": url, "token": token})).unwrap()
}

#[tokio::test]
async fn push_approval_waits_for_the_user_to_approve() {
    let (service, url) = service(vec!["pending", "approved", "denied"]).await;
    let step = approval(&url, TOKEN).await;
    let login = Login::new();
    let locales = [Locale::parse("en").unwrap()];
    let settings = StringMap::new();
    let call = |state| login.call(&settings, &locales, state);

    let empty = StringMap::new();
    let asked = step.authenticate(call(&empty)).await.unwrap();
    let (page, state) = match &asked {
        StepDecision::Challenge { page, state } => Some((page, state)),
        _ => None,
    }
    .unwrap();
    assert_eq!(page.title, "Approve the login");
    assert!(page.fields.is_empty() && !page.error);
    assert_eq!(state.get("approval").map(String::as_str), Some(APPROVAL));
    assert_eq!(
        service.lock().unwrap().asked,
        [json!({"user": login.user.id.to_string(), "username": "jane", "client": "app"})]
    );

    let pending = step.action(call(state), &[]).await.unwrap();
    assert!(
        matches!(&pending, StepDecision::Challenge { page, .. } if page.error),
        "{pending:?}"
    );
    assert_eq!(
        step.action(call(state), &[]).await.unwrap(),
        StepDecision::Success
    );
    assert_eq!(
        step.action(call(state), &[]).await.unwrap(),
        StepDecision::Denied
    );
    let down = step.action(call(state), &[]).await.unwrap_err();
    assert!(down.to_string().contains("503"), "{down}");
}

#[tokio::test]
async fn push_approval_fails_when_the_service_refuses_it() {
    let (_, url) = service(Vec::new()).await;
    let step = approval(&url, "wrong").await;
    let login = Login::new();
    let empty = StringMap::new();
    let refused = step
        .authenticate(login.call(&empty, &[], &empty))
        .await
        .unwrap_err();
    assert!(refused.to_string().contains("401"), "{refused}");
}
