use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::header::{
    AUTHORIZATION, CONTENT_SECURITY_POLICY, COOKIE, SET_COOKIE, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::BodyExt;
use kc_server::config::StorageConfig;
use kc_server::open_store;
use serde_json::{Value, json};
use tower::ServiceExt;

use super::{NAME, TENANT, administered, config, enabled, extension, instance, provision};

const SANDBOX: &str = "sandbox; default-src 'none'";
const OTHER_TENANT: &str = "beta";
const LIMIT: usize = 1 << 20;
const PROXY_REDIRECT: &str = "x-accel-redirect";

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
}

fn route(tenant: &str, path: &str) -> String {
    format!("/t/{tenant}/realms/main/ext/{NAME}{path}")
}

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> Answer {
    let request = headers
        .iter()
        .fold(
            Request::builder().method(method).uri(uri),
            |request, (name, value)| request.header(*name, *value),
        )
        .body(Body::from(body))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    Answer {
        status,
        headers,
        body,
    }
}

async fn get(app: &Router, uri: &str) -> Answer {
    call(app, Method::GET, uri, &[], Vec::new()).await
}

#[tokio::test]
async fn a_realm_s_component_answers_below_its_name() {
    let store = open_store(&StorageConfig::Memory, None).await.unwrap();
    let realm = provision(store.as_ref(), TENANT).await;
    let app = instance(Arc::clone(&store), config(enabled));
    let admin = administered(app.clone()).await;
    admin
        .install(&json!({"prefix": "acme-", "url": "https://127.0.0.1/"}))
        .await;

    let anonymous = get(&app, &route(TENANT, "/hello?lang=pl")).await;
    assert_eq!(anonymous.status, StatusCode::OK);
    assert_eq!(
        anonymous.json(),
        json!({
            "prefix": "acme-",
            "realm": realm.id.to_string(),
            "user": null,
            "query": "lang=pl",
        })
    );
    assert_eq!(anonymous.headers[CONTENT_SECURITY_POLICY], SANDBOX);
    assert_eq!(anonymous.headers[X_CONTENT_TYPE_OPTIONS], "nosniff");
    for root in ["", "/"] {
        let answered = get(&app, &route(TENANT, root)).await;
        assert_eq!(
            answered.headers[CONTENT_SECURITY_POLICY], SANDBOX,
            "the component answers {root:?}"
        );
    }

    let bearer = format!("Bearer {}", admin.token);
    let signed_in = call(
        &app,
        Method::GET,
        &route(TENANT, "/hello"),
        &[(AUTHORIZATION.as_str(), &bearer)],
        Vec::new(),
    )
    .await;
    assert_eq!(signed_in.json()["user"], "service-account-operator");
    let forged = call(
        &app,
        Method::GET,
        &route(TENANT, "/hello"),
        &[(AUTHORIZATION.as_str(), "Bearer forged")],
        Vec::new(),
    )
    .await;
    assert_eq!(forged.status, StatusCode::UNAUTHORIZED);

    let echoed = call(
        &app,
        Method::POST,
        &route(TENANT, "/echo"),
        &[
            (AUTHORIZATION.as_str(), &bearer),
            (COOKIE.as_str(), "KC_SESSION=secret"),
            ("x-request", "passed"),
        ],
        b"ping".to_vec(),
    )
    .await;
    assert_eq!(echoed.status, StatusCode::CREATED);
    assert_eq!(echoed.json()["body"], "ping");
    assert_eq!(
        echoed.json()["headers"],
        json!(["x-request"]),
        "credentials stay with the server"
    );
}

#[tokio::test]
async fn components_answer_without_cookies_or_policies_of_their_own() {
    let store = open_store(&StorageConfig::Memory, None).await.unwrap();
    provision(store.as_ref(), TENANT).await;
    let app = instance(Arc::clone(&store), config(enabled));
    administered(app.clone())
        .await
        .install(&json!({"prefix": "acme-"}))
        .await;

    let answer = get(&app, &route(TENANT, "/cookie")).await;

    assert_eq!(answer.status, StatusCode::OK);
    assert!(answer.headers.get(SET_COOKIE).is_none());
    assert!(answer.headers.get(PROXY_REDIRECT).is_none());
    assert_eq!(answer.headers[CONTENT_SECURITY_POLICY], SANDBOX);
    assert_eq!(answer.headers["x-component"], "kept");
}

#[tokio::test]
async fn failing_components_and_large_requests_get_errors() {
    let store = open_store(&StorageConfig::Memory, None).await.unwrap();
    provision(store.as_ref(), TENANT).await;
    let app = instance(Arc::clone(&store), config(enabled));
    administered(app.clone())
        .await
        .install(&json!({"prefix": "acme-"}))
        .await;

    for (path, status) in [
        ("/fail", StatusCode::SERVICE_UNAVAILABLE),
        ("/panic", StatusCode::BAD_GATEWAY),
        ("/big", StatusCode::BAD_GATEWAY),
        ("/status", StatusCode::BAD_GATEWAY),
        ("/elsewhere", StatusCode::NOT_FOUND),
    ] {
        assert_eq!(
            get(&app, &route(TENANT, path)).await.status,
            status,
            "{path}"
        );
    }
    let large = call(
        &app,
        Method::POST,
        &route(TENANT, "/echo"),
        &[],
        vec![b'x'; LIMIT + 1],
    )
    .await;
    assert_eq!(large.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn only_enabled_installations_of_the_realm_answer() {
    let store = open_store(&StorageConfig::Memory, None).await.unwrap();
    provision(store.as_ref(), TENANT).await;
    provision(store.as_ref(), OTHER_TENANT).await;
    let app = instance(Arc::clone(&store), config(enabled));
    let admin = administered(app.clone()).await;
    assert_eq!(
        get(&app, &route(TENANT, "/hello")).await.status,
        StatusCode::NOT_FOUND,
        "not installed"
    );

    admin.install(&json!({"prefix": "acme-"})).await;
    assert_eq!(
        get(&app, &route(TENANT, "/hello")).await.status,
        StatusCode::OK
    );
    assert_eq!(
        get(&app, &route(OTHER_TENANT, "/hello")).await.status,
        StatusCode::NOT_FOUND,
        "another tenant's realm"
    );
    admin.reinstall(false, &json!({"prefix": "acme-"})).await;
    assert_eq!(
        get(&app, &route(TENANT, "/hello")).await.status,
        StatusCode::NOT_FOUND,
        "disabled"
    );
    let (status, _) = admin.call(Method::DELETE, &extension(NAME), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        get(&app, &route(TENANT, "/hello")).await.status,
        StatusCode::NOT_FOUND,
        "removed"
    );
}
