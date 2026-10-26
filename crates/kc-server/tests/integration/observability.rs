use axum::Router;
use axum::body::Body;
use axum::http::header::CONTENT_TYPE;
use axum::http::{Method, Request, StatusCode};
use chrono::Utc;
use http_body_util::BodyExt;
use kc_core::{default_keys, provision_tenant};
use kc_model::{RealmId, Tenant, TenantId};
use kc_server::config::{CacheConfig, ManagementConfig, StorageConfig};
use kc_server::telemetry::Metrics;
use kc_server::{AppState, ServerConfig, app, management_app, open_storage};
use tower::ServiceExt;

const CERTS: &str = "/t/acme/realms/main/protocol/openid-connect/certs";
const CERTS_ROUTE: &str = "/t/{tenant}/realms/{realm}/protocol/openid-connect/certs";
const TOKEN: &str = "/t/acme/realms/main/protocol/openid-connect/token";
const FORM: &str = "application/x-www-form-urlencoded";

struct Server {
    public: Router,
    management: Router,
}

async fn server(config: ServerConfig) -> Server {
    let storage = open_storage(&StorageConfig::Memory, Some(CacheConfig::default()))
        .await
        .unwrap();
    let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), Utc::now());
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), Utc::now())
        .await
        .unwrap();
    provision_tenant(
        storage.store.as_ref(),
        tenant,
        realm_id,
        "main".parse().unwrap(),
        keys,
    )
    .await
    .unwrap();
    let metrics = storage
        .cache
        .clone()
        .into_iter()
        .fold(Metrics::install().unwrap(), Metrics::with_cache);
    let state = AppState::new(storage.store, config);
    Server {
        public: app(state.clone()),
        management: management_app(state, metrics),
    }
}

struct Reply {
    status: StatusCode,
    content_type: Option<String>,
    body: String,
}

async fn call(router: &Router, request: Request<Body>) -> Reply {
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let content_type = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    Reply {
        status,
        content_type,
        body: String::from_utf8(body.to_vec()).unwrap(),
    }
}

async fn get(router: &Router, uri: &str) -> Reply {
    call(router, Request::get(uri).body(Body::empty()).unwrap()).await
}

/// The sample of `metric` whose labels contain all of `labels`.
fn sample<'a>(exposition: &'a str, metric: &str, labels: &[&str]) -> Option<&'a str> {
    samples(exposition, metric, labels).into_iter().next()
}

/// Every sample of `metric` whose labels contain all of `labels`. The recorder is the
/// process's, so samples recorded by other tests in this binary show up too.
fn samples<'a>(exposition: &'a str, metric: &str, labels: &[&str]) -> Vec<&'a str> {
    exposition
        .lines()
        .filter(|line| line.starts_with(metric) && !line.starts_with('#'))
        .filter(|line| labels.iter().all(|label| line.contains(label)))
        .collect()
}

#[tokio::test]
async fn management_listener_serves_health() {
    let server = server(ServerConfig::default()).await;
    assert_eq!(
        get(&server.management, "/health/live").await.status,
        StatusCode::OK
    );
    let ready = get(&server.management, "/health/ready").await;
    assert_eq!(ready.status, StatusCode::OK);
    assert!(ready.body.contains(r#""status":"UP""#), "{}", ready.body);
    assert_eq!(
        get(&server.public, "/health/ready").await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&server.public, "/metrics").await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn health_can_stay_on_the_public_port() {
    let server = server(ServerConfig {
        management: ManagementConfig {
            health_on_public_port: true,
            ..ManagementConfig::default()
        },
        ..ServerConfig::default()
    })
    .await;
    assert_eq!(
        get(&server.public, "/health/live").await.status,
        StatusCode::OK
    );
    assert_eq!(
        get(&server.public, "/health/ready").await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn metrics_endpoint_renders_the_prometheus_text_format() {
    let server = server(ServerConfig::default()).await;
    assert_eq!(get(&server.public, CERTS).await.status, StatusCode::OK);
    let metrics = get(&server.management, "/metrics").await;
    assert_eq!(metrics.status, StatusCode::OK);
    assert!(
        metrics
            .content_type
            .is_some_and(|value| value.starts_with("text/plain; version=0.0.4"))
    );
    assert!(
        metrics
            .body
            .contains("# TYPE http_server_requests_total counter")
    );
    assert!(
        metrics
            .body
            .contains("# TYPE http_server_request_duration_seconds histogram")
    );
    assert!(sample(&metrics.body, "kc_cache_hits_total", &[]).is_some());
    assert!(sample(&metrics.body, "kc_cache_misses_total", &[]).is_some());
}

#[tokio::test]
async fn http_metrics_label_routes_by_template() {
    let server = server(ServerConfig::default()).await;
    assert_eq!(get(&server.public, CERTS).await.status, StatusCode::OK);
    assert_eq!(
        get(
            &server.public,
            "/t/acme/realms/nope/protocol/openid-connect/certs"
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&server.public, "/no/such/path").await.status,
        StatusCode::NOT_FOUND
    );
    let metrics = get(&server.management, "/metrics").await.body;
    let route = format!(r#"route="{CERTS_ROUTE}""#);
    for status in [r#"status="2xx""#, r#"status="4xx""#] {
        assert!(
            sample(
                &metrics,
                "http_server_requests_total",
                &[r#"method="GET""#, &route, status]
            )
            .is_some(),
            "{status}\n{metrics}"
        );
    }
    assert!(
        sample(
            &metrics,
            "http_server_request_duration_seconds_bucket",
            &[&route, "le="]
        )
        .is_some()
    );
    assert!(
        sample(
            &metrics,
            "http_server_requests_total",
            &[r#"route="unmatched""#]
        )
        .is_some()
    );
    assert!(!metrics.contains("/t/acme"), "{metrics}");
    assert!(!metrics.contains("/no/such/path"), "{metrics}");
}

#[tokio::test]
async fn token_endpoint_calls_count_as_login_events() {
    let server = server(ServerConfig::default()).await;
    let request = Request::builder()
        .method(Method::POST)
        .uri(TOKEN)
        .header(CONTENT_TYPE, FORM)
        .body(Body::from("grant_type=client_credentials&client_id=nobody"))
        .unwrap();
    assert!(call(&server.public, request).await.status.is_client_error());
    let metrics = get(&server.management, "/metrics").await.body;
    let failed = samples(
        &metrics,
        "kc_login_events_total",
        &[r#"event="client_login""#],
    )
    .into_iter()
    .find(|line| !line.contains(r#"error="""#));
    assert!(failed.is_some(), "{metrics}");
}
