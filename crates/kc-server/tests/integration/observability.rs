use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Method, Request, StatusCode};
use futures::StreamExt;
use futures::stream::BoxStream;
use http_body_util::BodyExt;
use kc_cache::{BusError, BusNotice, CachedStore, Invalidation, InvalidationBus};
use kc_core::{default_keys, provision_tenant};
use kc_media::MediaType;
use kc_model::{RealmId, Secret, Tenant, TenantId, Timestamp};
use kc_server::config::{CacheConfig, ManagementConfig, StorageConfig};
use kc_server::extension::Extensions;
use kc_server::health::HealthCheck;
use kc_server::jobs::FollowsInvalidations;
use kc_server::telemetry::Metrics;
use kc_server::{AppState, ServerConfig, app, management_app, open_storage};
use kc_storage_memory::MemoryStore;
use serde_json::{Value, json};
use tower::ServiceExt;

const CERTS: &str = "/t/acme/realms/main/protocol/openid-connect/certs";
const CERTS_ROUTE: &str = "/t/{tenant}/realms/{realm}/protocol/openid-connect/certs";
const TOKEN: &str = "/t/acme/realms/main/protocol/openid-connect/token";

const HEALTH: &str = "/health";
const LIVE: &str = "/health/live";
const STARTED: &str = "/health/started";
const READY: &str = "/health/ready";
const DIRECTORY: &str = "directory";
const DIRECTORY_DOWN: &str = "no answer from the directory";
const CACHE_ENTRIES: &str = "kc_cache_entries";
const CACHE_EVICTIONS: &str = "kc_cache_evictions_total";
const EXPIRED: &str = r#"cause="expired""#;
const PASSWORD_HASHES: &str = "kc_password_hashes";
const PASSWORD_HASHES_MAX: &str = "kc_password_hashes_max";
const RUNNING: &str = r#"state="running""#;
const WAITING: &str = r#"state="waiting""#;

struct Server {
    public: Router,
    management: Router,
    state: AppState,
}

/// A dependency that never answers.
struct Unreachable;

#[async_trait]
impl HealthCheck for Unreachable {
    async fn check(&self) -> Result<(), String> {
        Err(DIRECTORY_DOWN.to_owned())
    }
}

async fn server(config: ServerConfig) -> Server {
    served(config, Extensions::default()).await
}

async fn served(config: ServerConfig, extensions: Extensions) -> Server {
    let storage = open_storage(&StorageConfig::Memory, Some(CacheConfig::default()))
        .await
        .unwrap();
    let tenant = Tenant::new(
        TenantId::generate(),
        "acme".parse().unwrap(),
        Timestamp::now(),
    );
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), Timestamp::now())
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
    let metrics = Metrics::install().unwrap().sampling(&storage);
    let state = AppState::new(storage.store, config).with_extensions(extensions);
    state.health_monitor().round(false).await;
    Server {
        public: app(state.clone()),
        management: management_app(state.clone(), metrics),
        state,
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

/// Every sample of `metric` with all of `labels`, other tests' samples included.
fn samples<'a>(exposition: &'a str, metric: &str, labels: &[&str]) -> Vec<&'a str> {
    exposition
        .lines()
        .filter(|line| line.starts_with(metric) && !line.starts_with('#'))
        .filter(|line| labels.iter().all(|label| line.contains(label)))
        .collect()
}

fn json_of(reply: &Reply) -> Value {
    serde_json::from_str(&reply.body).unwrap()
}

/// The check `name` of a health answer.
fn check_of(reply: &Reply, name: &str) -> Value {
    json_of(reply)["checks"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|check| check["name"] == name)
        .cloned()
        .unwrap_or_default()
}

#[tokio::test]
async fn management_listener_serves_health() {
    let server = server(ServerConfig::default()).await;
    let started = get(&server.management, STARTED).await;
    assert_eq!(started.status, StatusCode::OK);
    assert_eq!(json_of(&started), json!({"status": "UP"}));
    let live = get(&server.management, LIVE).await;
    assert_eq!(live.status, StatusCode::OK);
    assert_eq!(json_of(&live)["status"], "UP");
    for path in [READY, HEALTH] {
        let ready = get(&server.management, path).await;
        assert_eq!(ready.status, StatusCode::OK, "{path}");
        assert_eq!(
            json_of(&ready),
            json!({"status": "UP", "checks": [
                {"name": "storage", "status": "UP", "gate": "readiness"},
                {"name": "clock", "status": "UP", "gate": "readiness"},
                {"name": "event-outbox", "status": "UP", "gate": "report"},
                {"name": "serving", "status": "UP", "gate": "readiness"},
            ]}),
            "{path}"
        );
    }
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
async fn readiness_fails_while_draining_and_with_a_failing_check() {
    let server = server(ServerConfig::default()).await;
    server.state.draining().start();
    let draining = get(&server.management, READY).await;
    assert_eq!(draining.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        check_of(&draining, "serving"),
        json!({"name": "serving", "status": "DOWN", "gate": "readiness", "reason": "shutting down"})
    );
    assert_eq!(get(&server.management, LIVE).await.status, StatusCode::OK);

    let extensions = Extensions::default()
        .with_health_check(DIRECTORY.parse().unwrap(), std::sync::Arc::new(Unreachable));
    let failing = served(ServerConfig::default(), extensions).await;
    let ready = get(&failing.management, READY).await;
    assert_eq!(ready.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(json_of(&ready)["status"], "DOWN");
    assert_eq!(
        check_of(&ready, DIRECTORY),
        json!({"name": DIRECTORY, "status": "DOWN", "gate": "readiness", "reason": DIRECTORY_DOWN})
    );
}

#[tokio::test]
async fn readiness_waits_for_the_first_report() {
    let storage = open_storage(&StorageConfig::Memory, None).await.unwrap();
    let state = AppState::new(storage.store, ServerConfig::default());
    let management = management_app(state.clone(), Metrics::install().unwrap());
    assert_eq!(
        get(&management, READY).await.status,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(get(&management, LIVE).await.status, StatusCode::OK);
    state.health_monitor().round(false).await;
    assert_eq!(get(&management, READY).await.status, StatusCode::OK);
}

/// A bus that is never heard: its subscription stays pending.
#[derive(Debug)]
struct Silent;

#[async_trait]
impl InvalidationBus for Silent {
    async fn publish(&self, _: &[Invalidation]) -> Result<(), BusError> {
        Ok(())
    }

    fn subscribe(&self) -> BoxStream<'static, BusNotice> {
        futures::stream::pending().boxed()
    }
}

#[tokio::test]
async fn an_unheard_cache_degrades_without_failing_readiness() {
    let cache = Arc::new(CachedStore::with_bus(
        MemoryStore::new(),
        kc_cache::CacheConfig::default(),
        Arc::new(Silent),
    ));
    let following = tokio::spawn(cache.apply_invalidations());
    let state = AppState::new(cache.clone(), ServerConfig::default());
    let followed: Arc<dyn FollowsInvalidations> = cache;
    state
        .health_monitor()
        .with_cache(followed)
        .round(false)
        .await;
    let management = management_app(state, Metrics::install().unwrap());
    let ready = get(&management, READY).await;
    assert_eq!(ready.status, StatusCode::OK);
    let report = json_of(&get(&management, HEALTH).await);
    assert_eq!(report["status"], "DEGRADED");
    let cache_check = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "cache")
        .cloned()
        .unwrap();
    assert_eq!(cache_check["status"], "DEGRADED");
    assert_eq!(cache_check["gate"], "report");
    assert!(cache_check["reason"].is_string());
    following.abort();
}

const REQUEST_ID: &str = "x-request-id";
const CLIENT_ID: &str = "req-42";
const UNUSABLE_ID: &str = "has space";

/// The request id the public listener answers `sent` with.
async fn answered_id(server: &Server, sent: Option<&str>) -> String {
    let request = sent
        .into_iter()
        .fold(Request::get(CERTS), |request, id| {
            request.header(REQUEST_ID, id)
        })
        .body(Body::empty())
        .unwrap();
    let response = server.public.clone().oneshot(request).await.unwrap();
    response.headers()[REQUEST_ID].to_str().unwrap().to_owned()
}

#[tokio::test]
async fn requests_carry_their_id_back() {
    let server = server(ServerConfig::default()).await;
    assert_eq!(answered_id(&server, Some(CLIENT_ID)).await, CLIENT_ID);
    let generated = answered_id(&server, None).await;
    assert!(uuid::Uuid::parse_str(&generated).is_ok(), "{generated}");
    let replaced = answered_id(&server, Some(UNUSABLE_ID)).await;
    assert_ne!(replaced, UNUSABLE_ID);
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
    server.state.draining().start();
    let draining = get(&server.public, READY).await;
    assert_eq!(draining.status, StatusCode::SERVICE_UNAVAILABLE);
    let public = json_of(&draining);
    assert!(
        public["checks"]
            .as_array()
            .unwrap()
            .iter()
            .all(|check| check.get("reason").is_none())
    );
    assert!(
        json_of(&get(&server.management, READY).await)["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| check.get("reason").is_some())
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
            .is_some_and(|value| value == MediaType::PrometheusText.as_str())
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
    assert!(sample(&metrics.body, CACHE_ENTRIES, &[]).is_some());
    assert!(sample(&metrics.body, CACHE_EVICTIONS, &[EXPIRED]).is_some());
    assert!(sample(&metrics.body, PASSWORD_HASHES, &[RUNNING]).is_some());
    assert!(sample(&metrics.body, PASSWORD_HASHES, &[WAITING]).is_some());
    assert!(sample(&metrics.body, PASSWORD_HASHES_MAX, &[]).is_some());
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
        .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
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

#[tokio::test]
async fn metrics_ask_for_the_operator_s_token_and_health_does_not() {
    const TOKEN: &str = "a-metrics-token-of-the-operator";
    let server = server(ServerConfig {
        management: ManagementConfig {
            metrics_token: Some(Secret::new(TOKEN)),
            ..ManagementConfig::default()
        },
        ..ServerConfig::default()
    })
    .await;
    let scrape = |token: &str| {
        Request::get("/metrics")
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap()
    };
    assert_eq!(
        get(&server.management, "/metrics").await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&server.management, scrape("another-token"))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&server.management, scrape(TOKEN)).await.status,
        StatusCode::OK
    );
    assert_eq!(get(&server.management, LIVE).await.status, StatusCode::OK);
}
