use std::collections::BTreeMap;

use axum::Router;
use axum::body::Body;
use axum::http::header::{HOST, LOCATION};
use axum::http::{Method, Request, StatusCode};
use axum::routing::get as get_route;
use chrono::Utc;
use http_body_util::BodyExt;
use kc_core::{default_keys, provision_tenant};
use kc_model::{AliasMode, RealmId, Tenant, TenantDomains, TenantId};
use kc_server::config::{CacheConfig, StorageConfig, TenancyConfig};
use kc_server::tenancy::TenantResolution;
use kc_server::{AppState, Extensions, ServerConfig, app, open_store};
use serde_json::Value;
use tower::ServiceExt;

const CANONICAL: &str = "login.acme.test";
const REDIRECTING: &str = "acme.test";
const SERVING: &str = "old.acme.test";
const ISSUER: &str = "http://login.acme.test:8080/realms/main";
const DISCOVERY: &str = "/realms/main/.well-known/openid-configuration";
const CERTS: &str = "/realms/main/protocol/openid-connect/certs";
const EXTENSION_PATH: &str = "/ping";
const EXTENSION_ROUTE: &str = "/realms/main/ext/ping";
const PONG: &str = "pong";
const OTHER: &str = "other";
const SERVER: &str = "localhost:8080";

fn host_mode() -> TenantResolution {
    TenantResolution::Host {
        domain: "auth.example.test".parse().unwrap(),
    }
}

/// The tenant `acme` with the realm `main`, reachable at its own domains, and the tenant
/// `other` with a realm of the same name and no domain.
async fn server(resolution: TenantResolution) -> Router {
    let store = open_store(&StorageConfig::Memory, Some(CacheConfig::default()))
        .await
        .unwrap();
    let now = Utc::now();
    let domains = TenantDomains::new(
        Some(CANONICAL.parse().unwrap()),
        BTreeMap::from([
            (REDIRECTING.parse().unwrap(), AliasMode::Redirect),
            (SERVING.parse().unwrap(), AliasMode::Serve),
        ]),
    )
    .unwrap();
    let tenant =
        Tenant::new(TenantId::generate(), "acme".parse().unwrap(), now).with_domains(domains);
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), now)
        .await
        .unwrap();
    provision_tenant(
        store.as_ref(),
        tenant,
        realm_id,
        "main".parse().unwrap(),
        keys,
    )
    .await
    .unwrap();
    let other = Tenant::new(TenantId::generate(), OTHER.parse().unwrap(), now);
    let other_realm = RealmId::generate();
    let other_keys = default_keys(other.context().realm(other_realm), now)
        .await
        .unwrap();
    provision_tenant(
        store.as_ref(),
        other,
        other_realm,
        "main".parse().unwrap(),
        other_keys,
    )
    .await
    .unwrap();
    let config = ServerConfig {
        tenancy: TenancyConfig {
            resolution,
            ..TenancyConfig::default()
        },
        ..ServerConfig::default()
    };
    let extensions =
        Extensions::default().with_realm_route(EXTENSION_PATH, get_route(async || PONG));
    app(AppState::new(store, config).with_extensions(extensions))
}

struct Response {
    status: StatusCode,
    location: Option<String>,
    body: Value,
}

async fn get(app: &Router, host: &str, path: &str) -> Response {
    send(app, Method::GET, host, path).await
}

async fn send(app: &Router, method: Method, host: &str, path: &str) -> Response {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, host)
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let location = response
        .headers()
        .get(LOCATION)
        .map(|location| location.to_str().unwrap().to_owned());
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    Response {
        status,
        location,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

#[tokio::test]
async fn own_domains_reach_the_tenant_under_its_canonical_issuer() {
    for (resolution, server_address, prefix) in [
        (TenantResolution::Path, "localhost:8080", "/t/acme"),
        (host_mode(), "acme.auth.example.test:8080", ""),
    ] {
        let app = server(resolution).await;
        for host in [CANONICAL, SERVING, server_address] {
            let path = if host == server_address {
                format!("{prefix}{DISCOVERY}")
            } else {
                DISCOVERY.to_owned()
            };
            let discovery = get(&app, host, &path).await;
            assert_eq!(discovery.status, StatusCode::OK, "{host}{path}");
            assert_eq!(discovery.body["issuer"], ISSUER, "{host}{path}");
        }
        assert_eq!(
            get(&app, "unknown.test", DISCOVERY).await.status,
            StatusCode::NOT_FOUND
        );
    }
}

#[tokio::test]
async fn redirecting_aliases_send_browsers_to_the_canonical_domain() {
    let app = server(TenantResolution::Path).await;
    let discovery = get(&app, REDIRECTING, DISCOVERY).await;
    assert_eq!(discovery.status, StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        discovery.location.as_deref(),
        Some("http://login.acme.test:8080/realms/main/.well-known/openid-configuration")
    );
    let authorization = get(
        &app,
        REDIRECTING,
        "/realms/main/protocol/openid-connect/auth?client_id=web&state=x",
    )
    .await;
    assert_eq!(
        authorization.location.as_deref(),
        Some(
            "http://login.acme.test:8080/realms/main/protocol/openid-connect/auth?client_id=web&state=x"
        )
    );
    let certs = get(&app, REDIRECTING, CERTS).await;
    assert_eq!(
        certs.status,
        StatusCode::OK,
        "machine endpoints answer in place"
    );
    assert!(certs.body["keys"].is_array());
    assert_eq!(
        get(&app, SERVING, DISCOVERY).await.status,
        StatusCode::OK,
        "serving aliases answer browsers too"
    );
}

#[tokio::test]
async fn machine_endpoints_answer_in_place_at_redirecting_aliases() {
    let app = server(TenantResolution::Path).await;
    let protocol = |path: &str| ["/realms/main/protocol/openid-connect", path].concat();
    let endpoints = [
        (Method::POST, protocol("/token")),
        (Method::POST, protocol("/token/introspect")),
        (Method::POST, protocol("/revoke")),
        (Method::GET, protocol("/userinfo")),
        (Method::POST, protocol("/userinfo")),
        (Method::POST, protocol("/ext/par/request")),
        (Method::POST, protocol("/auth/device")),
        (Method::POST, protocol("/ext/ciba/auth")),
        (Method::GET, CERTS.to_owned()),
        (Method::POST, "/realms/main/broker/corp/token".to_owned()),
        (Method::GET, "/admin/v1/realms".to_owned()),
        (
            Method::GET,
            "/realms/main/account/v1/credentials".to_owned(),
        ),
        (Method::GET, EXTENSION_ROUTE.to_owned()),
    ];
    for (method, path) in endpoints {
        let answer = send(&app, method.clone(), REDIRECTING, &path).await;
        assert!(
            !answer.status.is_redirection(),
            "{method} {path} answered {}",
            answer.status
        );
    }
    let extension = app
        .clone()
        .oneshot(
            Request::get(EXTENSION_ROUTE)
                .header(HOST, REDIRECTING)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(extension.status(), StatusCode::OK);
    let body = extension.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), PONG.as_bytes());
}

#[tokio::test]
async fn a_tenants_own_domain_serves_no_other_tenant_named_by_the_path() {
    let app = server(TenantResolution::Path).await;
    let of = |tenant: &str, path: &str| format!("/t/{tenant}{path}");
    let paths = [
        DISCOVERY.to_owned(),
        CERTS.to_owned(),
        "/realms/main/protocol/openid-connect/auth?client_id=web".to_owned(),
        "/admin/v1/realms".to_owned(),
        "/realms/main/account/v1/credentials".to_owned(),
        EXTENSION_ROUTE.to_owned(),
    ];
    for host in [CANONICAL, SERVING, REDIRECTING, "login.acme.test:8080"] {
        for path in &paths {
            let path = of(OTHER, path);
            assert_eq!(
                get(&app, host, &path).await.status,
                StatusCode::NOT_FOUND,
                "{host}{path}"
            );
        }
    }
    let elsewhere = get(&app, SERVER, &of(OTHER, DISCOVERY)).await;
    assert_eq!(elsewhere.status, StatusCode::OK);
    assert_eq!(
        elsewhere.body["issuer"],
        "http://localhost:8080/t/other/realms/main"
    );
    for host in [CANONICAL, SERVING] {
        let own = get(&app, host, &of("acme", DISCOVERY)).await;
        assert_eq!(own.status, StatusCode::OK, "{host}");
        assert_eq!(own.body["issuer"], ISSUER, "{host}");
    }
    assert_eq!(
        get(&app, "unknown.test", &of(OTHER, DISCOVERY))
            .await
            .status,
        StatusCode::OK,
        "a host that is no tenant's domain names no tenant"
    );
}
