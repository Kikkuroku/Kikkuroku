use std::collections::BTreeMap;

use axum::Router;
use axum::body::Body;
use axum::http::header::{HOST, LOCATION};
use axum::http::{Request, StatusCode};
use chrono::Utc;
use http_body_util::BodyExt;
use kc_core::{default_keys, provision_tenant};
use kc_model::{AliasMode, RealmId, Tenant, TenantDomains, TenantId};
use kc_server::config::{CacheConfig, StorageConfig, TenancyConfig};
use kc_server::tenancy::TenantResolution;
use kc_server::{AppState, ServerConfig, app, open_store};
use serde_json::Value;
use tower::ServiceExt;

const CANONICAL: &str = "login.acme.test";
const REDIRECTING: &str = "acme.test";
const SERVING: &str = "old.acme.test";
const ISSUER: &str = "http://login.acme.test:8080/realms/main";
const DISCOVERY: &str = "/realms/main/.well-known/openid-configuration";
const CERTS: &str = "/realms/main/protocol/openid-connect/certs";

fn host_mode() -> TenantResolution {
    TenantResolution::Host {
        domain: "auth.example.test".parse().unwrap(),
    }
}

/// The tenant `acme` with the realm `main`, reachable at its own domains.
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
    let config = ServerConfig {
        tenancy: TenancyConfig {
            resolution,
            ..TenancyConfig::default()
        },
        ..ServerConfig::default()
    };
    app(AppState::new(store, config))
}

struct Response {
    status: StatusCode,
    location: Option<String>,
    body: Value,
}

async fn get(app: &Router, host: &str, path: &str) -> Response {
    let request = Request::get(path)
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
