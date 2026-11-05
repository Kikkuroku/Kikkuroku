#![cfg(feature = "wasm")]
//! Components installed by reference, pulled from a registry of the test's own that answers as
//! OCI registries do: a token challenge, the manifest by digest, the blob redirected to storage.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use kc_crypto::{base64, sha256_hex};
use kc_model::Secret;
use kc_server::ServerConfig;
use kc_server::components::{self, ComponentCalls};
use kc_server::config::{ComponentsConfig, RegistryConfig};
use serde_json::json;
use tokio::net::TcpListener;

const WHOAMI: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../kc-wasm/tests/fixtures/examples/whoami.wasm"
);
const USERNAME: &str = "puller";
const PASSWORD: &str = "pull-secret";
const TOKEN: &str = "registry-token";
const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";

/// Bytes the registry serves.
type Blob = Arc<[u8]>;
/// The `Authorization` of each token request, in order.
type TokenRequests = Arc<Mutex<Vec<Option<String>>>>;

/// What the registry serves and how it behaves.
#[derive(Clone)]
struct Registry {
    component: Blob,
    manifest: Blob,
    address: SocketAddr,
    /// Answers `503` to this many requests for the manifest first.
    failures: Arc<Mutex<u32>>,
    token_requests: TokenRequests,
}

fn manifest(component: &[u8], layer_type: &str) -> Vec<u8> {
    json!({
        "schemaVersion": 2,
        "mediaType": MANIFEST,
        "config": {"mediaType": "application/vnd.wasm.config.v0+json",
                   "digest": format!("sha256:{}", sha256_hex(b"{}")), "size": 2},
        "layers": [{"mediaType": layer_type,
                    "digest": format!("sha256:{}", sha256_hex(component)),
                    "size": component.len()}]
    })
    .to_string()
    .into_bytes()
}

fn bearer(headers: &HeaderMap) -> bool {
    headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        == Some(format!("Bearer {TOKEN}").as_str())
}

async fn manifests(State(registry): State<Registry>, headers: HeaderMap) -> Response {
    if !bearer(&headers) {
        let challenge = format!(
            r#"Bearer realm="http://{}/token",service="test-registry""#,
            registry.address
        );
        return (StatusCode::UNAUTHORIZED, [(WWW_AUTHENTICATE, challenge)]).into_response();
    }
    let failing = {
        let mut failures = registry.failures.lock().unwrap();
        let failing = *failures > 0;
        *failures = failures.saturating_sub(1);
        failing
    };
    if failing {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    ([(CONTENT_TYPE, MANIFEST)], registry.manifest.to_vec()).into_response()
}

async fn token(State(registry): State<Registry>, headers: HeaderMap) -> Response {
    let authorization = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    registry
        .token_requests
        .lock()
        .unwrap()
        .push(authorization.clone());
    let expected = format!(
        "Basic {}",
        base64(format!("{USERNAME}:{PASSWORD}").as_bytes())
    );
    if authorization.as_deref() == Some(expected.as_str()) {
        axum::Json(json!({"token": TOKEN})).into_response()
    } else {
        StatusCode::UNAUTHORIZED.into_response()
    }
}

async fn blobs(
    State(registry): State<Registry>,
    Path(digest): Path<String>,
    headers: HeaderMap,
) -> Response {
    if bearer(&headers) {
        (
            StatusCode::TEMPORARY_REDIRECT,
            [(
                LOCATION,
                format!("http://{}/storage/{digest}", registry.address),
            )],
        )
            .into_response()
    } else {
        StatusCode::UNAUTHORIZED.into_response()
    }
}

async fn storage(State(registry): State<Registry>) -> Vec<u8> {
    registry.component.to_vec()
}

async fn started(layer_type: &str, failures: u32) -> Registry {
    let component = tokio::fs::read(WHOAMI).await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let registry = Registry {
        manifest: Blob::from(manifest(&component, layer_type)),
        component: Blob::from(component),
        address: listener.local_addr().unwrap(),
        failures: Arc::new(Mutex::new(failures)),
        token_requests: Arc::default(),
    };
    let app = Router::new()
        .route("/v2/acme/whoami/manifests/{digest}", get(manifests))
        .route("/v2/acme/whoami/blobs/{digest}", get(blobs))
        .route("/token", get(token))
        .route("/storage/{digest}", get(storage))
        .with_state(registry.clone());
    tokio::spawn(async move { axum::serve(listener, app).await });
    registry
}

fn config(registry: &Registry, reference: String) -> ServerConfig {
    ServerConfig {
        components: ComponentsConfig {
            install: BTreeMap::from([("who_am_i".to_owned(), reference)]),
            registries: BTreeMap::from([(
                "local".to_owned(),
                RegistryConfig {
                    host: registry.address.to_string(),
                    username: Some(USERNAME.to_owned()),
                    password: Some(Secret::new(PASSWORD)),
                    insecure: true,
                },
            )]),
            ..ComponentsConfig::default()
        },
        ..ServerConfig::default()
    }
}

fn pinned(registry: &Registry) -> String {
    format!(
        "{}/acme/whoami:1.0.0@sha256:{}",
        registry.address,
        sha256_hex(&registry.manifest)
    )
}

#[tokio::test]
async fn components_are_pulled_by_digest_with_the_registry_s_token() {
    let registry = started("application/wasm", 1).await;

    let loaded = components::load(
        &config(&registry, pinned(&registry)),
        &ComponentCalls::default(),
    )
    .await
    .unwrap();

    let names: Vec<&str> = loaded.iter().map(|extension| extension.name()).collect();
    assert_eq!(names, ["who-am-i"], "`_` stands for `-`");
    let expected = format!(
        "Basic {}",
        base64(format!("{USERNAME}:{PASSWORD}").as_bytes())
    );
    assert_eq!(
        *registry.token_requests.lock().unwrap(),
        [Some(expected.clone()), Some(expected)],
        "a token for the attempt the registry failed and one for the next"
    );
}

#[tokio::test]
async fn references_that_do_not_match_what_the_registry_serves_are_refused() {
    let registry = started("application/wasm", 0).await;
    let other = format!(
        "{}/acme/whoami@sha256:{}",
        registry.address,
        sha256_hex(b"another manifest")
    );
    let unpinned = format!("{}/acme/whoami:1.0.0", registry.address);
    for (reference, reason) in [
        (other, "does not match its digest"),
        (unpinned, "pinned by no digest"),
    ] {
        let error = components::load(&config(&registry, reference), &ComponentCalls::default())
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains(reason), "{error}");
    }

    let tar = started("application/vnd.oci.image.layer.v1.tar", 0).await;
    let error = components::load(&config(&tar, pinned(&tar)), &ComponentCalls::default())
        .await
        .err()
        .unwrap();
    assert!(
        error
            .to_string()
            .contains("no single application/wasm layer"),
        "{error}"
    );
}
