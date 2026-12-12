//! A server whose PostgreSQL stops or freezes: every request answers within the pool's acquire
//! timeout, as unavailable with `Retry-After`, never as a conflict. Without a cache, as when the
//! cache stops trusting itself because its invalidation listener lost the database, every step
//! of a request asks the storage; with one that still trusts itself, as in the seconds before
//! its listener notices the silence, the tenant and the realm come from the cache and the
//! bearer token's session is the first read that fails.

use std::num::NonZeroU64;
use std::path::Path;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER};
use axum::http::{Request, StatusCode};
use chrono::Utc;
use http_body_util::BodyExt;
use kc_crypto::base64;
use kc_media::MediaType;
use kc_model::{ProvidedSecret, Secret};
use kc_server::bootstrap::bootstrap;
use kc_server::config::{
    AdminClientConfig, BootstrapConfig, CacheConfig, EncryptionConfig, KeyConfig, KeyId, KeySource,
    Migrations, PoolConfig, PrivilegedRole, StorageConfig,
};
use kc_server::{AppState, OidcServices, ServerConfig, app, open_storage};
use kc_storage_postgres::IsolationBypassed;
use serde_json::Value;
use testcontainers_modules::postgres::Postgres;
use testcontainers_modules::testcontainers::runners::AsyncRunner;
use testcontainers_modules::testcontainers::{ContainerAsync, ImageExt};
use tower::ServiceExt;
use uuid::Uuid;

const LABEL: &str = "kikkuroku.tests";
const LABEL_VALUE: &str = "kc-server";
const POSTGRES_TAG: &str = "17-alpine";
const ACQUIRE_TIMEOUT_SECS: u64 = 2;
/// How much longer than the acquire timeout an answer may take: one wait, not several.
const MARGIN: Duration = Duration::from_millis(1500);
const CLIENT: &str = "automation";
const SECRET: &str = "automation-secret-with-at-least-32-characters";
const TOKEN: &str = "/t/system/realms/master/protocol/openid-connect/token";
const DISCOVERY: &str = "/t/system/realms/master/.well-known/openid-configuration";
const ADMIN: &str = "/t/system/admin/v1/realms/master/settings/sessions";
/// The key encryption key's bytes.
const KEY: [u8; 32] = [7; 32];
/// What an answer says when the storage is gone: no word of a conflicting writer.
const CONFLICT: &str = "concurrent";

struct Answer {
    status: StatusCode,
    retry_after: Option<String>,
    body: Value,
    took: Duration,
}

async fn send(app: &Router, request: Request<Body>) -> Answer {
    let started = Instant::now();
    let response = app.clone().oneshot(request).await.unwrap();
    let took = started.elapsed();
    let status = response.status();
    let retry_after = response
        .headers()
        .get(RETRY_AFTER)
        .map(|value| value.to_str().unwrap().to_owned());
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    Answer {
        status,
        retry_after,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        took,
    }
}

fn token_request() -> Request<Body> {
    Request::post(TOKEN)
        .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
        .body(Body::from(format!(
            "grant_type=client_credentials&client_id={CLIENT}&client_secret={SECRET}"
        )))
        .unwrap()
}

/// The server on `database`, sealing secrets with the key in `key_file`, as installations do.
async fn server(
    database: &ContainerAsync<Postgres>,
    key_file: &Path,
    cache: Option<CacheConfig>,
) -> (Router, String) {
    let host = database.get_host().await.unwrap();
    let port = database.get_host_port_ipv4(5432).await.unwrap();
    let config = ServerConfig {
        storage: StorageConfig::Postgres {
            url: Secret::new(format!(
                "postgres://postgres:postgres@{host}:{port}/postgres"
            )),
            encryption: Some(EncryptionConfig {
                key: KeyConfig {
                    id: KeyId::try_from("kek-1".to_owned()).unwrap(),
                    source: KeySource::File {
                        file: key_file.to_owned(),
                    },
                },
                previous: Vec::new(),
                accept_unsealed: false,
            }),
            pool: PoolConfig {
                acquire_timeout_secs: NonZeroU64::new(ACQUIRE_TIMEOUT_SECS).unwrap(),
                ..PoolConfig::default()
            },
            migrations: Migrations::Apply,
            privileged_role: PrivilegedRole::Warn,
        },
        bootstrap: BootstrapConfig {
            admin_client: Some(AdminClientConfig {
                client_id: CLIENT.parse().unwrap(),
                secret: ProvidedSecret::parse(SECRET).unwrap(),
            }),
            ..BootstrapConfig::default()
        },
        cache,
        ..ServerConfig::default()
    };
    let storage = open_storage(&config.storage, config.cache).await.unwrap();
    bootstrap(
        storage.store.as_ref(),
        &config.tenancy.system_tenant,
        &config.bootstrap,
        Utc::now(),
    )
    .await
    .unwrap();
    let oidc = OidcServices::for_config(&config).unwrap();
    let app = app(AppState::new(storage.store, config).with_oidc(oidc));
    let token = send(&app, token_request()).await;
    assert_eq!(token.status, StatusCode::OK, "{}", token.body);
    (app, token.body["access_token"].as_str().unwrap().to_owned())
}

/// What the three kinds of endpoint answer now, each within the acquire timeout.
async fn answers_within_the_timeout(app: &Router, token: &str, phase: &str) {
    let admin = Request::get(ADMIN)
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let discovery = Request::get(DISCOVERY).body(Body::empty()).unwrap();
    for (name, request) in [
        ("admin API", admin),
        ("token endpoint", token_request()),
        ("discovery", discovery),
    ] {
        let answer = send(app, request).await;
        assert!(
            answer.took < Duration::from_secs(ACQUIRE_TIMEOUT_SECS) + MARGIN,
            "{phase}: {name} took {:?}",
            answer.took
        );
        if answer.status.is_success() {
            continue;
        }
        assert_eq!(
            answer.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{phase}: {name}: {}",
            answer.body
        );
        assert!(
            answer.retry_after.is_some(),
            "{phase}: {name} without Retry-After"
        );
        let kind = answer.body["kind"]
            .as_str()
            .or_else(|| answer.body["error"].as_str());
        assert!(
            matches!(kind, Some("unavailable" | "temporarily_unavailable")),
            "{phase}: {name}: {}",
            answer.body
        );
        let description = answer.body["detail"]
            .as_str()
            .or_else(|| answer.body["error_description"].as_str())
            .unwrap_or_default();
        assert!(
            !description.contains(CONFLICT),
            "{phase}: {name}: {}",
            answer.body
        );
    }
}

/// Freezes, then stops the database under a server with `cache`.
async fn outage(cache: Option<CacheConfig>) {
    let database = Postgres::default()
        .with_tag(POSTGRES_TAG)
        .with_label(LABEL, LABEL_VALUE)
        .start()
        .await
        .unwrap();
    let key_file = std::env::temp_dir().join(format!("kikkuroku-kek-{}", Uuid::now_v7()));
    std::fs::write(&key_file, base64(&KEY)).unwrap();
    let (app, token) = server(&database, &key_file, cache).await;
    std::fs::remove_file(&key_file).unwrap();

    database.pause().await.unwrap();
    answers_within_the_timeout(&app, &token, "frozen").await;
    database.unpause().await.unwrap();

    database.stop().await.unwrap();
    answers_within_the_timeout(&app, &token, "stopped").await;
}

#[tokio::test]
async fn a_frozen_or_stopped_database_is_unavailable_within_the_acquire_timeout() {
    outage(None).await;
}

#[tokio::test]
async fn a_cache_that_still_trusts_itself_does_not_turn_the_outage_into_a_conflict() {
    outage(Some(CacheConfig::default())).await;
}

#[tokio::test]
async fn a_database_role_that_bypasses_row_level_security_is_refused_at_startup() {
    let database = Postgres::default()
        .with_tag(POSTGRES_TAG)
        .with_label(LABEL, LABEL_VALUE)
        .start()
        .await
        .unwrap();
    let host = database.get_host().await.unwrap();
    let port = database.get_host_port_ipv4(5432).await.unwrap();
    let as_superuser = |privileged_role| StorageConfig::Postgres {
        url: Secret::new(format!(
            "postgres://postgres:postgres@{host}:{port}/postgres"
        )),
        encryption: None,
        pool: PoolConfig::default(),
        migrations: Migrations::Apply,
        privileged_role,
    };

    let refused = open_storage(&as_superuser(PrivilegedRole::Refuse), None)
        .await
        .unwrap_err();
    assert!(
        std::error::Error::source(&refused)
            .is_some_and(<dyn std::error::Error>::is::<IsolationBypassed>),
        "unexpected error: {refused}"
    );
    open_storage(&as_superuser(PrivilegedRole::Warn), None)
        .await
        .expect("the setting lets a privileged role serve");
}
