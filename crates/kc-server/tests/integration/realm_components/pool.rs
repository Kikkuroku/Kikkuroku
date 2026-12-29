//! Components of one realm that never answer leave database connections to every other tenant.

use std::num::{NonZeroU32, NonZeroU64};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use futures::future::join_all;
use kc_model::Secret;
use kc_server::ServerConfig;
use kc_server::config::{
    CacheConfig, CacheInvalidation, ComponentsConfig, Migrations, PoolConfig, PrivilegedRole,
    RealmComponentsConfig, StorageConfig,
};
use kc_server::open_store;
use serde_json::json;
use testcontainers_modules::postgres::Postgres;
use testcontainers_modules::testcontainers::ImageExt;
use testcontainers_modules::testcontainers::runners::AsyncRunner;

use super::mappers::{BACKEND, BACKEND_SECRET, backend};
use super::{OPERATOR, SECRET, TENANT, administered, config, instance, provision, token_response};

const LABEL: &str = "kikkuroku.tests";
const LABEL_VALUE: &str = "kc-server";
const POSTGRES_TAG: &str = "17-alpine";
const OTHER_TENANT: &str = "beta";
/// Requests to the hostile realm at once, more than the pool has connections.
const REQUESTS: usize = 12;
/// How long the hostile realm's requests get to take what they can.
const HEAD_START: Duration = Duration::from_millis(500);
const PROMPT: Duration = Duration::from_secs(1);

/// One call at a time and one waiting, for seconds each, of a pool of four connections.
fn cramped(database: String) -> ServerConfig {
    let seconds = |count: u64| NonZeroU64::new(count * 1000).unwrap();
    ServerConfig {
        storage: StorageConfig::Postgres {
            url: Secret::new(database),
            encryption: None,
            pool: PoolConfig {
                max_connections: NonZeroU32::new(4).unwrap(),
                ..PoolConfig::default()
            },
            migrations: Migrations::Apply,
            privileged_role: PrivilegedRole::Warn,
        },
        cache: Some(CacheConfig {
            invalidation: Some(CacheInvalidation::Local),
            ..CacheConfig::default()
        }),
        ..config(|components| ComponentsConfig {
            realms: RealmComponentsConfig {
                enabled: true,
                cpu_millis: seconds(60),
                wall_millis: seconds(10),
                mapping_wall_millis: seconds(3),
                queue_millis: seconds(10),
                concurrency: NonZeroU32::MIN,
                waiting: 1,
                ..components.realms
            },
            ..components
        })
    }
}

#[tokio::test]
async fn components_that_never_answer_leave_connections_to_other_tenants() {
    let database = Postgres::default()
        .with_tag(POSTGRES_TAG)
        .with_label(LABEL, LABEL_VALUE)
        .start()
        .await
        .unwrap();
    let host = database.get_host().await.unwrap();
    let port = database.get_host_port_ipv4(5432).await.unwrap();
    let config = cramped(format!(
        "postgres://postgres:postgres@{host}:{port}/postgres"
    ));
    let store = open_store(&config.storage, config.cache).await.unwrap();
    let realm = provision(store.as_ref(), TENANT).await;
    provision(store.as_ref(), OTHER_TENANT).await;
    backend(store.as_ref(), &realm, "loop").await;
    let app = instance(store, config);
    let admin = administered(app.clone()).await;
    admin.install(&json!({"prefix": "acme-"})).await;

    let hostile =
        join_all((0..REQUESTS).map(|_| token_response(&app, TENANT, BACKEND, BACKEND_SECRET)));
    let other = async {
        tokio::time::sleep(HEAD_START).await;
        let started = Instant::now();
        let (status, body) = token_response(&app, OTHER_TENANT, OPERATOR, SECRET).await;
        (status, body, started.elapsed())
    };
    let (hostile, (status, body, took)) = tokio::join!(hostile, other);

    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(took < PROMPT, "{took:?}");
    assert!(hostile.iter().all(|(status, _)| status.is_server_error()));
}
