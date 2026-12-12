//! Registrations racing for the last use of an initial access token, on PostgreSQL, where
//! each request runs in its own `REPEATABLE READ` transaction: the first to take the use wins,
//! and a request that read the count before the winner committed fails as a conflict (503).

use axum::http::{Method, StatusCode};
use futures::future::join_all;
use kc_model::Secret;
use kc_server::config::{Migrations, PoolConfig, PrivilegedRole, StorageConfig};
use kc_server::{AppState, ServerConfig, app, open_storage};
use serde_json::json;
use testcontainers_modules::postgres::Postgres;
use testcontainers_modules::testcontainers::ImageExt;
use testcontainers_modules::testcontainers::runners::AsyncRunner;

use super::{REALM, REDIRECT_URI, REGISTRATIONS, issued, realm_on, request, send};

const LABEL: &str = "kikkuroku.tests";
const LABEL_VALUE: &str = "kc-server";
const POSTGRES_TAG: &str = "17-alpine";
/// Registrations sent at once with a token good for one.
const RACERS: usize = 6;
/// How often the race is run, each time with a new token: a race is not lost every time.
const ROUNDS: usize = 10;

#[tokio::test]
async fn racing_registrations_never_exceed_the_count_of_their_token() {
    let database = Postgres::default()
        .with_tag(POSTGRES_TAG)
        .with_label(LABEL, LABEL_VALUE)
        .start()
        .await
        .unwrap();
    let host = database.get_host().await.unwrap();
    let port = database.get_host_port_ipv4(5432).await.unwrap();
    let storage = StorageConfig::Postgres {
        url: Secret::new(format!(
            "postgres://postgres:postgres@{host}:{port}/postgres"
        )),
        encryption: None,
        pool: PoolConfig::default(),
        migrations: Migrations::Apply,
        privileged_role: PrivilegedRole::Warn,
    };
    let store = open_storage(&storage, None).await.unwrap().store;
    let collection = [REALM, REGISTRATIONS].concat();
    let metadata = json!({"redirect_uris": [REDIRECT_URI]}).to_string();
    let realm = realm_on(store.as_ref()).await;
    let app = app(AppState::new(store.clone(), ServerConfig::default()));

    for round in 0..ROUNDS {
        let token = issued(store.as_ref(), realm).await;
        let answers = join_all((0..RACERS).map(|_| {
            send(
                &app,
                request(
                    Method::POST,
                    &collection,
                    Some(&token),
                    Some(metadata.clone()),
                ),
            )
        }))
        .await;
        let statuses: Vec<StatusCode> = answers.iter().map(|answer| answer.status).collect();
        let created = statuses
            .iter()
            .filter(|status| **status == StatusCode::CREATED)
            .count();
        assert_eq!(created, 1, "round {round}: {statuses:?}");
        assert!(
            statuses.iter().all(|status| matches!(
                *status,
                StatusCode::CREATED | StatusCode::UNAUTHORIZED | StatusCode::SERVICE_UNAVAILABLE
            )),
            "round {round}: the others find the token used up or are told to retry: {statuses:?}"
        );
    }
}
