//! Listeners whose connection goes silent without breaking, as in a network partition or with a
//! frozen server.

use std::time::Duration;

use futures::StreamExt;
use kc_cache::{BusNotice, Invalidation, InvalidationBus};
use kc_storage_postgres::{Liveness, PgInvalidationBus};
use sea_query::{Expr, ExprTrait, Func, Iden, PostgresQueryBuilder, Query};
use sea_query_sqlx::SqlxBinder;
use sqlx::AssertSqlSafe;
use tokio::sync::mpsc;

use crate::support::{SHARED_SERVER, fresh_store, isolated_store};

const QUICK: Liveness = Liveness {
    heartbeat_every: Duration::from_millis(100),
    silence_limit: Duration::from_millis(500),
};
const FROZEN_FOR: Duration = Duration::from_secs(2);
const RECOVERED_WITHIN: Duration = Duration::from_secs(30);
const FLUSH: BusNotice = BusNotice::Invalidated(Invalidation::All);

/// What `bus` tells, received in the background as a cache following it does.
fn following(bus: &PgInvalidationBus) -> mpsc::UnboundedReceiver<BusNotice> {
    let (sender, received) = mpsc::unbounded_channel();
    let mut invalidations = bus.subscribe();
    tokio::spawn(async move {
        while let Some(invalidation) = invalidations.next().await {
            if sender.send(invalidation).is_err() {
                break;
            }
        }
    });
    received
}

#[tokio::test]
async fn heartbeats_keep_a_quiet_listener_listening() {
    let database = fresh_store().await;
    let bus = PgInvalidationBus::new(database.pool().clone()).with_liveness(QUICK);
    let mut invalidations = following(&bus);
    assert_eq!(invalidations.recv().await, Some(FLUSH));
    assert!(
        tokio::time::timeout(QUICK.silence_limit * 4, invalidations.recv())
            .await
            .is_err(),
        "no reconnect while heartbeats arrive"
    );
}

#[tokio::test]
async fn a_listener_gone_silent_reconnects_and_flushes() {
    if std::env::var(SHARED_SERVER).is_ok() {
        return;
    }
    let database = isolated_store().await;
    let Some(server) = database.container() else {
        return;
    };
    let bus = PgInvalidationBus::new(database.pool().clone()).with_liveness(QUICK);
    let mut invalidations = following(&bus);
    assert_eq!(invalidations.recv().await, Some(FLUSH));

    assert!(server.pause().await.is_ok(), "freeze the server");
    tokio::time::sleep(FROZEN_FOR).await;
    assert!(server.unpause().await.is_ok(), "thaw the server");
    let mut next = async || {
        tokio::time::timeout(RECOVERED_WITHIN, invalidations.recv())
            .await
            .ok()
            .flatten()
    };
    assert_eq!(
        next().await,
        Some(BusNotice::Lost),
        "the cache stops trusting itself"
    );
    assert_eq!(
        next().await,
        Some(FLUSH),
        "and is flushed once listening again"
    );
}

#[derive(Iden)]
enum PgStatActivity {
    Table,
    ApplicationName,
    Datname,
}

#[derive(Iden)]
enum Function {
    CurrentDatabase,
}

/// The application name operators find the listener by in `pg_stat_activity`.
const LISTENER_NAME: &str = "kikkuroku-invalidations";

#[tokio::test]
async fn the_listener_is_named_apart_from_the_pool() {
    let database = fresh_store().await;
    let bus = PgInvalidationBus::new(database.pool().clone()).with_liveness(QUICK);
    let mut invalidations = following(&bus);
    assert_eq!(invalidations.recv().await, Some(FLUSH));
    let (sql, values) = Query::select()
        .expr(Func::count(Expr::col(PgStatActivity::ApplicationName)))
        .from(PgStatActivity::Table)
        .and_where(Expr::col(PgStatActivity::ApplicationName).eq(LISTENER_NAME))
        .and_where(Expr::col(PgStatActivity::Datname).eq(Func::cust(Function::CurrentDatabase)))
        .build_sqlx(PostgresQueryBuilder);
    let listening: i64 = sqlx::query_scalar_with(AssertSqlSafe(sql), values)
        .fetch_one(database.pool())
        .await
        .unwrap();
    assert_eq!(listening, 1);
}
