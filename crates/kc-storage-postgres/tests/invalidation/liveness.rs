//! Listeners whose connection goes silent without breaking, as in a network partition or with a
//! frozen server.

use std::time::Duration;

use futures::StreamExt;
use kc_cache::{Invalidation, InvalidationBus};
use kc_storage_postgres::{Liveness, PgInvalidationBus};
use tokio::sync::mpsc;

use crate::support::{SHARED_SERVER, fresh_store, isolated_store};

const QUICK: Liveness = Liveness {
    heartbeat_every: Duration::from_millis(100),
    silence_limit: Duration::from_millis(500),
};
const FROZEN_FOR: Duration = Duration::from_secs(2);
const RECOVERED_WITHIN: Duration = Duration::from_secs(30);

/// The invalidations of `bus`, received in the background as a cache following them does.
fn following(bus: &PgInvalidationBus) -> mpsc::UnboundedReceiver<Invalidation> {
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
    assert_eq!(invalidations.recv().await, Some(Invalidation::All));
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
    assert_eq!(invalidations.recv().await, Some(Invalidation::All));

    server.pause().await.expect("freeze the server");
    tokio::time::sleep(FROZEN_FOR).await;
    server.unpause().await.expect("thaw the server");
    let recovered = tokio::time::timeout(RECOVERED_WITHIN, invalidations.recv())
        .await
        .expect("listening again");
    assert_eq!(
        recovered,
        Some(Invalidation::All),
        "and the cache is flushed"
    );
}
