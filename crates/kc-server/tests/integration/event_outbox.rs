//! The event outbox job: delivery, retries and giving up.

use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use kc_core::{EventSink, SinkError};
use kc_model::{
    Event, EventId, EventKind, LoginEvent, OutgoingEvent, OutgoingEventId, ProviderId, Realm,
    RealmId, Tenant, TenantId, TimeDelta, Timestamp,
};
use kc_server::config::{JobsConfig, OutboxConfig, StorageConfig};
use kc_server::extension::Extensions;
use kc_server::jobs::{DeliveryRound, EventOutboxJob};
use kc_server::{AppState, ServerConfig, open_store};
use kc_storage::Store;

const TENANT: &str = "acme";
const REALM: &str = "main";
const SINK: &str = "recorder";
const UNKNOWN_SINK: &str = "removed";
const REFUSAL: &str = "refused";
const UNREACHABLE: &str = "unreachable";
const ALL: usize = 10;
/// Sorts before `TENANT`, so its events are the first a round takes.
const SLOW_TENANT: &str = "aaa";
const SLOW_SINK: &str = "slow";
/// How long the slow sink keeps every event: longer than the time between two rounds.
const SLOW_DELIVERY: Duration = Duration::from_secs(40);
const SLOW_EVENTS: usize = 9;

struct SlowSink;

#[async_trait]
impl EventSink for SlowSink {
    async fn deliver(&self, _: &Event) -> Result<(), SinkError> {
        tokio::time::sleep(SLOW_DELIVERY).await;
        Ok(())
    }
}

/// How the sink answers every delivery.
#[derive(Debug, Clone, Copy)]
enum Answer {
    Accept,
    Retry,
    Refuse,
}

/// Answers with its answer and keeps the ids of the events it was given.
struct Recorder {
    answer: Answer,
    received: Mutex<Vec<EventId>>,
}

#[async_trait]
impl EventSink for Recorder {
    async fn deliver(&self, event: &Event) -> Result<(), SinkError> {
        self.received.lock().unwrap().push(event.id());
        match self.answer {
            Answer::Accept => Ok(()),
            Answer::Retry => Err(SinkError::retryable(UNREACHABLE)),
            Answer::Refuse => Err(SinkError::permanent(REFUSAL)),
        }
    }
}

struct Fixture {
    store: Arc<dyn Store>,
    tenant: Tenant,
    realm: Realm,
    job: EventOutboxJob,
    sink: Arc<Recorder>,
}

/// `acme/main` and a job delivering to a `recorder` sink that answers `answer`; failed
/// deliveries are due again at once.
async fn fixture(answer: Answer, attempts: u32) -> Fixture {
    let store = open_store(&StorageConfig::Memory, None).await.unwrap();
    let now = Timestamp::now();
    let sys = store.begin_system().await.unwrap();
    let tenant = sys
        .tenants()
        .create(Tenant::new(
            TenantId::generate(),
            TENANT.parse().unwrap(),
            now,
        ))
        .await
        .unwrap();
    sys.commit().await.unwrap();
    let tx = store.begin(tenant.context()).await.unwrap();
    let realm = tx
        .realms()
        .create(Realm::new(
            RealmId::generate(),
            tenant.context(),
            REALM.parse().unwrap(),
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let sink = Arc::new(Recorder {
        answer,
        received: Mutex::new(Vec::new()),
    });
    let config = ServerConfig {
        jobs: JobsConfig {
            events: OutboxConfig {
                attempts: NonZeroU32::new(attempts).unwrap(),
                backoff_secs: 0,
                ..OutboxConfig::default()
            },
            ..JobsConfig::default()
        },
        ..ServerConfig::default()
    };
    let state = AppState::new(Arc::clone(&store), config).with_extensions(
        Extensions::default()
            .with_event_sink(SINK.parse().unwrap(), sink.clone())
            .with_event_sink(SLOW_SINK.parse().unwrap(), Arc::new(SlowSink)),
    );
    Fixture {
        job: EventOutboxJob::for_state(&state),
        store,
        tenant,
        realm,
        sink,
    }
}

fn outgoing(realm: &Realm, sink: &str, at: Timestamp) -> OutgoingEvent {
    let event = Event::Login(LoginEvent::new(
        EventId::generate(),
        realm.context(),
        EventKind::Login,
        at,
    ));
    OutgoingEvent::new(
        OutgoingEventId::generate(),
        sink.parse::<ProviderId>().unwrap(),
        event,
        at,
    )
}

/// A tenant sorting first with `SLOW_EVENTS` queued for the slow sink.
async fn slow_tenant(store: &Arc<dyn Store>) {
    let sys = store.begin_system().await.unwrap();
    let tenant = sys
        .tenants()
        .create(Tenant::new(
            TenantId::generate(),
            SLOW_TENANT.parse().unwrap(),
            Timestamp::now(),
        ))
        .await
        .unwrap();
    sys.commit().await.unwrap();
    let tx = store.begin(tenant.context()).await.unwrap();
    let realm = tx
        .realms()
        .create(Realm::new(
            RealmId::generate(),
            tenant.context(),
            REALM.parse().unwrap(),
        ))
        .await
        .unwrap();
    for _ in 0..SLOW_EVENTS {
        tx.outgoing_events()
            .enqueue(outgoing(&realm, SLOW_SINK, Timestamp::now()))
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
}

impl Fixture {
    async fn enqueue(&self, sink: &str, at: Timestamp) -> OutgoingEvent {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let queued = tx
            .outgoing_events()
            .enqueue(outgoing(&self.realm, sink, at))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        queued
    }

    async fn queued(&self) -> Vec<OutgoingEvent> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        tx.outgoing_events()
            .due(Timestamp::now() + TimeDelta::days(1), ALL)
            .await
            .unwrap()
    }

    fn received(&self) -> Vec<EventId> {
        self.sink.received.lock().unwrap().clone()
    }
}

fn counts(round: DeliveryRound) -> (u64, u64, u64) {
    (round.delivered, round.retried, round.given_up)
}

#[tokio::test]
async fn delivered_events_leave_the_outbox() {
    let fixture = fixture(Answer::Accept, 3).await;
    let queued_at = Timestamp::now() - TimeDelta::seconds(30);
    let queued = fixture.enqueue(SINK, queued_at).await;

    let round = fixture.job.round().await.unwrap();
    assert_eq!(counts(round), (1, 0, 0));
    assert_eq!(round.oldest, Some(queued_at), "the lag is measured first");
    assert!(round.lag(Timestamp::now()).as_secs() >= 30);
    assert_eq!(fixture.received(), [queued.event.id()]);
    assert_eq!(fixture.queued().await, []);

    let idle = fixture.job.round().await.unwrap();
    assert_eq!(idle, DeliveryRound::default());
}

#[tokio::test]
async fn failures_that_may_pass_are_retried_until_the_attempts_run_out() {
    let fixture = fixture(Answer::Retry, 2).await;
    let queued = fixture.enqueue(SINK, Timestamp::now()).await;

    assert_eq!(counts(fixture.job.round().await.unwrap()), (0, 1, 0));
    let waiting = fixture.queued().await;
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].attempts, 1);
    assert_eq!(waiting[0].last_error.as_deref(), Some(UNREACHABLE));

    assert_eq!(counts(fixture.job.round().await.unwrap()), (0, 0, 1));
    assert_eq!(fixture.queued().await, []);
    assert_eq!(
        fixture.received(),
        [queued.event.id(), queued.event.id()],
        "the same event, with the same id, on every attempt"
    );
}

#[tokio::test]
async fn refused_events_and_events_for_unknown_sinks_are_given_up() {
    let fixture = fixture(Answer::Refuse, 3).await;
    fixture.enqueue(SINK, Timestamp::now()).await;
    fixture.enqueue(UNKNOWN_SINK, Timestamp::now()).await;

    assert_eq!(counts(fixture.job.round().await.unwrap()), (0, 0, 2));
    assert_eq!(fixture.received().len(), 1);
    assert_eq!(fixture.queued().await, []);
}

#[tokio::test(start_paused = true)]
async fn a_slow_sink_of_one_tenant_delays_no_other_tenants_events() {
    let fixture = fixture(Answer::Accept, 3).await;
    slow_tenant(&fixture.store).await;
    let queued = fixture.enqueue(SINK, Timestamp::now()).await;

    let started = tokio::time::Instant::now();
    let job = fixture.job.clone();
    let running = tokio::spawn(async move { job.round().await });
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        fixture.received(),
        [queued.event.id()],
        "the other tenant's event waits for no slow delivery"
    );

    let round = running.await.unwrap().unwrap();
    assert!(round.delivered < 1 + SLOW_EVENTS as u64, "{round:?}");
    assert!(
        started.elapsed() < SLOW_DELIVERY * 2,
        "the slow tenant's share of the round ends with the time between two rounds, \
         not with its queue: {:?}",
        started.elapsed()
    );
}
