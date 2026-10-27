//! The event outbox job: delivery, retries and giving up.

use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{TimeDelta, Utc};
use kc_core::{EventSink, SinkError};
use kc_model::{
    Event, EventId, EventKind, LoginEvent, OutgoingEvent, OutgoingEventId, ProviderId, Realm,
    RealmId, Tenant, TenantId, Timestamp,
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
    let now = Utc::now();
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
        Extensions::default().with_event_sink(SINK.parse().unwrap(), sink.clone()),
    );
    Fixture {
        job: EventOutboxJob::for_state(&state),
        store,
        tenant,
        realm,
        sink,
    }
}

impl Fixture {
    async fn enqueue(&self, sink: &str, at: Timestamp) -> OutgoingEvent {
        let event = Event::Login(LoginEvent::new(
            EventId::generate(),
            self.realm.context(),
            EventKind::Login,
            at,
        ));
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let queued = tx
            .outgoing_events()
            .enqueue(OutgoingEvent::new(
                OutgoingEventId::generate(),
                sink.parse::<ProviderId>().unwrap(),
                event,
                at,
            ))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        queued
    }

    async fn queued(&self) -> Vec<OutgoingEvent> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        tx.outgoing_events()
            .due(Utc::now() + TimeDelta::days(1), ALL)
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
    let queued_at = Utc::now() - TimeDelta::seconds(30);
    let queued = fixture.enqueue(SINK, queued_at).await;

    let round = fixture.job.round().await.unwrap();
    assert_eq!(counts(round), (1, 0, 0));
    assert_eq!(round.oldest, Some(queued_at), "the lag is measured first");
    assert!(round.lag(Utc::now()).as_secs() >= 30);
    assert_eq!(fixture.received(), [queued.event.id()]);
    assert_eq!(fixture.queued().await, []);

    let idle = fixture.job.round().await.unwrap();
    assert_eq!(idle, DeliveryRound::default());
}

#[tokio::test]
async fn failures_that_may_pass_are_retried_until_the_attempts_run_out() {
    let fixture = fixture(Answer::Retry, 2).await;
    let queued = fixture.enqueue(SINK, Utc::now()).await;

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
    fixture.enqueue(SINK, Utc::now()).await;
    fixture.enqueue(UNKNOWN_SINK, Utc::now()).await;

    assert_eq!(counts(fixture.job.round().await.unwrap()), (0, 0, 2));
    assert_eq!(fixture.received().len(), 1);
    assert_eq!(fixture.queued().await, []);
}
