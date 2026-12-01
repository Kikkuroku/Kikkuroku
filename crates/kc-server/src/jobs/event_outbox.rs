use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use futures::{StreamExt, TryStreamExt, stream};
use kc_core::{EventPublisher, EventSink, SinkError};
use kc_model::{OutgoingEvent, ProviderId, RealmScoped, Tenant, Timestamp};
use kc_storage::{Page, StorageResult, Store};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_stream::wrappers::IntervalStream;
use tokio_util::sync::CancellationToken;

use super::claims::{TENANTS_AT_ONCE, claiming, retry_at, taken, within_budget};
use crate::config::OutboxConfig;
use crate::health::{Round, Rounds};
use crate::state::AppState;
use crate::telemetry::{self, DeliveryOutcome};

/// Why an event queued for a sink the server no longer has is given up.
const UNKNOWN_SINK: &str = "the server has no sink of this id";

/// Delivers the events the event outbox holds to their sinks, at least once each.
#[derive(Clone)]
pub struct EventOutboxJob {
    store: Arc<dyn Store>,
    events: EventPublisher,
    config: OutboxConfig,
    rounds: Rounds,
}

/// What a round did with the events it took.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeliveryRound {
    pub delivered: u64,
    /// Failed, to be tried again later.
    pub retried: u64,
    /// Failed for good, or too often.
    pub given_up: u64,
    /// When the oldest event queued at the start of the round was queued.
    pub oldest: Option<Timestamp>,
}

impl EventOutboxJob {
    /// The job with the state's store, sinks and `jobs.events` settings.
    pub fn for_state(state: &AppState) -> Self {
        Self {
            store: state.shared_store(),
            events: state.events().clone(),
            config: state.config().jobs.events.clone(),
            rounds: state.health().event_outbox().clone(),
        }
    }

    /// Runs rounds every `interval_secs` and whenever a request queued events, until
    /// `shutdown` is cancelled.
    pub fn spawn(self, shutdown: CancellationToken) -> JoinHandle<()> {
        let ticks = IntervalStream::new(tokio::time::interval(Duration::from_secs(
            self.config.interval_secs.get(),
        )))
        .map(drop);
        let woken = stream::unfold(self.events.clone(), |events| async move {
            events.queued().await;
            Some(((), events))
        });
        tokio::spawn(async move {
            stream::select(ticks, woken)
                .take_until(shutdown.cancelled_owned())
                .for_each(|()| self.logged_round())
                .await;
        })
    }

    /// Delivers the due events of every tenant, several tenants at a time; a tenant whose
    /// storage fails is skipped until the next round.
    pub async fn round(&self) -> StorageResult<DeliveryRound> {
        let now = Utc::now();
        let sys = self.store.begin_system().await?;
        let tenants = sys.tenants().list(Page::ALL).await?;
        sys.rollback().await?;
        let round = stream::iter(tenants)
            .map(|tenant| async move {
                self.tenant_round(&tenant, now)
                    .await
                    .unwrap_or_else(|err| {
                        tracing::warn!(tenant = %tenant.name, error = %err, "delivering queued events failed");
                        DeliveryRound::default()
                    })
            })
            .buffer_unordered(TENANTS_AT_ONCE)
            .fold(DeliveryRound::default(), |total, round| async move {
                total.and(round)
            })
            .await;
        let lag = round.lag(now);
        telemetry::event_outbox_lag(lag);
        self.rounds.record(Round {
            ended: Instant::now(),
            lag,
        });
        Ok(round)
    }

    async fn logged_round(&self) {
        match self.round().await {
            Ok(round) if round.delivered > 0 || round.retried > 0 || round.given_up > 0 => {
                tracing::debug!(?round, "delivered queued events");
            }
            Ok(_) => {}
            Err(err) => tracing::warn!(error = %err, "delivering queued events failed"),
        }
    }

    async fn tenant_round(&self, tenant: &Tenant, now: Timestamp) -> StorageResult<DeliveryRound> {
        let (claims, oldest) = claiming(|| self.claim(tenant, now)).await?;
        within_budget(claims, &self.config)
            .map(|claim| async move {
                let outcome = self.attempt(tenant, &claim).await;
                self.settle(tenant, claim, outcome).await
            })
            .buffer_unordered(self.config.concurrency.get())
            .try_fold(
                DeliveryRound {
                    oldest,
                    ..DeliveryRound::default()
                },
                |total, (sink, outcome)| async move {
                    telemetry::event_delivery(&sink, outcome);
                    Ok(total.and(DeliveryRound::of(outcome)))
                },
            )
            .await
    }

    /// Takes the tenant's due events for an attempt each, committed before anything is
    /// delivered; those another instance took first are left to it. Also returns when the
    /// oldest queued event was queued.
    async fn claim(
        &self,
        tenant: &Tenant,
        now: Timestamp,
    ) -> StorageResult<(Vec<OutgoingEvent>, Option<Timestamp>)> {
        let tx = self.store.begin(tenant.context()).await?;
        let outbox = tx.outgoing_events();
        let oldest = outbox.oldest().await?;
        let due = outbox.due(now, self.config.batch.get()).await?;
        if due.is_empty() {
            tx.rollback().await?;
            return Ok((Vec::new(), oldest));
        }
        let claimed: Vec<OutgoingEvent> = stream::iter(due)
            .then(|event| {
                let retry = retry_at(&self.config, now, event.attempts);
                outbox.update(event.attempting(retry))
            })
            .filter_map(|claimed| async move { taken(claimed).transpose() })
            .try_collect()
            .await?;
        tx.commit().await?;
        Ok((claimed, oldest))
    }

    async fn attempt(&self, tenant: &Tenant, event: &OutgoingEvent) -> Result<(), SinkError> {
        let sink = match self.events.sink(&event.sink) {
            Some(sink) => Some(sink),
            None => self.realm_sink(tenant, event).await?,
        }
        .ok_or_else(|| SinkError::permanent(UNKNOWN_SINK))?;
        sink.deliver(&event.event).await
    }

    /// The sink the event's realm installed under the name it was queued for, read in a
    /// transaction of its own that ends before the delivery.
    async fn realm_sink(
        &self,
        tenant: &Tenant,
        event: &OutgoingEvent,
    ) -> Result<Option<Arc<dyn EventSink>>, SinkError> {
        let tx = self
            .store
            .begin(tenant.context())
            .await
            .map_err(SinkError::retryable)?;
        let sink = self
            .events
            .sink_of(tx.as_ref(), event.realm_context(), &event.sink)
            .await;
        tx.rollback().await.map_err(SinkError::retryable)?;
        sink
    }

    /// Removes a delivered event, keeps a failed one for its retry or gives it up, in a
    /// transaction of its own.
    async fn settle(
        &self,
        tenant: &Tenant,
        event: OutgoingEvent,
        outcome: Result<(), SinkError>,
    ) -> StorageResult<(ProviderId, DeliveryOutcome)> {
        let tx = self.store.begin(tenant.context()).await?;
        let outbox = tx.outgoing_events();
        let sink = event.sink.clone();
        let settled = match outcome {
            Ok(()) => {
                outbox.delete(event.realm_context(), event.id).await?;
                DeliveryOutcome::Delivered
            }
            Err(err) if err.is_retryable() && event.attempts < self.config.attempts.get() => {
                taken(outbox.update(event.failed(err.to_string())).await)?;
                DeliveryOutcome::Retried
            }
            Err(err) => {
                tracing::warn!(
                    sink = %event.sink,
                    event = %event.event.id(),
                    attempts = event.attempts,
                    error = %err,
                    "an event was given up"
                );
                outbox.delete(event.realm_context(), event.id).await?;
                DeliveryOutcome::GivenUp
            }
        };
        tx.commit().await?;
        Ok((sink, settled))
    }
}

impl fmt::Debug for EventOutboxJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventOutboxJob")
            .field("events", &self.events)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl DeliveryRound {
    fn of(outcome: DeliveryOutcome) -> Self {
        let one = |kind| u64::from(outcome == kind);
        Self {
            delivered: one(DeliveryOutcome::Delivered),
            retried: one(DeliveryOutcome::Retried),
            given_up: one(DeliveryOutcome::GivenUp),
            oldest: None,
        }
    }

    fn and(self, other: Self) -> Self {
        Self {
            delivered: self.delivered.saturating_add(other.delivered),
            retried: self.retried.saturating_add(other.retried),
            given_up: self.given_up.saturating_add(other.given_up),
            oldest: self.oldest.into_iter().chain(other.oldest).min(),
        }
    }

    /// How long the oldest queued event had waited at `now`; zero when none was queued.
    #[must_use]
    pub fn lag(&self, now: Timestamp) -> Duration {
        self.oldest
            .and_then(|oldest| now.signed_duration_since(oldest).to_std().ok())
            .unwrap_or(Duration::ZERO)
    }
}
