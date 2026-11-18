use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use futures::future::join_all;
use kc_model::ProviderId;
use kc_storage::Store;
use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::{Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

use super::board::HealthBoard;
use super::checks::{self, StorageCheck};
use super::clock::ClockSkew;
use super::instance::InstanceReporter;
use super::report::{CheckReport, Gate, HealthReport};
use super::{HealthCheck, vocabulary};
use crate::components::{ComponentCalls, ComponentOrigin};
use crate::config::HealthConfig;
use crate::jobs::FollowsInvalidations;
use crate::telemetry::PoolStatistics;

/// The longest a check may take before it counts as failed.
pub(super) const CHECK_TIMEOUT: Duration = Duration::from_secs(5);
/// Rounds of a job that may pass without one ending before it counts as stalled.
const STALLED_ROUNDS: u32 = 3;

/// Probes the instance every interval and publishes the report to a [`HealthBoard`].
pub struct HealthMonitor {
    store: Arc<dyn Store>,
    checks: Vec<(ProviderId, Arc<dyn HealthCheck>)>,
    clock: Option<ClockSkew>,
    cache: Option<Arc<dyn FollowsInvalidations>>,
    pool: Option<Arc<dyn PoolStatistics>>,
    jobs: Vec<(&'static str, AbortHandle)>,
    event_rounds_every: Option<Duration>,
    components: Option<ComponentCalls>,
    reporter: Option<InstanceReporter>,
    board: HealthBoard,
    config: HealthConfig,
}

impl fmt::Debug for HealthMonitor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HealthMonitor")
            .field("clock", &self.clock)
            .field("jobs", &self.jobs)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl HealthMonitor {
    pub fn new(store: Arc<dyn Store>, board: HealthBoard, config: HealthConfig) -> Self {
        Self {
            store,
            checks: Vec::new(),
            clock: None,
            cache: None,
            pool: None,
            jobs: Vec::new(),
            event_rounds_every: None,
            components: None,
            reporter: None,
            board,
            config,
        }
    }

    /// Stores every round's report as the instance's, for operators to see the cluster.
    #[must_use]
    pub fn with_reporter(self, reporter: InstanceReporter) -> Self {
        Self {
            reporter: Some(reporter),
            ..self
        }
    }

    /// Watches the event outbox job, which ends a round at least every `every`.
    #[must_use]
    pub fn with_event_outbox(self, every: Duration) -> Self {
        Self {
            event_rounds_every: Some(every),
            ..self
        }
    }

    /// Watches the calls of the instance's components, counted in `calls`.
    #[must_use]
    pub fn with_components(self, calls: ComponentCalls) -> Self {
        Self {
            components: Some(calls),
            ..self
        }
    }

    /// Checks of extensions, gating readiness.
    #[must_use]
    pub fn with_checks(self, checks: Vec<(ProviderId, Arc<dyn HealthCheck>)>) -> Self {
        Self { checks, ..self }
    }

    #[must_use]
    pub fn with_clock(self, clock: ClockSkew) -> Self {
        Self {
            clock: Some(clock),
            ..self
        }
    }

    #[must_use]
    pub fn with_cache(self, cache: Arc<dyn FollowsInvalidations>) -> Self {
        Self {
            cache: Some(cache),
            ..self
        }
    }

    #[must_use]
    pub fn with_pool(self, pool: Arc<dyn PoolStatistics>) -> Self {
        Self {
            pool: Some(pool),
            ..self
        }
    }

    /// A background job that should run as long as the instance does.
    #[must_use]
    pub fn with_job(self, name: &'static str, job: AbortHandle) -> Self {
        Self {
            jobs: self.jobs.into_iter().chain([(name, job)]).collect(),
            ..self
        }
    }

    pub fn interval(&self) -> Duration {
        Duration::from_secs(self.config.interval_secs.get())
    }

    pub async fn round(&self, stopping: bool) {
        let report = self.probe(stopping).await;
        if let Some(reporter) = &self.reporter {
            reporter.report(&report);
        }
        self.board.publish(report, Instant::now());
    }

    pub fn spawn(self, shutdown: CancellationToken) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticks = tokio::time::interval(self.interval());
            ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    () = shutdown.cancelled() => break,
                    _ = ticks.tick() => self.round(shutdown.is_cancelled()).await,
                }
            }
        })
    }

    async fn probe(&self, stopping: bool) -> HealthReport {
        let (gating, clock) = tokio::join!(self.gating(), self.clock());
        let now = std::time::Instant::now();
        let reported =
            self.cache
                .iter()
                .map(|cache| checks::cache(cache.as_ref(), now))
                .chain(self.pool.iter().map(|pool| {
                    checks::pool(pool.as_ref(), self.config.pool_saturation_percent.get())
                }))
                .chain(
                    self.jobs
                        .iter()
                        .map(|(name, job)| checks::job(name, job, stopping)),
                )
                .chain(self.event_rounds_every.map(|every| {
                    checks::event_outbox(
                        self.board.event_outbox().latest(),
                        tokio::time::Instant::now(),
                        Duration::from_secs(self.config.outbox_lag_secs.get()),
                        every.saturating_mul(STALLED_ROUNDS),
                    )
                }))
                .chain(self.components.iter().map(|calls| {
                    checks::components(
                        calls.take(ComponentOrigin::Operator),
                        calls.take(ComponentOrigin::Realm),
                        self.config.component_failure_percent.get(),
                    )
                }));
        HealthReport::of(gating.into_iter().chain(clock).chain(reported).collect())
    }

    /// The checks gating readiness, the storage's and the extensions', run at once, each for at
    /// most [`CHECK_TIMEOUT`].
    async fn gating(&self) -> Vec<CheckReport> {
        let storage: Arc<dyn HealthCheck> = Arc::new(StorageCheck(Arc::clone(&self.store)));
        let named = [(vocabulary::STORAGE, &storage)].into_iter().chain(
            self.checks
                .iter()
                .map(|(name, check)| (name.as_str(), check)),
        );
        join_all(named.map(|(name, check)| async move {
            let outcome = tokio::time::timeout(CHECK_TIMEOUT, check.check())
                .await
                .unwrap_or_else(|_| Err(vocabulary::TIMED_OUT.to_owned()));
            CheckReport::of(name, Gate::Readiness, outcome)
        }))
        .await
    }

    /// The clock against the shared one, for at most [`CHECK_TIMEOUT`]. It runs alongside
    /// [`Self::gating`], so a round takes one timeout at most even when the database hangs,
    /// which the liveness stall budget counts on.
    async fn clock(&self) -> Option<CheckReport> {
        let clock = self.clock.as_ref()?;
        Some(
            tokio::time::timeout(CHECK_TIMEOUT, clock.check())
                .await
                .unwrap_or_else(|_| {
                    CheckReport::down(
                        vocabulary::CLOCK,
                        Gate::Readiness,
                        vocabulary::TIMED_OUT.to_owned(),
                    )
                }),
        )
    }
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use chrono::{DateTime, Utc};
    use kc_storage_memory::MemoryStore;

    use super::super::clock::DatabaseClock;
    use super::*;

    /// A dependency that never answers.
    struct Hanging;

    #[async_trait]
    impl HealthCheck for Hanging {
        async fn check(&self) -> Result<(), String> {
            std::future::pending().await
        }
    }

    #[async_trait]
    impl DatabaseClock for Hanging {
        async fn now(&self) -> Result<DateTime<Utc>, String> {
            std::future::pending().await
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_round_takes_one_timeout_however_many_checks_hang() {
        let monitor = HealthMonitor::new(
            Arc::new(MemoryStore::new()),
            HealthBoard::default(),
            HealthConfig::default(),
        )
        .with_checks(vec![(
            ProviderId::from_builtin("hanging"),
            Arc::new(Hanging),
        )])
        .with_clock(ClockSkew::new(Arc::new(Hanging), Duration::from_secs(1)));

        let started = Instant::now();
        let report = monitor.probe(false).await;

        assert_eq!(started.elapsed(), CHECK_TIMEOUT);
        let timed_out: Vec<&str> = report
            .checks()
            .iter()
            .filter(|check| check.reason() == Some(vocabulary::TIMED_OUT))
            .map(CheckReport::name)
            .collect();
        assert_eq!(timed_out, ["hanging", vocabulary::CLOCK]);
    }
}
