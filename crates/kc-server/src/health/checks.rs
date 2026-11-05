use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use kc_cache::Coherence;
use kc_storage::{Page, Store};
use tokio::task::AbortHandle;

use super::HealthCheck;
use super::report::{CheckReport, Gate};
use super::rounds::Round;
use super::vocabulary;
use crate::components::CallCounts;
use crate::jobs::FollowsInvalidations;
use crate::telemetry::PoolStatistics;

const PROBE: Page = Page::new(0, 1);
const WHOLE: u64 = 100;

pub(super) struct StorageCheck(pub(super) Arc<dyn Store>);

#[async_trait]
impl HealthCheck for StorageCheck {
    async fn check(&self) -> Result<(), String> {
        let unavailable = |_| vocabulary::UNAVAILABLE.to_owned();
        let tx = self.0.begin_system().await.map_err(unavailable)?;
        tx.tenants().list(PROBE).await.map_err(unavailable)?;
        tx.rollback().await.map_err(unavailable)
    }
}

/// Degraded while reads bypass the cache because invalidations are not heard.
pub(super) fn cache(cache: &dyn FollowsInvalidations, now: Instant) -> CheckReport {
    match cache.coherence() {
        Coherence::Following => CheckReport::up(vocabulary::CACHE, Gate::Report),
        Coherence::Bypassed { since } => CheckReport::degraded(
            vocabulary::CACHE,
            format!(
                "{} {}{}",
                vocabulary::CACHE_BYPASSED,
                now.saturating_duration_since(since).as_secs(),
                vocabulary::SECONDS
            ),
        ),
    }
}

/// Degraded once at least `threshold` percent of the pool's connections are in use.
pub(super) fn pool(pool: &dyn PoolStatistics, threshold: u32) -> CheckReport {
    let stats = pool.stats();
    let busy = u64::from(stats.open.saturating_sub(stats.idle));
    let used = busy
        .saturating_mul(WHOLE)
        .checked_div(u64::from(stats.max))
        .unwrap_or(0);
    if used >= u64::from(threshold) {
        CheckReport::degraded(
            vocabulary::POOL,
            format!(
                "{} {used}{}",
                vocabulary::POOL_SATURATED,
                vocabulary::PERCENT
            ),
        )
    } else {
        CheckReport::up(vocabulary::POOL, Gate::Report)
    }
}

/// Degraded when events waited longer than `max_lag`, or no round ended for `stalled_after`.
pub(super) fn event_outbox(
    latest: Option<Round>,
    now: tokio::time::Instant,
    max_lag: Duration,
    stalled_after: Duration,
) -> CheckReport {
    let seconds = |duration: Duration| format!("{}{}", duration.as_secs(), vocabulary::SECONDS);
    match latest {
        Some(round) if round.lag > max_lag => CheckReport::degraded(
            vocabulary::EVENT_OUTBOX,
            format!("{} {}", vocabulary::EVENTS_WAITING, seconds(round.lag)),
        ),
        Some(round) if now.saturating_duration_since(round.ended) > stalled_after => {
            CheckReport::degraded(
                vocabulary::EVENT_OUTBOX,
                format!(
                    "{} {}",
                    vocabulary::NO_ROUND,
                    seconds(now.saturating_duration_since(round.ended))
                ),
            )
        }
        _ => CheckReport::up(vocabulary::EVENT_OUTBOX, Gate::Report),
    }
}

/// Degraded when a background job ended while the instance is not shutting down.
pub(super) fn job(name: &str, handle: &AbortHandle, stopping: bool) -> CheckReport {
    let check = [vocabulary::JOB_PREFIX, name].concat();
    if handle.is_finished() && !stopping {
        CheckReport::degraded(&check, vocabulary::STOPPED.to_owned())
    } else {
        CheckReport::up(&check, Gate::Report)
    }
}

/// Degraded when calls waited for a slot, or at least `threshold` percent of the operator's
/// calls failed; the failures of realms' components are their tenants' concern.
pub(super) fn components(operator: CallCounts, realms: CallCounts, threshold: u32) -> CheckReport {
    let waited = (operator.waited > 0 || realms.waited > 0).then(|| {
        format!(
            "{} {} {}{}{} {}",
            vocabulary::SLOTS_TAKEN,
            vocabulary::OPERATOR,
            operator.waited,
            vocabulary::LIST,
            vocabulary::REALMS,
            realms.waited
        )
    });
    let failed = operator
        .failed
        .saturating_mul(WHOLE)
        .checked_div(operator.calls)
        .filter(|failed| operator.failed > 0 && *failed >= u64::from(threshold))
        .map(|failed| {
            format!(
                "{} {failed}{}",
                vocabulary::OPERATOR_FAILED,
                vocabulary::PERCENT
            )
        });
    let reasons: Vec<String> = waited.into_iter().chain(failed).collect();
    if reasons.is_empty() {
        CheckReport::up(vocabulary::COMPONENTS, Gate::Report)
    } else {
        CheckReport::degraded(vocabulary::COMPONENTS, reasons.join(vocabulary::REASONS))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::Status;

    const MAX_LAG: Duration = Duration::from_secs(300);
    const STALLED_AFTER: Duration = Duration::from_secs(30);

    fn status(latest: Option<Round>, now: tokio::time::Instant) -> Status {
        event_outbox(latest, now, MAX_LAG, STALLED_AFTER).status()
    }

    #[test]
    fn the_event_outbox_degrades_when_events_wait_or_rounds_stop() {
        let now = tokio::time::Instant::now();
        let round = |lag: Duration, ago: Duration| Round {
            ended: now.checked_sub(ago).unwrap_or(now),
            lag,
        };
        let second = Duration::from_secs(1);

        assert_eq!(status(None, now), Status::Up, "no round yet");
        assert_eq!(status(Some(round(second, second)), now), Status::Up);
        assert_eq!(
            status(Some(round(MAX_LAG + second, second)), now),
            Status::Degraded
        );
        assert_eq!(
            status(Some(round(second, STALLED_AFTER + second)), now),
            Status::Degraded
        );
    }

    #[test]
    fn components_degrade_when_calls_wait_or_the_operator_s_fail() {
        let counts = |calls, failed, waited| CallCounts {
            calls,
            failed,
            waited,
        };
        let status = |operator, realms| components(operator, realms, 50).status();

        assert_eq!(
            status(CallCounts::default(), CallCounts::default()),
            Status::Up
        );
        assert_eq!(status(counts(10, 4, 0), counts(10, 10, 0)), Status::Up);
        assert_eq!(status(counts(10, 5, 0), counts(0, 0, 0)), Status::Degraded);
        assert_eq!(status(counts(10, 0, 1), counts(0, 0, 0)), Status::Degraded);
        assert_eq!(status(counts(0, 0, 0), counts(3, 0, 2)), Status::Degraded);
    }
}
