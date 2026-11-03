use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use kc_cache::Coherence;
use kc_storage::{Page, Store};
use tokio::task::AbortHandle;

use super::HealthCheck;
use super::report::{CheckReport, Gate};
use super::vocabulary;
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

/// Degraded when a background job ended while the instance is not shutting down.
pub(super) fn job(name: &str, handle: &AbortHandle, stopping: bool) -> CheckReport {
    let check = [vocabulary::JOB_PREFIX, name].concat();
    if handle.is_finished() && !stopping {
        CheckReport::degraded(&check, vocabulary::STOPPED.to_owned())
    } else {
        CheckReport::up(&check, Gate::Report)
    }
}
