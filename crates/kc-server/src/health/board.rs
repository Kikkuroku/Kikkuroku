use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwapOption;
use tokio::time::Instant;

use super::report::HealthReport;
use super::rounds::Rounds;

/// Rounds the monitor may miss before liveness fails.
const STALL_ROUNDS: u32 = 3;

/// The latest report of the [`super::HealthMonitor`], shared with the probes.
#[derive(Debug, Clone)]
pub struct HealthBoard {
    latest: Arc<ArcSwapOption<Posted>>,
    since: Instant,
    event_outbox: Rounds,
}

#[derive(Debug)]
struct Posted {
    report: HealthReport,
    at: Instant,
}

impl Default for HealthBoard {
    fn default() -> Self {
        Self {
            latest: Arc::default(),
            since: Instant::now(),
            event_outbox: Rounds::default(),
        }
    }
}

impl HealthBoard {
    pub fn publish(&self, report: HealthReport, at: Instant) {
        self.latest.store(Some(Arc::new(Posted { report, at })));
    }

    /// The latest report, none before the first round ended.
    pub fn report(&self) -> Option<HealthReport> {
        self.latest
            .load()
            .as_ref()
            .map(|posted| posted.report.clone())
    }

    pub fn event_outbox(&self) -> &Rounds {
        &self.event_outbox
    }

    /// When the board last changed: the latest report, else its creation.
    pub fn touched(&self) -> Instant {
        self.latest
            .load()
            .as_ref()
            .map_or(self.since, |posted| posted.at)
    }
}

/// Whether the monitor stopped reporting: nothing new for [`STALL_ROUNDS`] rounds and a timeout.
pub fn stalled(touched: Instant, now: Instant, interval: Duration, timeout: Duration) -> bool {
    now.saturating_duration_since(touched)
        > interval
            .saturating_mul(STALL_ROUNDS)
            .saturating_add(timeout)
}

#[cfg(test)]
mod tests {
    use super::*;

    const INTERVAL: Duration = Duration::from_secs(5);
    const TIMEOUT: Duration = Duration::from_secs(5);

    #[test]
    fn the_monitor_stalls_after_three_rounds_and_a_timeout() {
        let touched = Instant::now();
        let budget = INTERVAL * STALL_ROUNDS + TIMEOUT;
        assert!(!stalled(touched, touched, INTERVAL, TIMEOUT));
        assert!(!stalled(touched, touched + budget, INTERVAL, TIMEOUT));
        assert!(stalled(
            touched,
            touched + budget + Duration::from_millis(1),
            INTERVAL,
            TIMEOUT
        ));
    }

    #[test]
    fn a_report_from_the_future_is_fresh() {
        let now = Instant::now();
        assert!(!stalled(now + INTERVAL, now, INTERVAL, TIMEOUT));
    }
}
