use std::sync::LazyLock;
use std::time::Duration;

use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};

use super::TelemetryError;
use super::names::{COUNTERS, DURATION_BUCKETS, HISTOGRAMS, metric};

/// `metrics` accepts one recorder per process; every [`Metrics::install`] shares it.
static RECORDER: LazyLock<Result<PrometheusHandle, String>> = LazyLock::new(|| {
    PrometheusBuilder::new()
        .set_buckets_for_metric(
            Matcher::Suffix(metric::DURATION_SUFFIX.to_owned()),
            &DURATION_BUCKETS,
        )
        .and_then(PrometheusBuilder::install_recorder)
        .inspect(|_| describe())
        .map_err(|err| err.to_string())
});

fn describe() {
    for (name, help) in COUNTERS {
        metrics::describe_counter!(name, help);
    }
    for (name, unit, help) in HISTOGRAMS {
        metrics::describe_histogram!(name, unit, help);
    }
}

/// The Prometheus registry of the process.
#[derive(Debug, Clone)]
pub struct Metrics {
    handle: PrometheusHandle,
}

impl Metrics {
    /// How often [`Metrics::run_upkeep`] should run.
    pub const UPKEEP_INTERVAL: Duration = Duration::from_secs(5);

    /// The process-wide registry; the first call installs it as the `metrics` recorder.
    pub fn install() -> Result<Self, TelemetryError> {
        RECORDER
            .clone()
            .map(|handle| Self { handle })
            .map_err(TelemetryError::recorder)
    }

    /// All metrics in the Prometheus text exposition format.
    pub fn render(&self) -> String {
        self.handle.render()
    }

    /// Drains buffered histogram samples, bounding memory between scrapes.
    pub fn run_upkeep(&self) {
        self.handle.run_upkeep();
    }
}
