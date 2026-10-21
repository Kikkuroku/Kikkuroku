use std::fmt;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use kc_cache::{CacheStats, CachedStore};
use kc_storage::Store;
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

/// Statistics of a cache, sampled whenever metrics are rendered.
pub trait CacheStatistics: Send + Sync {
    fn stats(&self) -> CacheStats;
}

impl<S: Store> CacheStatistics for CachedStore<S> {
    fn stats(&self) -> CacheStats {
        Self::stats(self)
    }
}

/// The Prometheus registry of the process and the sources sampled when it is rendered.
#[derive(Clone)]
pub struct Metrics {
    handle: PrometheusHandle,
    cache: Option<Arc<dyn CacheStatistics>>,
}

impl Metrics {
    /// How often [`Metrics::run_upkeep`] should run.
    pub const UPKEEP_INTERVAL: Duration = Duration::from_secs(5);

    /// The process-wide registry; the first call installs it as the `metrics` recorder.
    pub fn install() -> Result<Self, TelemetryError> {
        RECORDER
            .clone()
            .map(|handle| Self {
                handle,
                cache: None,
            })
            .map_err(TelemetryError::recorder)
    }

    #[must_use]
    pub fn with_cache(self, cache: Arc<dyn CacheStatistics>) -> Self {
        Self {
            cache: Some(cache),
            ..self
        }
    }

    /// All metrics in the Prometheus text exposition format.
    pub fn render(&self) -> String {
        self.cache
            .iter()
            .for_each(|cache| record_cache(cache.stats()));
        self.handle.render()
    }

    /// Drains buffered histogram samples, bounding memory between scrapes.
    pub fn run_upkeep(&self) {
        self.handle.run_upkeep();
    }
}

fn record_cache(stats: CacheStats) {
    metrics::counter!(metric::CACHE_HITS).absolute(stats.hits);
    metrics::counter!(metric::CACHE_MISSES).absolute(stats.misses);
}

impl fmt::Debug for Metrics {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Metrics")
            .field("cache", &self.cache.is_some())
            .finish_non_exhaustive()
    }
}
