use std::fmt;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use kc_cache::{CacheStats, CachedStore};
use kc_core::PasswordWorkLoad;
use kc_storage::{PoolStats, Store};
#[cfg(feature = "postgres")]
use kc_storage_postgres::PgStore;
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};

use super::TelemetryError;
use super::names::{
    COUNTERS, DURATION_BUCKETS, GAUGES, HISTOGRAMS, STORAGE_BUCKETS, label, metric, value,
};
use crate::Storage;

/// `metrics` accepts one recorder per process; every [`Metrics::install`] shares it.
static RECORDER: LazyLock<Result<PrometheusHandle, String>> = LazyLock::new(|| {
    PrometheusBuilder::new()
        .set_buckets_for_metric(
            Matcher::Suffix(metric::DURATION_SUFFIX.to_owned()),
            &DURATION_BUCKETS,
        )
        .and_then(|builder| {
            builder.set_buckets_for_metric(
                Matcher::Prefix(metric::STORAGE_PREFIX.to_owned()),
                &STORAGE_BUCKETS,
            )
        })
        .and_then(PrometheusBuilder::install_recorder)
        .inspect(|_| describe())
        .map_err(|err| err.to_string())
});

fn describe() {
    for (name, help) in COUNTERS {
        metrics::describe_counter!(name, help);
    }
    for (name, help) in GAUGES {
        metrics::describe_gauge!(name, help);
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

/// Connections of a storage pool, sampled whenever metrics are rendered.
pub trait PoolStatistics: Send + Sync {
    fn stats(&self) -> PoolStats;
}

#[cfg(feature = "postgres")]
impl PoolStatistics for PgStore {
    fn stats(&self) -> PoolStats {
        self.pool_stats()
    }
}

/// The Prometheus registry of the process and the sources sampled when it is rendered.
#[derive(Clone)]
pub struct Metrics {
    handle: PrometheusHandle,
    cache: Option<Arc<dyn CacheStatistics>>,
    pool: Option<Arc<dyn PoolStatistics>>,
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
                pool: None,
            })
            .map_err(TelemetryError::recorder)
    }

    /// The registry, sampling the cache and the connection pool of `storage` when it has them.
    #[must_use]
    pub fn sampling(self, storage: &Storage) -> Self {
        Self {
            cache: storage.cache.clone(),
            pool: storage.pool.clone(),
            ..self
        }
    }

    /// All metrics in the Prometheus text exposition format.
    pub fn render(&self) -> String {
        self.cache
            .iter()
            .for_each(|cache| record_cache(cache.stats()));
        self.pool.iter().for_each(|pool| record_pool(pool.stats()));
        record_password_hashes(kc_core::password_work_load());
        self.handle.render()
    }

    /// Drains buffered histogram samples, bounding memory between scrapes.
    pub fn run_upkeep(&self) {
        self.handle.run_upkeep();
    }
}

#[expect(
    clippy::cast_precision_loss,
    reason = "entry counts stay far below 2^53"
)]
fn record_cache(stats: CacheStats) {
    metrics::counter!(metric::CACHE_HITS).absolute(stats.hits);
    metrics::counter!(metric::CACHE_MISSES).absolute(stats.misses);
    metrics::counter!(metric::CACHE_EVICTIONS, label::CAUSE => value::eviction::SIZE)
        .absolute(stats.evicted);
    metrics::counter!(metric::CACHE_EVICTIONS, label::CAUSE => value::eviction::EXPIRED)
        .absolute(stats.expired);
    metrics::gauge!(metric::CACHE_ENTRIES).set(stats.entries as f64);
}

fn record_pool(stats: PoolStats) {
    metrics::gauge!(metric::STORAGE_POOL_CONNECTIONS, label::STATE => value::pool::IDLE)
        .set(stats.idle);
    metrics::gauge!(metric::STORAGE_POOL_CONNECTIONS, label::STATE => value::pool::IN_USE)
        .set(stats.open.saturating_sub(stats.idle));
    metrics::gauge!(metric::STORAGE_POOL_MAX).set(stats.max);
}

#[expect(
    clippy::cast_precision_loss,
    reason = "hash counts stay far below 2^53"
)]
fn record_password_hashes(load: PasswordWorkLoad) {
    metrics::gauge!(metric::PASSWORD_HASHES, label::STATE => value::hashes::RUNNING)
        .set(load.running as f64);
    metrics::gauge!(metric::PASSWORD_HASHES, label::STATE => value::hashes::WAITING)
        .set(load.waiting as f64);
    metrics::gauge!(metric::PASSWORD_HASHES_MAX).set(load.limit.get() as f64);
}

impl fmt::Debug for Metrics {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Metrics")
            .field("cache", &self.cache.is_some())
            .field("pool", &self.pool.is_some())
            .finish_non_exhaustive()
    }
}
