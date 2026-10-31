//! What a run measured per request, as the JSON and CSV the charts are drawn from, and the
//! thresholds it has to keep.

use std::collections::BTreeMap;
use std::env;

use goose::metrics::GooseMetrics;
use serde::Serialize;

const P95_MS: &str = "KC_LOAD_P95_MS";
const ERROR_RATE: &str = "KC_LOAD_ERROR_RATE";
const DEFAULT_P95_MS: f64 = 250.0;
const DEFAULT_ERROR_RATE: f64 = 0.01;
const MICROS_PER_MILLI: f64 = 1000.0;
const PERCENTILES: [f32; 3] = [0.5, 0.95, 0.99];

/// One request's measurements; times in milliseconds.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Measured {
    pub requests: usize,
    pub failures: usize,
    pub per_second: f64,
    pub p50: f64,
    pub p95: f64,
    pub p99: f64,
    pub max: f64,
}

/// A run: how long it took, how many users it ran, and each request's measurements by name.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Summary {
    pub seconds: usize,
    pub users: usize,
    pub tenants: usize,
    pub users_per_tenant: usize,
    pub requests: BTreeMap<String, Measured>,
}

/// The most a request's p95 and failure ratio may reach, from `KC_LOAD_P95_MS` and
/// `KC_LOAD_ERROR_RATE`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Thresholds {
    pub p95_ms: f64,
    pub error_rate: f64,
}

impl Thresholds {
    pub fn from_env() -> Self {
        let read = |name: &str, default: f64| {
            env::var(name)
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(default)
        };
        Self {
            p95_ms: read(P95_MS, DEFAULT_P95_MS),
            error_rate: read(ERROR_RATE, DEFAULT_ERROR_RATE),
        }
    }
}

impl Summary {
    pub fn of(metrics: &GooseMetrics, tenants: usize, users_per_tenant: usize) -> Self {
        let seconds = metrics.duration.max(1);
        let milliseconds = |micros: u64| micros_to_ms(micros);
        Self {
            seconds,
            users: metrics.maximum_users,
            tenants,
            users_per_tenant,
            requests: metrics
                .requests
                .values()
                .map(|aggregate| {
                    let timing = &aggregate.raw_data;
                    let [p50, p95, p99] =
                        PERCENTILES.map(|percent| milliseconds(timing.percentile_us(percent)));
                    let requests = aggregate.success_count + aggregate.fail_count;
                    (
                        aggregate.path.clone(),
                        Measured {
                            requests,
                            failures: aggregate.fail_count,
                            per_second: ratio(requests, seconds),
                            p50,
                            p95,
                            p99,
                            max: milliseconds(timing.maximum_time_us),
                        },
                    )
                })
                .collect(),
        }
    }

    /// What breaks `thresholds`, one line per request and limit.
    pub fn violations(&self, thresholds: Thresholds) -> Vec<String> {
        self.requests
            .iter()
            .flat_map(|(name, measured)| {
                let slow = (measured.p95 > thresholds.p95_ms).then(|| {
                    format!(
                        "{name}: p95 {:.1} ms above {:.1} ms",
                        measured.p95, thresholds.p95_ms
                    )
                });
                let failing = ratio(measured.failures, measured.requests);
                let erring = (failing > thresholds.error_rate).then(|| {
                    format!(
                        "{name}: {:.2}% failed, above {:.2}%",
                        failing * 100.0,
                        thresholds.error_rate * 100.0
                    )
                });
                slow.into_iter().chain(erring)
            })
            .collect()
    }
}

#[expect(
    clippy::cast_precision_loss,
    reason = "durations far below 2^52 microseconds"
)]
fn micros_to_ms(micros: u64) -> f64 {
    micros as f64 / MICROS_PER_MILLI
}

#[expect(clippy::cast_precision_loss, reason = "counts far below 2^52")]
fn ratio(part: usize, whole: usize) -> f64 {
    if whole == 0 {
        0.0
    } else {
        part as f64 / whole as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn measured(requests: usize, failures: usize, p95: f64) -> Measured {
        Measured {
            requests,
            failures,
            per_second: 1.0,
            p50: p95 / 2.0,
            p95,
            p99: p95,
            max: p95,
        }
    }

    #[test]
    fn violations_name_slow_and_failing_requests() {
        let summary = Summary {
            seconds: 60,
            users: 10,
            tenants: 1,
            users_per_tenant: 10,
            requests: BTreeMap::from([
                ("fast".to_owned(), measured(100, 0, 10.0)),
                ("slow".to_owned(), measured(100, 0, 300.0)),
                ("failing".to_owned(), measured(100, 5, 10.0)),
            ]),
        };
        let thresholds = Thresholds {
            p95_ms: 250.0,
            error_rate: 0.01,
        };
        assert_eq!(
            summary.violations(thresholds),
            [
                "failing: 5.00% failed, above 1.00%",
                "slow: p95 300.0 ms above 250.0 ms",
            ]
        );
    }
}
