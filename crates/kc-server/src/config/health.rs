use std::num::{NonZeroU32, NonZeroU64};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::defaults;

/// How the instance watches its own health.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct HealthConfig {
    /// Seconds between rounds of the health monitor.
    pub interval_secs: NonZeroU64,
    /// Largest difference to the database's clock before readiness fails.
    pub max_clock_skew_millis: NonZeroU64,
    /// Share of the storage pool's connections in use that counts as saturated.
    pub pool_saturation_percent: NonZeroU32,
    /// Seconds the event outbox may lag behind before it counts as degraded.
    pub outbox_lag_secs: NonZeroU64,
    /// Share of the calls of the operator's components between two rounds that failed before
    /// they count as degraded.
    pub component_failure_percent: NonZeroU32,
}

impl Default for HealthConfig {
    fn default() -> Self {
        Self {
            interval_secs: defaults::HEALTH_INTERVAL_SECS,
            max_clock_skew_millis: defaults::MAX_CLOCK_SKEW_MILLIS,
            pool_saturation_percent: defaults::POOL_SATURATION_PERCENT,
            outbox_lag_secs: defaults::OUTBOX_LAG_SECS,
            component_failure_percent: defaults::COMPONENT_FAILURE_PERCENT,
        }
    }
}
