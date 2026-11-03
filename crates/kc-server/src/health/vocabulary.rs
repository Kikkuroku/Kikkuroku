//! Names and reasons in health answers.

pub(super) const STORAGE: &str = "storage";
pub(super) const SERVING: &str = "serving";
pub(super) const MONITOR: &str = "monitor";
pub(super) const CACHE: &str = "cache";
pub(super) const POOL: &str = "storage-pool";
pub(super) const CLOCK: &str = "clock";
pub(super) const EVENT_OUTBOX: &str = "event-outbox";
pub(super) const JOB_PREFIX: &str = "job:";
pub(super) const SHUTTING_DOWN: &str = "shutting down";
pub(super) const TIMED_OUT: &str = "timed out";
pub(super) const UNAVAILABLE: &str = "unavailable";
pub(super) const NO_REPORT: &str = "no report yet";
pub(super) const STOPPED: &str = "stopped";
pub(super) const CACHE_BYPASSED: &str = "reads bypass the cache: invalidations not heard for";
pub(super) const POOL_SATURATED: &str = "connections in use:";
pub(super) const CLOCK_SKEWED: &str = "the clock differs from the database's by";
pub(super) const EVENTS_WAITING: &str = "the oldest event waits for delivery for";
pub(super) const NO_ROUND: &str = "no delivery round for";
pub(super) const SECONDS: &str = "s";
pub(super) const MILLIS: &str = "ms";
pub(super) const PERCENT: &str = "%";
