//! `const` constructors of durations in whole units.

use std::time::Duration;

const SECONDS_PER_MINUTE: u64 = 60;
const MINUTES_PER_HOUR: u64 = 60;
const HOURS_PER_DAY: u64 = 24;

pub const fn seconds(n: u64) -> Duration {
    Duration::from_secs(n)
}

pub const fn minutes(n: u64) -> Duration {
    seconds(n.saturating_mul(SECONDS_PER_MINUTE))
}

pub const fn hours(n: u64) -> Duration {
    minutes(n.saturating_mul(MINUTES_PER_HOUR))
}

pub const fn days(n: u64) -> Duration {
    hours(n.saturating_mul(HOURS_PER_DAY))
}
