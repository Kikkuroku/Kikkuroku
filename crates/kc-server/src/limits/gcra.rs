//! The generic cell rate algorithm: a bucket is the theoretical arrival time of its next
//! request, in nanoseconds since the limiter started.

use std::time::Duration;

use kc_model::RequestRate;

const NANOS_PER_SECOND: u64 = 1_000_000_000;

/// Nanoseconds between two requests at `rate`.
fn interval(rate: RequestRate) -> u64 {
    NANOS_PER_SECOND
        .checked_div(u64::from(rate.per_second.get()))
        .unwrap_or(NANOS_PER_SECOND)
}

/// How far ahead of `now` the arrival time may run: the burst beyond the first request.
fn tolerance(rate: RequestRate) -> u64 {
    interval(rate).saturating_mul(u64::from(rate.burst.get()).saturating_sub(1))
}

/// The arrival time after a request at `now` is admitted, or `None` when it is too early.
pub(super) fn admitted(arrival: u64, now: u64, rate: RequestRate) -> Option<u64> {
    (arrival.saturating_sub(tolerance(rate)) <= now)
        .then(|| arrival.max(now).saturating_add(interval(rate)))
}

/// How long a refused request waits before one is admitted again.
pub(super) fn wait(arrival: u64, now: u64, rate: RequestRate) -> Duration {
    Duration::from_nanos(arrival.saturating_sub(tolerance(rate)).saturating_sub(now))
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use super::*;

    fn rate(per_second: u32, burst: u32) -> RequestRate {
        RequestRate {
            per_second: NonZeroU32::new(per_second).unwrap(),
            burst: NonZeroU32::new(burst).unwrap(),
        }
    }

    /// The requests admitted out of `count` arriving at once.
    fn burst(rate: RequestRate, count: usize, now: u64) -> (usize, u64) {
        (0..count).fold((0, 0), |(admitted, arrival), _| {
            match self::admitted(arrival, now, rate) {
                Some(next) => (admitted + 1, next),
                None => (admitted, arrival),
            }
        })
    }

    #[test]
    fn a_burst_is_admitted_at_once_and_the_rest_waits() {
        let rate = rate(10, 5);
        let (admitted, arrival) = burst(rate, 20, 0);
        assert_eq!(admitted, 5);
        assert_eq!(wait(arrival, 0, rate), Duration::from_millis(100));
    }

    #[test]
    fn the_rate_refills_over_time() {
        let rate = rate(10, 1);
        let first = admitted(0, 0, rate).unwrap();
        assert_eq!(admitted(first, 50_000_000, rate), None, "after 50 ms");
        assert!(admitted(first, 100_000_000, rate).is_some(), "after 100 ms");
    }

    #[test]
    fn a_quiet_bucket_does_not_save_up_beyond_its_burst() {
        let rate = rate(10, 3);
        let (admitted, _) = burst(rate, 10, 3_600 * NANOS_PER_SECOND);
        assert_eq!(admitted, 3);
    }
}
