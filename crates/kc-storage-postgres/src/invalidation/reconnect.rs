use std::time::Duration;

/// Wait before the first reconnect; it doubles with every failed attempt up to [`MAX_DELAY`].
const FIRST_DELAY: Duration = Duration::from_millis(100);
const MAX_DELAY: Duration = Duration::from_secs(30);
const GROWTH: u32 = 2;

/// The first attempt after a lost connection.
pub(crate) const FIRST_RETRY: u32 = 1;

/// The wait before connection attempt `attempt`; the initial attempt (0) does not wait.
pub(crate) fn delay(attempt: u32) -> Duration {
    attempt
        .checked_sub(FIRST_RETRY)
        .map_or(Duration::ZERO, |retry| {
            GROWTH
                .checked_pow(retry)
                .and_then(|factor| FIRST_DELAY.checked_mul(factor))
                .map_or(MAX_DELAY, |delay| delay.min(MAX_DELAY))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delays_double_up_to_the_maximum() {
        assert_eq!(delay(0), Duration::ZERO);
        assert_eq!(delay(FIRST_RETRY), FIRST_DELAY);
        assert_eq!(delay(FIRST_RETRY + 1), FIRST_DELAY * GROWTH);
        assert_eq!(delay(FIRST_RETRY + 20), MAX_DELAY);
        assert_eq!(delay(u32::MAX), MAX_DELAY);
    }
}
