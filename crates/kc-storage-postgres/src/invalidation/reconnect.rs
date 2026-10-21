use std::time::Duration;

/// Wait before the first reconnect; it doubles with every failed attempt up to [`MAX_DELAY`].
const FIRST_DELAY: Duration = Duration::from_millis(100);
const MAX_DELAY: Duration = Duration::from_secs(30);
const GROWTH: u32 = 2;

/// A connection attempt, counted since the last successful connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Attempt(u32);

impl Attempt {
    /// The initial connection, which does not wait.
    pub(crate) const INITIAL: Self = Self(0);
    /// The first attempt after a lost connection.
    pub(crate) const RECONNECT: Self = Self(1);

    #[must_use]
    pub(crate) fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }

    pub(crate) fn number(self) -> u32 {
        self.0
    }

    /// The wait before this attempt.
    pub(crate) fn delay(self) -> Duration {
        self.0
            .checked_sub(Self::RECONNECT.0)
            .map_or(Duration::ZERO, |retry| {
                GROWTH
                    .checked_pow(retry)
                    .and_then(|factor| FIRST_DELAY.checked_mul(factor))
                    .map_or(MAX_DELAY, |delay| delay.min(MAX_DELAY))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delays_double_up_to_the_maximum() {
        assert_eq!(Attempt::INITIAL.delay(), Duration::ZERO);
        assert_eq!(Attempt::INITIAL.next(), Attempt::RECONNECT);
        assert_eq!(Attempt::RECONNECT.delay(), FIRST_DELAY);
        assert_eq!(Attempt::RECONNECT.next().delay(), FIRST_DELAY * GROWTH);
        assert_eq!(Attempt(20).delay(), MAX_DELAY);
        assert_eq!(Attempt(u32::MAX).next().delay(), MAX_DELAY);
    }
}
