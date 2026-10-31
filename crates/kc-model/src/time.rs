//! Moving instants by durations without leaving the representable range.

use chrono::TimeDelta;

use crate::Timestamp;

/// Instants moved by durations, stopping at the first or last representable instant where
/// `+` and `-` would overflow, e.g. for a lifespan configured absurdly long or a token's `exp`
/// near the end of time.
pub trait SaturatingTime: Sized {
    #[must_use]
    fn saturating_add(self, by: TimeDelta) -> Self;
    #[must_use]
    fn saturating_sub(self, by: TimeDelta) -> Self;
}

impl SaturatingTime for Timestamp {
    fn saturating_add(self, by: TimeDelta) -> Self {
        self.checked_add_signed(by)
            .unwrap_or(if by < TimeDelta::zero() {
                Timestamp::MIN_UTC
            } else {
                Timestamp::MAX_UTC
            })
    }

    fn saturating_sub(self, by: TimeDelta) -> Self {
        self.checked_sub_signed(by)
            .unwrap_or(if by < TimeDelta::zero() {
                Timestamp::MAX_UTC
            } else {
                Timestamp::MIN_UTC
            })
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;

    #[test]
    fn instants_stop_at_the_ends_of_time() {
        let now = Utc::now();
        assert_eq!(now.saturating_add(TimeDelta::MAX), Timestamp::MAX_UTC);
        assert_eq!(now.saturating_sub(TimeDelta::MAX), Timestamp::MIN_UTC);
        assert_eq!(now.saturating_add(TimeDelta::MIN), Timestamp::MIN_UTC);
        assert_eq!(now.saturating_sub(TimeDelta::MIN), Timestamp::MAX_UTC);
        assert_eq!(
            Timestamp::MAX_UTC.saturating_add(TimeDelta::seconds(1)),
            Timestamp::MAX_UTC
        );
        assert_eq!(
            now.saturating_add(TimeDelta::seconds(5)),
            now + TimeDelta::seconds(5)
        );
    }
}
