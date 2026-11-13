//! How long a client assertion is usable, as Keycloak decides it: within a clock skew of its
//! `exp` and `nbf`, and up to a minute after its `iat`; without `iat`, only if it expires within
//! a minute.

use chrono::DateTime;
use kc_model::Timestamp;

use crate::error::Reason;

/// Seconds the clocks of clients may differ from the server's.
const CLOCK_SKEW_SECS: i64 = 15;
/// Seconds an assertion stays usable after it was issued.
const MAX_AGE_SECS: i64 = 60;

/// The times an assertion states, in seconds since the epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Stated {
    pub(super) exp: i64,
    pub(super) iat: Option<i64>,
    pub(super) nbf: Option<i64>,
}

impl Stated {
    /// The last moment the assertion is usable, judged at `now`.
    pub(super) fn usable_until(self, now: Timestamp) -> Result<Timestamp, Reason> {
        let now = now.timestamp();
        let expires = self.exp.saturating_add(CLOCK_SKEW_SECS);
        if expires <= now {
            return Err(Reason::AssertionExpired);
        }
        if self
            .nbf
            .is_some_and(|nbf| nbf.saturating_sub(CLOCK_SKEW_SECS) > now)
        {
            return Err(Reason::AssertionNotYetValid);
        }
        let last = match self.iat {
            Some(iat) if iat.saturating_sub(CLOCK_SKEW_SECS) > now => {
                return Err(Reason::AssertionIssuedInFuture);
            }
            Some(iat) if iat.saturating_add(MAX_AGE_SECS) < now => {
                return Err(Reason::AssertionTooOld);
            }
            Some(iat) => expires.min(iat.saturating_add(MAX_AGE_SECS)),
            None if self.exp.saturating_sub(now) > MAX_AGE_SECS => {
                return Err(Reason::AssertionLivesTooLong);
            }
            None => expires,
        };
        DateTime::from_timestamp(last, 0).ok_or(Reason::MalformedAssertion)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn usable(exp: i64, iat: Option<i64>, nbf: Option<i64>) -> Result<i64, Reason> {
        let now = DateTime::from_timestamp(NOW, 0).unwrap();
        Stated { exp, iat, nbf }
            .usable_until(now)
            .map(|until| until.timestamp())
    }

    #[test]
    fn assertions_are_usable_for_a_minute_after_they_were_issued() {
        assert_eq!(usable(NOW + 30, Some(NOW), None), Ok(NOW + 45));
        assert_eq!(usable(NOW + 3600, Some(NOW - 10), None), Ok(NOW + 50));
        assert_eq!(
            usable(NOW + 3600, Some(NOW - 61), None),
            Err(Reason::AssertionTooOld)
        );
        assert_eq!(
            usable(NOW + 60, Some(NOW + 16), None),
            Err(Reason::AssertionIssuedInFuture)
        );
        assert_eq!(usable(NOW + 60, Some(NOW + 15), None), Ok(NOW + 75));
    }

    #[test]
    fn assertions_without_iat_expire_within_a_minute() {
        assert_eq!(usable(NOW + 60, None, None), Ok(NOW + 75));
        assert_eq!(
            usable(NOW + 61, None, None),
            Err(Reason::AssertionLivesTooLong)
        );
    }

    #[test]
    fn expiry_and_nbf_allow_for_the_clock_skew() {
        assert_eq!(usable(NOW - 14, None, None), Ok(NOW + 1));
        assert_eq!(usable(NOW - 15, None, None), Err(Reason::AssertionExpired));
        assert_eq!(usable(NOW + 30, None, Some(NOW + 15)), Ok(NOW + 45));
        assert_eq!(
            usable(NOW + 30, None, Some(NOW + 16)),
            Err(Reason::AssertionNotYetValid)
        );
    }
}
