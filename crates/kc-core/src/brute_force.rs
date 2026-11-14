use std::net::IpAddr;

use chrono::TimeDelta;
use kc_model::realm::{Backoff, BruteForcePolicy, BruteForceProtection, Lockout};
use kc_model::{LoginFailures, SaturatingTime, Timestamp};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allowed,
    LockedUntil(Timestamp),
    /// The user must be disabled.
    PermanentlyLocked,
}

/// Kind of the credential that failed; second-factor failures count separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Factor {
    First,
    Second,
}

/// The failure record and verdict after a failed login at `now` (Keycloak's brute-force
/// detector, including quick-login detection and permanent lockout after temporary ones).
/// Counters and waits saturate instead of overflowing, so even absurd policies lock at most
/// until the end of time.
pub fn record_failure(
    previous: LoginFailures,
    policy: &BruteForcePolicy,
    factor: Factor,
    ip: Option<IpAddr>,
    now: Timestamp,
) -> (LoginFailures, Verdict) {
    let (permanent, max_temporary) = match policy.lockout {
        Lockout::Temporary => (false, 0),
        Lockout::Permanent => (true, 0),
        Lockout::PermanentAfter(count) => (true, count.get()),
    };
    let permanent_only = permanent && max_temporary == 0;
    let since_last = previous
        .last_failure
        .map(|last| now.signed_duration_since(last));
    let reset =
        !permanent_only && since_last.is_some_and(|delta| delta > to_delta(policy.failure_reset));
    let base = if reset {
        LoginFailures {
            failures: 0,
            second_factor_failures: 0,
            temporary_lockouts: 0,
            locked_until: None,
            ..previous
        }
    } else {
        previous
    };
    let failures = base.failures.saturating_add(1);
    let factor_count = policy.failure_factor.get();

    let increment = to_delta(policy.wait_increment);
    let backoff_wait = if permanent_only {
        TimeDelta::zero()
    } else {
        match policy.backoff {
            Backoff::Multiplicative => times(
                increment,
                failures.checked_div(factor_count).unwrap_or_default(),
            ),
            Backoff::Linear => times(
                increment,
                failures.saturating_add(1).saturating_sub(factor_count),
            ),
        }
    };
    let quick = backoff_wait <= TimeDelta::zero()
        && since_last.is_some_and(|delta| delta < to_delta(policy.quick_login_check));
    let wait = if quick {
        to_delta(policy.min_quick_login_wait)
    } else {
        backoff_wait
    };
    let wait = if permanent_only {
        wait
    } else {
        wait.min(to_delta(policy.max_wait))
    };

    let temporary_lockouts = base
        .temporary_lockouts
        .saturating_add(u32::from(wait > TimeDelta::zero() && !quick));
    let locks_temporarily =
        wait > TimeDelta::zero() && (quick || !permanent || temporary_lockouts <= max_temporary);
    let second_factor_failures = base
        .second_factor_failures
        .saturating_add(u32::from(factor == Factor::Second));
    let second_factor_exceeded = factor == Factor::Second
        && policy
            .max_second_factor_failures
            .is_some_and(|max| second_factor_failures > max.get());
    let permanently = second_factor_exceeded
        || (permanent
            && (temporary_lockouts > max_temporary
                || (max_temporary == 0 && failures >= factor_count)));

    let record = LoginFailures {
        failures,
        second_factor_failures,
        temporary_lockouts,
        last_failure: Some(now),
        last_ip: ip.or(base.last_ip),
        locked_until: if locks_temporarily {
            Some(now.checked_add_signed(wait).unwrap_or(Timestamp::MAX_UTC))
        } else {
            base.locked_until
        },
        ..base
    };
    let verdict = match (permanently, record.locked_until) {
        (true, _) => Verdict::PermanentlyLocked,
        (false, Some(until)) if now < until => Verdict::LockedUntil(until),
        _ => Verdict::Allowed,
    };
    (record, verdict)
}

/// The failures left after a successful login with `factor`: a first factor clears the
/// failures and lockouts, but not the second-factor failures; a second factor clears
/// everything. `None` when nothing is left.
pub fn after_success(previous: &LoginFailures, factor: Factor) -> Option<LoginFailures> {
    let kept = match factor {
        Factor::First => previous.second_factor_failures,
        Factor::Second => 0,
    };
    (kept > 0).then_some(LoginFailures {
        failures: 0,
        temporary_lockouts: 0,
        last_failure: None,
        last_ip: None,
        locked_until: None,
        second_factor_failures: kept,
        ..*previous
    })
}

/// Failures recorded before this no longer count at `now`: none do without protection, all do
/// under a lockout that is permanent from the first lock (`None`), and otherwise those within
/// the policy's `failure_reset`.
pub fn counted_since(protection: &BruteForceProtection, now: Timestamp) -> Option<Timestamp> {
    match protection {
        BruteForceProtection::Disabled => Some(now),
        BruteForceProtection::Enabled(policy) => match policy.lockout {
            Lockout::Permanent => None,
            Lockout::Temporary | Lockout::PermanentAfter(_) => {
                Some(now.saturating_sub(to_delta(policy.failure_reset)))
            }
        },
    }
}

fn to_delta(duration: std::time::Duration) -> TimeDelta {
    TimeDelta::from_std(duration).unwrap_or(TimeDelta::MAX)
}

fn times(delta: TimeDelta, factor: u32) -> TimeDelta {
    delta
        .checked_mul(i32::try_from(factor).unwrap_or(i32::MAX))
        .unwrap_or(TimeDelta::MAX)
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;
    use std::time::Duration;

    use chrono::{TimeZone, Utc};
    use kc_model::{RealmId, TenantContext, TenantId, UserId};

    use super::*;

    fn t(seconds: i64) -> Timestamp {
        Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap() + TimeDelta::seconds(seconds)
    }

    fn fresh() -> LoginFailures {
        LoginFailures::none(
            TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
            UserId::generate(),
        )
    }

    fn policy(lockout: Lockout) -> BruteForcePolicy {
        BruteForcePolicy {
            lockout,
            failure_factor: NonZeroU32::new(3).unwrap(),
            ..BruteForcePolicy::default()
        }
    }

    fn fail_every(policy: &BruteForcePolicy, seconds: &[i64]) -> (LoginFailures, Verdict) {
        seconds
            .iter()
            .fold((fresh(), Verdict::Allowed), |(record, _), &s| {
                record_failure(record, policy, Factor::First, None, t(s))
            })
    }

    #[test]
    fn temporary_lockout_after_failure_factor() {
        let (record, verdict) = fail_every(&policy(Lockout::Temporary), &[0, 10, 20]);
        assert_eq!(record.failures, 3);
        assert_eq!(verdict, Verdict::LockedUntil(t(20 + 60)));
        assert_eq!(record.temporary_lockouts, 1);
    }

    #[test]
    fn quick_successive_failures_lock_briefly() {
        let (_, verdict) = fail_every(&policy(Lockout::Temporary), &[0, 0]);
        assert_eq!(verdict, Verdict::LockedUntil(t(60)));
    }

    #[test]
    fn failures_reset_after_the_reset_period() {
        let (record, verdict) = fail_every(&policy(Lockout::Temporary), &[0, 10, 13 * 60 * 60]);
        assert_eq!(record.failures, 1);
        assert_eq!(verdict, Verdict::Allowed);
    }

    #[test]
    fn permanent_lockout_variants() {
        assert_eq!(
            fail_every(&policy(Lockout::Permanent), &[0, 10, 20]).1,
            Verdict::PermanentlyLocked
        );
        let after_one = policy(Lockout::PermanentAfter(NonZeroU32::new(1).unwrap()));
        assert!(matches!(
            fail_every(&after_one, &[0, 10, 20]).1,
            Verdict::LockedUntil(_)
        ));
        assert_eq!(
            fail_every(&after_one, &[0, 10, 20, 100, 110, 120]).1,
            Verdict::PermanentlyLocked
        );
    }

    #[test]
    fn counters_saturate() {
        let worn = LoginFailures {
            failures: u32::MAX,
            second_factor_failures: u32::MAX,
            temporary_lockouts: u32::MAX,
            ..fresh()
        };
        let (record, verdict) = record_failure(
            worn,
            &policy(Lockout::Temporary),
            Factor::Second,
            None,
            t(0),
        );
        assert_eq!(
            (
                record.failures,
                record.second_factor_failures,
                record.temporary_lockouts
            ),
            (u32::MAX, u32::MAX, u32::MAX)
        );
        assert!(matches!(verdict, Verdict::LockedUntil(_)));
    }

    #[test]
    fn huge_waits_saturate() {
        let huge = Duration::from_secs(u64::MAX);
        let backoff = BruteForcePolicy {
            wait_increment: huge,
            max_wait: huge,
            ..policy(Lockout::Temporary)
        };
        let (_, verdict) = fail_every(&backoff, &[0, 10, 20, 30, 40, 50]);
        assert_eq!(verdict, Verdict::LockedUntil(Timestamp::MAX_UTC));
        let quick = BruteForcePolicy {
            min_quick_login_wait: huge,
            ..policy(Lockout::Permanent)
        };
        let (_, verdict) = fail_every(&quick, &[0, 0]);
        assert_eq!(verdict, Verdict::LockedUntil(Timestamp::MAX_UTC));
    }

    #[test]
    fn wait_is_capped() {
        let capped = BruteForcePolicy {
            max_wait: Duration::from_secs(90),
            ..policy(Lockout::Temporary)
        };
        let (_, verdict) = fail_every(&capped, &[0, 10, 20, 30, 40, 50]);
        assert_eq!(verdict, Verdict::LockedUntil(t(50 + 90)));
    }

    #[test]
    fn successes_clear_what_their_factor_proves() {
        let failed = LoginFailures {
            failures: 3,
            second_factor_failures: 2,
            temporary_lockouts: 1,
            last_failure: Some(t(0)),
            locked_until: Some(t(60)),
            ..fresh()
        };
        let kept = after_success(&failed, Factor::First).expect("second-factor failures stay");
        assert_eq!(kept.failures, 0);
        assert_eq!(kept.temporary_lockouts, 0);
        assert_eq!(kept.locked_until, None);
        assert_eq!(kept.second_factor_failures, 2);
        assert_eq!(after_success(&failed, Factor::Second), None);
        assert_eq!(
            after_success(
                &LoginFailures {
                    failures: 3,
                    ..fresh()
                },
                Factor::First
            ),
            None
        );
    }

    #[test]
    fn failures_count_within_the_reset_time_and_forever_under_permanent_lockout() {
        let enabled = |lockout| BruteForceProtection::Enabled(policy(lockout));
        let now = t(13 * 60 * 60);
        assert_eq!(
            counted_since(&enabled(Lockout::Temporary), now),
            Some(t(60 * 60))
        );
        assert_eq!(
            counted_since(
                &enabled(Lockout::PermanentAfter(NonZeroU32::new(2).unwrap())),
                now
            ),
            Some(t(60 * 60))
        );
        assert_eq!(counted_since(&enabled(Lockout::Permanent), now), None);
        assert_eq!(
            counted_since(&BruteForceProtection::Disabled, now),
            Some(now)
        );
    }
}
