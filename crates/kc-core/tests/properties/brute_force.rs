use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU32;
use std::time::Duration;

use chrono::{DateTime, TimeDelta};
use kc_core::{Factor, Verdict, record_failure};
use kc_model::realm::{Backoff, BruteForcePolicy, Lockout};
use kc_model::{LoginFailures, RealmId, TenantContext, TenantId, Timestamp, UserId};
use proptest::collection::vec;
use proptest::option;
use proptest::prelude::*;

/// 2026-01-01T00:00:00Z.
const START: i64 = 1_767_225_600;

fn at(seconds: i64) -> Timestamp {
    DateTime::from_timestamp(START + seconds, 0).unwrap()
}

fn non_zero(max: u32) -> impl Strategy<Value = NonZeroU32> {
    (1..=max).prop_map(|n| NonZeroU32::new(n).unwrap())
}

fn duration() -> impl Strategy<Value = Duration> {
    prop_oneof![
        4 => (0_u64..7_200).prop_map(Duration::from_secs),
        1 => any::<u64>().prop_map(Duration::from_secs),
        1 => Just(Duration::MAX),
    ]
}

fn counter() -> impl Strategy<Value = u32> {
    prop_oneof![4 => 0_u32..20, 1 => any::<u32>(), 1 => Just(u32::MAX)]
}

fn policy() -> impl Strategy<Value = BruteForcePolicy> {
    (
        prop_oneof![
            Just(Lockout::Temporary),
            Just(Lockout::Permanent),
            non_zero(4).prop_map(Lockout::PermanentAfter),
        ],
        prop_oneof![Just(Backoff::Linear), Just(Backoff::Multiplicative)],
        non_zero(6),
        (duration(), duration(), duration(), duration(), duration()),
        option::of(non_zero(4)),
    )
        .prop_map(
            |(lockout, backoff, failure_factor, durations, max_second_factor_failures)| {
                let (
                    wait_increment,
                    max_wait,
                    quick_login_check,
                    min_quick_login_wait,
                    failure_reset,
                ) = durations;
                BruteForcePolicy {
                    lockout,
                    backoff,
                    failure_factor,
                    wait_increment,
                    max_wait,
                    quick_login_check,
                    min_quick_login_wait,
                    failure_reset,
                    max_second_factor_failures,
                }
            },
        )
}

fn factor() -> impl Strategy<Value = Factor> {
    prop_oneof![Just(Factor::First), Just(Factor::Second)]
}

fn fresh() -> LoginFailures {
    LoginFailures::none(
        TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
        UserId::generate(),
    )
}

/// A record left by earlier failures, and a moment not before the last of them.
fn previous_and_now() -> impl Strategy<Value = (LoginFailures, Timestamp)> {
    (
        counter(),
        counter(),
        counter(),
        option::of(0_i64..1_000_000),
        option::of(-1_000_000_i64..1_000_000),
        0_i64..1_000_000,
    )
        .prop_map(
            |(failures, second_factor_failures, temporary_lockouts, last, locked, gap)| {
                let last_failure = last.map(at);
                let previous = LoginFailures {
                    failures,
                    second_factor_failures,
                    temporary_lockouts,
                    last_failure,
                    locked_until: locked.map(at),
                    ..fresh()
                };
                (previous, at(last.unwrap_or_default() + gap))
            },
        )
}

fn resets(previous: &LoginFailures, policy: &BruteForcePolicy, now: Timestamp) -> bool {
    policy.lockout != Lockout::Permanent
        && previous.last_failure.is_some_and(|last| {
            TimeDelta::from_std(policy.failure_reset).is_ok_and(|reset| now - last > reset)
        })
}

proptest! {
    #[test]
    fn a_failure_is_always_counted(
        (previous, now) in previous_and_now(),
        policy in policy(),
        factor in factor(),
        ip in option::of(any::<u32>().prop_map(|ip| IpAddr::V4(Ipv4Addr::from(ip)))),
    ) {
        let (record, verdict) = record_failure(previous.clone(), &policy, factor, ip, now);
        let reset = resets(&previous, &policy, now);
        let base = |count: u32| if reset { 0 } else { count };
        prop_assert_eq!(record.failures, base(previous.failures).saturating_add(1));
        prop_assert!(record.temporary_lockouts >= base(previous.temporary_lockouts));
        prop_assert!(record.second_factor_failures >= base(previous.second_factor_failures));
        prop_assert_eq!(record.last_failure, Some(now));
        prop_assert_eq!(record.last_ip, ip.or(previous.last_ip));
        prop_assert_eq!((record.tenant_id, record.realm_id, record.user_id), (previous.tenant_id, previous.realm_id, previous.user_id));
        if record.locked_until != previous.locked_until && !reset {
            prop_assert!(record.locked_until.is_some_and(|until| until > now));
        }
        match verdict {
            Verdict::LockedUntil(until) => {
                prop_assert!(until > now);
                prop_assert_eq!(record.locked_until, Some(until));
            }
            Verdict::Allowed => prop_assert!(!record.is_locked(now)),
            Verdict::PermanentlyLocked => {}
        }
    }

    #[test]
    fn counters_and_permanent_lockouts_hold_until_a_reset(
        policy in policy(),
        failures in vec((factor(), 0_i64..100_000), 1..12),
    ) {
        failures.iter().try_fold(
            (fresh(), at(0), false),
            |(previous, last, locked_for_good), &(factor, gap)| {
                let now = last + TimeDelta::seconds(gap);
                let reset = resets(&previous, &policy, now);
                let (record, verdict) = record_failure(previous.clone(), &policy, factor, None, now);
                let kept = |before: u32, after: u32| reset || after >= before;
                prop_assert!(kept(previous.failures, record.failures));
                prop_assert!(kept(previous.temporary_lockouts, record.temporary_lockouts));
                prop_assert!(kept(previous.second_factor_failures, record.second_factor_failures));
                let still_locked = locked_for_good && !reset;
                if still_locked {
                    prop_assert_eq!(verdict, Verdict::PermanentlyLocked);
                }
                let by_lockout = verdict == Verdict::PermanentlyLocked && factor == Factor::First;
                Ok((record, now, still_locked || by_lockout))
            },
        )?;
    }
}
