use std::time::Duration;

use kc_model::Alias;
use kc_model::duration::{days, hours, minutes, seconds};
use kc_model::realm::{ActionTokenLifespans, BruteForcePolicy, PasswordPolicy};
use proptest::collection::btree_map;
use proptest::option;
use proptest::prelude::*;
use serde::Serialize;
use serde::de::DeserializeOwned;

fn any_duration() -> impl Strategy<Value = Duration> {
    (any::<u64>(), 0_u32..1_000_000_000).prop_map(|(secs, nanos)| Duration::new(secs, nanos))
}

fn whole_seconds(duration: Duration) -> Duration {
    Duration::from_secs(duration.as_secs())
}

fn whole_millis(duration: Duration) -> Duration {
    Duration::from_millis(u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
}

fn json_round_trip<T: Serialize + DeserializeOwned>(value: &T) -> T {
    serde_json::from_str(&serde_json::to_string(value).unwrap()).unwrap()
}

proptest! {
    #[test]
    fn units_compose(n in 0_u64..=u64::MAX / 86_400) {
        prop_assert_eq!(minutes(n), seconds(n * 60));
        prop_assert_eq!(hours(n), minutes(n * 60));
        prop_assert_eq!(days(n), hours(n * 24));
    }

    #[test]
    fn seconds_and_millis_truncate_on_the_wire(
        wait_increment in any_duration(),
        max_wait in any_duration(),
        quick_login_check in any_duration(),
        failure_reset in any_duration(),
    ) {
        let policy = BruteForcePolicy {
            wait_increment,
            max_wait,
            quick_login_check,
            failure_reset,
            ..BruteForcePolicy::default()
        };
        let expected = BruteForcePolicy {
            wait_increment: whole_seconds(wait_increment),
            max_wait: whole_seconds(max_wait),
            quick_login_check: whole_millis(quick_login_check),
            failure_reset: whole_seconds(failure_reset),
            ..policy.clone()
        };
        prop_assert_eq!(json_round_trip(&policy), expected.clone());
        prop_assert_eq!(json_round_trip(&expected), expected);
    }

    #[test]
    fn optional_seconds_round_trip(expire_after in option::of(any::<u64>().prop_map(Duration::from_secs))) {
        let policy = PasswordPolicy { expire_after, ..PasswordPolicy::default() };
        prop_assert_eq!(json_round_trip(&policy), policy);
    }

    #[test]
    fn seconds_per_alias_round_trip(
        per_action in btree_map(
            "[a-z_-]{1,12}".prop_map(|raw| Alias::parse(&raw).unwrap()),
            any::<u64>().prop_map(Duration::from_secs),
            0..4,
        ),
    ) {
        let lifespans = ActionTokenLifespans { per_action, ..ActionTokenLifespans::default() };
        let restored = json_round_trip(&lifespans);
        prop_assert_eq!(&restored, &lifespans);
        prop_assert!(
            lifespans.per_action.iter().all(|(action, lifespan)| restored.user_issued_for(action) == *lifespan)
        );
    }
}
