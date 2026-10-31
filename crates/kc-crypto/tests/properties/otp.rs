use std::collections::BTreeSet;
use std::time::Duration;

use chrono::DateTime;
use kc_crypto::base32;
use kc_crypto::otp::{hotp, totp_step, verify};
use kc_model::realm::{OtpAlgorithm, OtpDigits};
use kc_model::{OtpCredential, OtpMode, Secret, Timestamp};
use proptest::collection::vec;
use proptest::option;
use proptest::prelude::*;

#[derive(Debug, Clone)]
struct Setup {
    secret: Vec<u8>,
    algorithm: OtpAlgorithm,
    digits: OtpDigits,
    look_ahead: u32,
}

impl Setup {
    fn credential(&self, mode: OtpMode) -> OtpCredential {
        OtpCredential {
            secret: Secret::new(base32(&self.secret)),
            algorithm: self.algorithm,
            digits: self.digits,
            mode,
        }
    }

    fn code(&self, counter: u64) -> String {
        hotp(&self.secret, counter, self.digits, self.algorithm).unwrap()
    }

    /// The counters a code of `counter` may match.
    fn window(&self, counter: u64) -> impl Iterator<Item = u64> {
        let window = u64::from(self.look_ahead);
        counter.saturating_sub(window)..=counter.saturating_add(window)
    }
}

fn setup() -> impl Strategy<Value = Setup> {
    (
        vec(any::<u8>(), 10..32),
        prop_oneof![
            Just(OtpAlgorithm::Sha1),
            Just(OtpAlgorithm::Sha256),
            Just(OtpAlgorithm::Sha512),
        ],
        prop_oneof![Just(OtpDigits::Six), Just(OtpDigits::Eight)],
        0_u32..4,
    )
        .prop_map(|(secret, algorithm, digits, look_ahead)| Setup {
            secret,
            algorithm,
            digits,
            look_ahead,
        })
}

fn instant() -> impl Strategy<Value = Timestamp> {
    (0_i64..4_102_444_800).prop_map(|seconds| DateTime::from_timestamp(seconds, 0).unwrap())
}

fn period() -> impl Strategy<Value = Duration> {
    (1_u64..120).prop_map(Duration::from_secs)
}

fn counter() -> impl Strategy<Value = u64> {
    prop_oneof![
        4 => any::<u64>(),
        1 => (u64::MAX - 4)..=u64::MAX,
        1 => 0_u64..4,
    ]
}

/// A setup and a distance from the current counter inside its window.
fn setup_and_drift() -> impl Strategy<Value = (Setup, i64)> {
    setup().prop_flat_map(|setup| {
        let window = i64::from(setup.look_ahead);
        (Just(setup), -window..=window)
    })
}

/// A setup and a code to try: mostly of the right width, sometimes anything.
fn setup_and_code() -> impl Strategy<Value = (Setup, String)> {
    setup().prop_flat_map(|setup| {
        let width = setup.digits.count();
        let code = prop_oneof![
            proptest::string::string_regex(&format!("[0-9]{{{width}}}")).unwrap(),
            "[0-9]{0,10}",
            any::<String>(),
        ];
        (Just(setup), code)
    })
}

proptest! {
    #[test]
    fn totp_accepts_its_codes_within_the_window(
        (setup, drift) in setup_and_drift(),
        now in instant(),
        period in period(),
    ) {
        let step = totp_step(now, period);
        let Some(target) = step.checked_add_signed(drift) else { return Ok(()) };
        let code = setup.code(target);
        let credential = setup.credential(OtpMode::Totp { period, last_used_step: None });
        let accepted = verify(&credential, &code, now, setup.look_ahead, false).unwrap();
        let Some(OtpCredential { mode: OtpMode::Totp { last_used_step: Some(used), .. }, .. }) = accepted else {
            return Err(TestCaseError::fail(format!("{code} rejected at drift {drift}")));
        };
        prop_assert!(setup.window(step).any(|candidate| candidate == used));
        prop_assert_eq!(setup.code(used), code);
    }

    #[test]
    fn totp_accepts_exactly_the_unused_codes_of_the_window(
        (setup, code) in setup_and_code(),
        now in instant(),
        period in period(),
        last_used_step in option::of(counter()),
        reusable in any::<bool>(),
    ) {
        let step = totp_step(now, period);
        let expected: BTreeSet<String> = setup
            .window(step)
            .filter(|&candidate| reusable || last_used_step.is_none_or(|last| candidate > last))
            .map(|candidate| setup.code(candidate))
            .collect();
        let credential = setup.credential(OtpMode::Totp { period, last_used_step });
        let accepted = verify(&credential, &code, now, setup.look_ahead, reusable).unwrap();
        prop_assert_eq!(accepted.is_some(), expected.contains(&code));
    }

    #[test]
    fn hotp_moves_the_counter_past_the_accepted_code(
        (setup, drift) in setup_and_drift(),
        counter in counter(),
    ) {
        let Some(target) = counter.checked_add(drift.unsigned_abs()) else { return Ok(()) };
        let code = setup.code(target);
        let credential = setup.credential(OtpMode::Hotp { counter });
        let accepted = verify(&credential, &code, DateTime::UNIX_EPOCH, setup.look_ahead, false).unwrap();
        match accepted.map(|credential| credential.mode) {
            Some(OtpMode::Hotp { counter: next }) => {
                prop_assert!(next > counter && next - 1 <= target);
                prop_assert_eq!(setup.code(next - 1), code);
            }
            other => prop_assert!(target == u64::MAX, "{other:?} for counter {counter}"),
        }
    }

    #[test]
    fn hotp_accepts_exactly_the_codes_ahead_of_the_counter(
        (setup, code) in setup_and_code(),
        counter in counter(),
    ) {
        let window = u64::from(setup.look_ahead);
        let expected: BTreeSet<String> = (counter..=counter.saturating_add(window))
            .filter(|&candidate| candidate < u64::MAX)
            .map(|candidate| setup.code(candidate))
            .collect();
        let credential = setup.credential(OtpMode::Hotp { counter });
        let accepted = verify(&credential, &code, DateTime::UNIX_EPOCH, setup.look_ahead, false).unwrap();
        prop_assert_eq!(accepted.is_some(), expected.contains(&code));
    }
}
