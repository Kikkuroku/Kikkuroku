use std::num::NonZeroU32;
use std::time::Duration;

use crate::common::{Fixture, PASSWORD, credentials, otp_code};
use kc_authn::vocabulary::{event_detail, field};
use kc_authn::{ActionEvent, FlowResult, Form, Message, Page, Run};
use kc_model::realm::{BruteForcePolicy, BruteForceProtection, Lockout};
use kc_model::{EventKind, Realm, Timestamp, User};
use kc_storage::{StorageError, Store};

const WRONG_PASSWORD: &str = "nope";
const WRONG_CODE: &str = "not-a-code";
const LOCKING_FAILURES: &str = "2";
/// Wrong one-time codes a user may give within the window.
const WRONG_CODES_ALLOWED: u8 = kc_authn::builtin::MAX_WRONG_CODES;

fn guarded(policy: BruteForcePolicy) -> impl FnOnce(Realm) -> Realm {
    move |realm| Realm {
        brute_force: BruteForceProtection::Enabled(policy),
        ..realm
    }
}

fn locking_after_two(lockout: Lockout) -> BruteForcePolicy {
    BruteForcePolicy {
        lockout,
        failure_factor: NonZeroU32::new(2).unwrap(),
        ..BruteForcePolicy::default()
    }
}

/// First-factor failures never lock; the third second-factor failure locks for good.
fn strict_second_factor() -> BruteForcePolicy {
    BruteForcePolicy {
        lockout: Lockout::Temporary,
        failure_factor: NonZeroU32::new(100).unwrap(),
        quick_login_check: Duration::ZERO,
        max_second_factor_failures: NonZeroU32::new(2),
        ..BruteForcePolicy::default()
    }
}

fn wrong_code() -> Form {
    Form::new([(field::OTP.to_owned(), WRONG_CODE.to_owned())])
}

fn lockouts(run: &Run) -> Vec<&ActionEvent> {
    run.events
        .iter()
        .filter(|event| {
            matches!(
                event.kind,
                EventKind::UserDisabledByTemporaryLockout
                    | EventKind::UserDisabledByPermanentLockout
            )
        })
        .collect()
}

fn only_lockout(run: &Run) -> &ActionEvent {
    let found = lockouts(run);
    let [event] = found.as_slice() else {
        panic!("one lockout expected, got {:?}", run.events);
    };
    event
}

async fn stored(f: &Fixture, user: &User) -> User {
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    tx.users()
        .get(f.realm.context(), user.id)
        .await
        .unwrap()
        .unwrap()
}

/// Two wrong passwords in one login.
async fn two_wrong_passwords(f: &Fixture) -> Run {
    let first = f.run(f.session(&[]), None, None).await;
    let once = f
        .run(first.session, Some(credentials(WRONG_PASSWORD)), None)
        .await;
    assert_eq!(lockouts(&once), Vec::<&ActionEvent>::new());
    f.run(once.session, Some(credentials(WRONG_PASSWORD)), None)
        .await
}

#[tokio::test]
async fn temporary_lockouts_are_recorded() {
    let f = Fixture::new(guarded(locking_after_two(Lockout::Temporary))).await;
    let user = f.user(false).await;
    let locked = two_wrong_passwords(&f).await;
    let event = only_lockout(&locked);
    assert_eq!(event.kind, EventKind::UserDisabledByTemporaryLockout);
    assert_eq!(event.user, Some(user.id));
    assert_eq!(event.details[event_detail::NUM_FAILURES], LOCKING_FAILURES);
    assert!(event.details.contains_key(event_detail::NOT_BEFORE));
    assert!(stored(&f, &user).await.enabled);
}

#[tokio::test]
async fn permanent_lockouts_disable_the_user_and_are_recorded() {
    let f = Fixture::new(guarded(locking_after_two(Lockout::Permanent))).await;
    let user = f.user(false).await;
    let locked = two_wrong_passwords(&f).await;
    let event = only_lockout(&locked);
    assert_eq!(event.kind, EventKind::UserDisabledByPermanentLockout);
    assert_eq!(event.user, Some(user.id));
    assert!(!stored(&f, &user).await.enabled);
}

/// A login that gets past the password and then answers the OTP page with `code`.
async fn second_factor(f: &Fixture, code: Form) -> Run {
    let first = f.run(f.session(&[]), None, None).await;
    let asked = f
        .run(first.session, Some(credentials(PASSWORD)), None)
        .await;
    assert!(
        matches!(asked.result, FlowResult::Challenge(Page::Otp { .. })),
        "the OTP page expected, got {:?}",
        asked.result
    );
    f.run(asked.session, Some(code), None).await
}

#[tokio::test]
async fn second_factor_failures_add_up_across_logins() {
    let f = Fixture::new(guarded(strict_second_factor())).await;
    let user = f.user(true).await;
    for _ in 0..2 {
        let failed = second_factor(&f, wrong_code()).await;
        assert_eq!(lockouts(&failed), Vec::<&ActionEvent>::new());
    }
    let locked = second_factor(&f, wrong_code()).await;
    let event = only_lockout(&locked);
    assert_eq!(event.kind, EventKind::UserDisabledByPermanentLockout);
    assert!(!stored(&f, &user).await.enabled);
}

#[tokio::test]
async fn a_correct_second_factor_clears_the_failures() {
    let f = Fixture::new(guarded(strict_second_factor())).await;
    let user = f.user(true).await;
    second_factor(&f, wrong_code()).await;
    second_factor(&f, wrong_code()).await;
    let passed = second_factor(&f, otp_code(Timestamp::now())).await;
    assert!(
        matches!(passed.result, FlowResult::Authenticated(_)),
        "{:?}",
        passed.result
    );
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    assert_eq!(
        tx.login_failures()
            .get(f.realm.context(), user.id)
            .await
            .unwrap(),
        None
    );
    tx.rollback().await.unwrap();
    let failed = second_factor(&f, wrong_code()).await;
    assert_eq!(
        lockouts(&failed),
        Vec::<&ActionEvent>::new(),
        "the count started over"
    );
}

#[tokio::test]
async fn locked_out_users_are_refused_even_the_right_code() {
    let f = Fixture::new(guarded(locking_after_two(Lockout::Temporary))).await;
    let user = f.user(true).await;
    let first = f.run(f.session(&[]), None, None).await;
    let asked = f
        .run(first.session, Some(credentials(PASSWORD)), None)
        .await;
    let once = f.run(asked.session, Some(wrong_code()), None).await;
    let twice = f.run(once.session, Some(wrong_code()), None).await;
    assert_eq!(
        only_lockout(&twice).kind,
        EventKind::UserDisabledByTemporaryLockout
    );
    let right = f
        .run(twice.session, Some(otp_code(Timestamp::now())), None)
        .await;
    assert!(
        matches!(
            &right.result,
            FlowResult::Challenge(Page::Otp {
                message: Some(_),
                ..
            })
        ),
        "the right code is refused while the lockout lasts: {:?}",
        right.result
    );
    assert_eq!(
        lockouts(&right),
        Vec::<&ActionEvent>::new(),
        "and not counted"
    );
    assert!(stored(&f, &user).await.enabled);
}

/// A right password sent beside a wrong one is not a free guess: the answers for one user take
/// turns, and the one finishing second fails with a retryable error instead of being checked
/// against failures it did not see.
#[tokio::test]
async fn parallel_answers_for_one_user_take_turns() {
    let f = Fixture::new(guarded(locking_after_two(Lockout::Temporary))).await;
    f.user(false).await;
    let wrong = f.run(f.session(&[]), None, None).await;
    let right = f.run(f.session(&[]), None, None).await;
    let answers = tokio::join!(
        f.try_run(wrong.session, Some(credentials(WRONG_PASSWORD)), None),
        f.try_run(right.session, Some(credentials(PASSWORD)), None),
    );
    let lost: Vec<bool> = [answers.0, answers.1]
        .iter()
        .map(|answer| {
            answer.as_ref().is_err_and(|error| {
                std::error::Error::source(error)
                    .and_then(|source| source.downcast_ref::<StorageError>())
                    .is_some_and(StorageError::is_retryable)
            })
        })
        .collect();
    assert_eq!(lost.iter().filter(|lost| **lost).count(), 1, "{lost:?}");
}

#[tokio::test]
async fn wrong_one_time_codes_run_out_whatever_the_realm_counts() {
    let f = Fixture::new(|realm| realm).await;
    f.user(true).await;
    let refused = |run: &Run| {
        matches!(
            run.result,
            FlowResult::Challenge(Page::Otp {
                message: Some(Message::InvalidOtp),
                ..
            })
        )
    };
    for _ in 0..WRONG_CODES_ALLOWED {
        let failed = second_factor(&f, wrong_code()).await;
        assert!(refused(&failed), "{:?}", failed.result);
    }
    let right_but_late = second_factor(&f, otp_code(Timestamp::now())).await;
    assert!(
        refused(&right_but_late),
        "a new login got more guesses: {:?}",
        right_but_late.result
    );
}

#[tokio::test]
async fn a_few_wrong_one_time_codes_leave_the_right_one_accepted() {
    let f = Fixture::new(|realm| realm).await;
    f.user(true).await;
    for _ in 1..WRONG_CODES_ALLOWED {
        second_factor(&f, wrong_code()).await;
    }
    let passed = second_factor(&f, otp_code(Timestamp::now())).await;
    assert!(
        matches!(passed.result, FlowResult::Authenticated(_)),
        "{:?}",
        passed.result
    );
}
