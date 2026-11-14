use std::num::NonZeroU32;

use crate::application_actions::{CLIENT, NEW_PASSWORD, asking, signed_in};
use crate::common::{Fixture, Jar, PASSWORD, query_value};
use kc_authn::vocabulary::field;
use kc_authn::{CurrentPassword, Form, Message, Page};
use kc_login::{Login, Outcome};
use kc_model::realm::{BruteForcePolicy, BruteForceProtection};
use kc_model::vocabulary::{event_error, required_action};
use kc_model::{EventKind, Realm};
use kc_oidc::vocabulary::param;
use kc_storage::Store;

const WRONG_PASSWORD: &str = "not-the-password";

/// Locks users out after `failures` wrong answers.
async fn protect(f: &Fixture, failures: u32) {
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let realm = tx.realms().get(f.realm.context()).await.unwrap().unwrap();
    tx.realms()
        .update(Realm {
            brute_force: BruteForceProtection::Enabled(BruteForcePolicy {
                failure_factor: NonZeroU32::new(failures).unwrap(),
                ..BruteForcePolicy::default()
            }),
            ..realm
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

async fn failures(f: &Fixture) -> u32 {
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let failures = tx
        .login_failures()
        .get(f.realm.context(), f.user.id)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    failures.map_or(0, |failures| failures.failures)
}

fn new_password(current: Option<&str>) -> Form {
    Form::new(
        current
            .map(|current| (field::PASSWORD.to_owned(), current.to_owned()))
            .into_iter()
            .chain([
                (field::PASSWORD_NEW.to_owned(), NEW_PASSWORD.to_owned()),
                (field::PASSWORD_CONFIRM.to_owned(), NEW_PASSWORD.to_owned()),
            ]),
    )
}

/// What the update-password page shows, when it is the page.
fn shown(login: &Login) -> Option<(CurrentPassword, Option<Message>)> {
    match &login.outcome {
        Outcome::Page {
            page: Page::UpdatePassword {
                current, message, ..
            },
            ..
        } => Some((*current, *message)),
        _ => None,
    }
}

#[tokio::test]
async fn password_changes_an_application_asks_for_need_the_current_password() {
    let f = Fixture::new().await;
    f.store_login_events().await;
    protect(&f, 3).await;
    let jar = signed_in(&f).await;

    let asked = asking(&f, &jar, required_action::UPDATE_PASSWORD).await;
    assert_eq!(shown(&asked), Some((CurrentPassword::Asked, None)));
    let missing = f.submit(&jar, &asked, new_password(None)).await;
    assert_eq!(
        shown(&missing),
        Some((CurrentPassword::Asked, Some(Message::MissingPassword)))
    );
    assert_eq!(failures(&f).await, 0);

    let wrong = f
        .submit(&jar, &missing, new_password(Some(WRONG_PASSWORD)))
        .await;
    assert_eq!(
        shown(&wrong),
        Some((
            CurrentPassword::Asked,
            Some(Message::InvalidCurrentPassword)
        ))
    );
    assert_eq!(failures(&f).await, 1);
    let failed = f
        .login_events()
        .await
        .into_iter()
        .find(|event| event.kind == EventKind::UpdatePassword)
        .expect("the failed change is recorded");
    assert_eq!(
        failed.error.as_deref(),
        Some(event_error::INVALID_CREDENTIALS)
    );
    assert_eq!(failed.user_id, Some(f.user.id));

    let done = f.submit(&jar, &wrong, new_password(Some(PASSWORD))).await;
    assert!(query_value(&done, param::CODE).is_some());
    assert_eq!(failures(&f).await, 0);
    let started = f.authorize(&Jar::default(), CLIENT, &[]).await;
    let fresh = Jar::default().absorb(&started);
    let signed = f.answer(&fresh, &started, NEW_PASSWORD).await;
    assert!(query_value(&signed, param::CODE).is_some());
}

#[tokio::test]
async fn locked_out_users_cannot_change_their_password_even_with_the_right_one() {
    let f = Fixture::new().await;
    f.store_login_events().await;
    protect(&f, 2).await;
    let jar = signed_in(&f).await;

    let asked = asking(&f, &jar, required_action::UPDATE_PASSWORD).await;
    let once = f
        .submit(&jar, &asked, new_password(Some(WRONG_PASSWORD)))
        .await;
    let twice = f
        .submit(&jar, &once, new_password(Some(WRONG_PASSWORD)))
        .await;
    let right = f.submit(&jar, &twice, new_password(Some(PASSWORD))).await;
    assert_eq!(
        shown(&right),
        Some((
            CurrentPassword::Asked,
            Some(Message::InvalidCurrentPassword)
        ))
    );
    assert!(
        f.login_events()
            .await
            .iter()
            .any(|event| event.kind == EventKind::UserDisabledByTemporaryLockout)
    );
}
