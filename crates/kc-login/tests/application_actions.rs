mod common;

use chrono::{TimeDelta, Utc};
use common::{Fixture, Jar, PASSWORD, query_value};
use kc_authn::vocabulary::field;
use kc_authn::{Form, Page};
use kc_login::{Login, Outcome};
use kc_model::UserSession;
use kc_model::vocabulary::{action_status, required_action};
use kc_oidc::vocabulary::param;
use kc_storage::Store;

const CLIENT: &str = "spa";
const NEW_PASSWORD: &str = "Brand-New-Secret-99";
const UNKNOWN_ACTION: &str = "no-such-action";
const ACCEPTED: &str = "true";
const STALE_MINUTES: i64 = 10;

/// A browser signed in with its password.
async fn signed_in(f: &Fixture) -> Jar {
    let started = f.authorize(&Jar::default(), CLIENT, &[]).await;
    let jar = Jar::default().absorb(&started);
    let done = f.answer(&jar, &started, PASSWORD).await;
    jar.absorb(&done)
}

async fn asking(f: &Fixture, jar: &Jar, action: &str) -> Login {
    f.authorize(jar, CLIENT, &[(param::ACTION, action)]).await
}

fn reported(login: &Login) -> (Option<String>, Option<String>) {
    (
        query_value(login, param::ACTION),
        query_value(login, param::ACTION_STATUS),
    )
}

fn status(action: &str, status: &str) -> (Option<String>, Option<String>) {
    (Some(action.to_owned()), Some(status.to_owned()))
}

#[tokio::test]
async fn signed_in_users_go_through_the_action_the_client_asks_for() {
    let f = Fixture::new().await;
    let jar = signed_in(&f).await;

    let asked = asking(&f, &jar, required_action::UPDATE_PASSWORD).await;
    assert!(
        matches!(
            asked.outcome,
            Outcome::Page {
                page: Page::UpdatePassword { .. },
                ..
            }
        ),
        "{:?}",
        asked.outcome
    );
    assert!(asked.cancellable);
    let done = f
        .submit(
            &jar,
            &asked,
            Form::new([
                (field::PASSWORD_NEW.to_owned(), NEW_PASSWORD.to_owned()),
                (field::PASSWORD_CONFIRM.to_owned(), NEW_PASSWORD.to_owned()),
            ]),
        )
        .await;
    assert!(query_value(&done, param::CODE).is_some());
    assert_eq!(
        reported(&done),
        status(required_action::UPDATE_PASSWORD, action_status::SUCCESS)
    );
}

#[tokio::test]
async fn users_may_cancel_the_action_and_unknown_actions_are_errors() {
    let f = Fixture::new().await;
    let jar = signed_in(&f).await;

    let asked = asking(&f, &jar, required_action::UPDATE_PASSWORD).await;
    let cancelled = f
        .submit(
            &jar,
            &asked,
            Form::new([(field::CANCEL_ACTION.to_owned(), ACCEPTED.to_owned())]),
        )
        .await;
    assert!(query_value(&cancelled, param::CODE).is_some());
    assert_eq!(
        reported(&cancelled),
        status(required_action::UPDATE_PASSWORD, action_status::CANCELLED)
    );

    let unknown = asking(&f, &jar, UNKNOWN_ACTION).await;
    assert!(query_value(&unknown, param::CODE).is_some());
    assert_eq!(
        reported(&unknown),
        status(UNKNOWN_ACTION, action_status::ERROR)
    );

    let plain = f.authorize(&jar, CLIENT, &[]).await;
    assert_eq!(reported(&plain), (None, None));
}

#[tokio::test]
async fn actions_need_a_recent_authentication() {
    let f = Fixture::new().await;
    let jar = signed_in(&f).await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let realm = f.realm.context();
    for session in tx
        .user_sessions()
        .list_for_user(realm, f.user.id, Utc::now())
        .await
        .unwrap()
    {
        tx.user_sessions()
            .update(UserSession {
                authenticated_at: Utc::now() - TimeDelta::minutes(STALE_MINUTES),
                ..session
            })
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();

    let asked = asking(&f, &jar, required_action::UPDATE_PASSWORD).await;
    assert!(
        matches!(
            asked.outcome,
            Outcome::Page {
                page: Page::Login { .. },
                ..
            }
        ),
        "an old session signs in again first, got {:?}",
        asked.outcome
    );
    let action = f.answer(&jar, &asked, PASSWORD).await;
    assert!(matches!(
        action.outcome,
        Outcome::Page {
            page: Page::UpdatePassword { .. },
            ..
        }
    ));
}
