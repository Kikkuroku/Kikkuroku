mod common;

use common::{Fixture, Jar, PASSWORD, query_value};
use kc_authn::vocabulary::field;
use kc_authn::{Form, Message, Page};
use kc_login::vocabulary::field as login_field;
use kc_login::{FormToken, Login, Outcome, Posted};
use kc_model::vocabulary::required_action;
use kc_model::{Alias, EventKind, User};
use kc_oidc::vocabulary::param;
use kc_storage::Store;

const CLIENT: &str = "spa";
const USERNAME: &str = "jane";
const WRONG_PASSWORD: &str = "not-the-password";
const FORGED_TOKEN: &str = "forged";

fn posted(login: &Login) -> Posted {
    let Outcome::Page { step, token, .. } = &login.outcome else {
        panic!("a page was expected, got {:?}", login.outcome)
    };
    Posted {
        step: *step,
        token: token.clone(),
    }
}

fn credentials(password: &str) -> Form {
    Form::new([
        (field::USERNAME.to_owned(), USERNAME.to_owned()),
        (field::PASSWORD.to_owned(), password.to_owned()),
    ])
}

fn session_of(login: &Login) -> kc_model::AuthenticationSessionId {
    let Outcome::Page { session, .. } = &login.outcome else {
        panic!("a page was expected, got {:?}", login.outcome)
    };
    *session
}

#[tokio::test]
async fn answers_to_an_earlier_page_show_the_current_one() {
    let f = Fixture::new().await;
    let started = f.authorize(&Jar::default(), CLIENT, &[]).await;
    let jar = Jar::default().absorb(&started);
    let retried = f.answer(&jar, &started, WRONG_PASSWORD).await;

    let stale = f
        .post(
            &jar,
            session_of(&started),
            &posted(&started),
            credentials(PASSWORD),
        )
        .await;
    assert!(
        matches!(
            &stale.outcome,
            Outcome::Page {
                page: Page::Login { message: None, .. },
                ..
            }
        ),
        "the answer of the first page is not processed: {:?}",
        stale.outcome
    );
    assert_ne!(posted(&stale).step, posted(&retried).step);

    let done = f.answer(&jar, &stale, PASSWORD).await;
    assert!(query_value(&done, param::CODE).is_some());
}

#[tokio::test]
async fn forms_with_tokens_the_session_did_not_issue_are_refused() {
    let f = Fixture::new().await;
    let started = f.authorize(&Jar::default(), CLIENT, &[]).await;
    let jar = Jar::default().absorb(&started);
    let forged = Posted {
        token: FormToken::new(FORGED_TOKEN),
        ..posted(&started)
    };
    let refused = f
        .post(&jar, session_of(&started), &forged, credentials(PASSWORD))
        .await;
    assert_eq!(refused.outcome, Outcome::Error(Message::InvalidRequest));

    let other = f.authorize(&Jar::default(), CLIENT, &[]).await;
    let elsewhere = f
        .post(
            &Jar::default().absorb(&other),
            session_of(&started),
            &posted(&started),
            credentials(PASSWORD),
        )
        .await;
    assert_eq!(
        elsewhere.outcome,
        Outcome::Error(Message::SessionExpired),
        "another browser cannot answer the session"
    );
}

#[tokio::test]
async fn users_can_start_the_login_over() {
    let f = Fixture::new().await;
    f.store_login_events().await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    tx.users()
        .update(
            User::clone(&f.user)
                .with_required_action(Alias::parse(required_action::UPDATE_PASSWORD).unwrap()),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let started = f.authorize(&Jar::default(), CLIENT, &[]).await;
    assert!(!started.restartable);
    let jar = Jar::default().absorb(&started);
    let asked = f.answer(&jar, &started, PASSWORD).await;
    assert!(matches!(
        asked.outcome,
        Outcome::Page {
            page: Page::UpdatePassword { .. },
            ..
        }
    ));
    assert!(asked.restartable, "the page knows the user");

    let restart = Form::new([(login_field::RESTART.to_owned(), field::CHECKED.to_owned())]);
    let restarted = f.submit(&jar, &asked, restart).await;
    assert!(
        matches!(
            restarted.outcome,
            Outcome::Page {
                page: Page::Login { .. },
                ..
            }
        ),
        "{:?}",
        restarted.outcome
    );
    assert!(!restarted.restartable);
    assert_eq!(session_of(&restarted), session_of(&asked));
    assert!(
        f.login_events()
            .await
            .iter()
            .any(|event| event.kind == EventKind::RestartAuthentication
                && event.user_id == Some(f.user.id))
    );
}
