mod common;

use common::{Fixture, PASSWORD, step};
use kc_authn::vocabulary::field;
use kc_authn::{FlowResult, Form, Message, Page, Run};
use kc_model::Requirement::Required;
use kc_model::vocabulary::authenticator as auth;
use kc_model::{AuthenticationSession, AuthorizationRequest, User};
use kc_storage::Store;

const KNOWN: &str = "jane";
const UNKNOWN: &str = "nobody";
const WRONG: &str = "nope";

async fn identity_first() -> Fixture {
    Fixture::new(|realm| realm).await.with_flow(vec![
        step(auth::USERNAME_FORM, Required),
        step(auth::PASSWORD_FORM, Required),
    ])
}

fn username(name: &str) -> Form {
    Form::new([(field::USERNAME.to_owned(), name.to_owned())])
}

fn password(password: &str) -> Form {
    Form::new([(field::PASSWORD.to_owned(), password.to_owned())])
}

fn page(run: &Run) -> &Page {
    match &run.result {
        FlowResult::Challenge(page) => page,
        other => panic!("a page was expected, got {other:?}"),
    }
}

fn password_page(username: &str, message: Option<Message>) -> Page {
    Page::Password {
        username: username.to_owned(),
        message,
    }
}

/// Names `name` and answers the password page with `secret`.
async fn attempt(f: &Fixture, name: &str, secret: &str) -> (Run, Run) {
    let start = f.run(f.session(&[]), None, None).await;
    let named = f.run(start.session, Some(username(name)), None).await;
    let answered = f
        .run(named.session.clone(), Some(password(secret)), None)
        .await;
    (named, answered)
}

#[tokio::test]
async fn users_name_themselves_and_then_give_their_password() {
    let f = identity_first().await;
    let user = f.user(false).await;
    let start = f.run(f.session(&[]), None, None).await;
    assert_eq!(
        page(&start),
        &Page::Username {
            username: None,
            message: None,
            passkey: None
        }
    );
    let named = f.run(start.session, Some(username(KNOWN)), None).await;
    assert_eq!(page(&named), &password_page(KNOWN, None));
    assert_eq!(named.session.user_id, Some(user.id));
    let empty = f.run(named.session, Some(Form::new([])), None).await;
    assert_eq!(
        page(&empty),
        &password_page(KNOWN, Some(Message::MissingPassword))
    );
    let wrong = f.run(empty.session, Some(password(WRONG)), None).await;
    assert_eq!(
        page(&wrong),
        &password_page(KNOWN, Some(Message::InvalidCredentials))
    );
    let done = f.run(wrong.session, Some(password(PASSWORD)), None).await;
    assert_eq!(done.result, FlowResult::Authenticated(user));
}

#[tokio::test]
async fn unknown_names_are_answered_like_known_ones() {
    let f = identity_first().await;
    f.user(false).await;
    let (known, known_rejected) = attempt(&f, KNOWN, WRONG).await;
    let (unknown, unknown_rejected) = attempt(&f, UNKNOWN, PASSWORD).await;
    assert_eq!(page(&known), &password_page(KNOWN, None));
    assert_eq!(page(&unknown), &password_page(UNKNOWN, None));
    assert_eq!(
        page(&known_rejected),
        &password_page(KNOWN, Some(Message::InvalidCredentials))
    );
    assert_eq!(
        page(&unknown_rejected),
        &password_page(UNKNOWN, Some(Message::InvalidCredentials))
    );
    assert_eq!(unknown_rejected.session.user_id, None);
}

#[tokio::test]
async fn the_username_page_is_prefilled_from_the_login_hint() {
    let f = identity_first().await;
    let session = f.session(&[]);
    let session = AuthenticationSession {
        request: AuthorizationRequest {
            login_hint: Some(KNOWN.to_owned()),
            ..session.request.clone()
        },
        ..session
    };
    let start = f.run(session, None, None).await;
    assert_eq!(
        page(&start),
        &Page::Username {
            username: Some(KNOWN.to_owned()),
            message: None,
            passkey: None
        }
    );
    let empty = f.run(start.session, Some(Form::new([])), None).await;
    assert_eq!(
        page(&empty),
        &Page::Username {
            username: None,
            message: Some(Message::MissingUsername),
            passkey: None
        }
    );
}

#[tokio::test]
async fn disabled_users_learn_it_only_with_their_password() {
    let f = identity_first().await;
    let user = f.user(false).await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    tx.users()
        .update(User {
            enabled: false,
            ..user
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let (_, wrong) = attempt(&f, KNOWN, WRONG).await;
    assert_eq!(
        page(&wrong),
        &password_page(KNOWN, Some(Message::InvalidCredentials))
    );
    let (_, right) = attempt(&f, KNOWN, PASSWORD).await;
    assert_eq!(
        page(&right),
        &password_page(KNOWN, Some(Message::AccountDisabled))
    );
}

#[tokio::test]
async fn identified_users_skip_the_username_page() {
    let f = Fixture::new(|realm| realm).await.with_flow(vec![
        step(auth::COOKIE, Required),
        step(auth::USERNAME_FORM, Required),
        step(auth::PASSWORD_FORM, Required),
    ]);
    let user = f.user(false).await;
    let reauthenticate = f.run(f.session(&[]), None, Some(f.sso(&user))).await;
    assert_eq!(page(&reauthenticate), &password_page(KNOWN, None));
    let done = f
        .run(reauthenticate.session, Some(password(PASSWORD)), None)
        .await;
    assert_eq!(done.result, FlowResult::Authenticated(user));
}
