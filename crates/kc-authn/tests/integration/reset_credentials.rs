use crate::common::{Fixture, otp_code, step, sub_flow};
use kc_authn::vocabulary::{field, note};
use kc_authn::{FlowResult, Form, Message, Notification, Page, Run};
use kc_model::Requirement::{Conditional, Required};
use kc_model::vocabulary::authenticator as auth;
use kc_model::vocabulary::required_action;
use kc_model::{Alias, AuthenticationSession, CredentialData, Email, Timestamp, User};
use kc_storage::Store;

const ADDRESS: &str = "jane@example.com";
const WRONG_CODE: &str = "000000";
const RESET_OTP_FLOW: &str = "reset otp";

/// The fixture running the realm's reset-credentials flow.
async fn reset_flow() -> Fixture {
    let f = Fixture::new(|realm| realm).await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let flow = tx
        .authentication_flows()
        .get(f.realm.context(), f.realm.flows.reset_credentials.unwrap())
        .await
        .unwrap()
        .unwrap();
    tx.rollback().await.unwrap();
    Fixture { flow, ..f }
}

async fn with_address(f: &Fixture, user: User) -> User {
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let user = tx
        .users()
        .update(user.with_email(Email::parse(ADDRESS).unwrap(), false))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    user
}

fn named(username: &str) -> Form {
    Form::new([(field::USERNAME.to_owned(), username.to_owned())])
}

fn opened_by(session: AuthenticationSession, user: &User) -> AuthenticationSession {
    AuthenticationSession {
        notes: session
            .notes
            .into_iter()
            .chain([(note::LINK_USER.to_owned(), user.id.to_string())])
            .collect(),
        ..session
    }
}

fn alias(raw: &str) -> Alias {
    Alias::parse(raw).unwrap()
}

/// Asks for `username` and returns the run that answered.
async fn choose(f: &Fixture, username: &str) -> Run {
    let asked = f.run(f.session(&[]), None, None).await;
    assert_eq!(
        asked.result,
        FlowResult::Challenge(Page::ResetCredentials {
            username: None,
            message: None
        })
    );
    f.run(asked.session, Some(named(username)), None).await
}

#[tokio::test]
async fn known_users_get_a_link_and_reset_their_password_after_opening_it() {
    let f = reset_flow().await;
    let user = with_address(&f, f.user(false).await).await;

    let sent = choose(&f, "jane").await;
    assert_eq!(sent.result, FlowResult::Challenge(Page::EmailSent));
    assert_eq!(
        sent.notifications,
        [Notification::ResetCredentials {
            user: user.id,
            address: Email::parse(ADDRESS).unwrap(),
        }]
    );
    let again = f.run(sent.session, None, None).await;
    assert_eq!(again.result, FlowResult::Challenge(Page::EmailSent));
    assert_eq!(again.notifications, [], "the e-mail goes out once");

    let opened = f.run(opened_by(again.session, &user), None, None).await;
    assert!(matches!(&opened.result, FlowResult::Authenticated(done) if done.id == user.id));
    assert_eq!(
        opened.session.required_actions,
        [alias(required_action::UPDATE_PASSWORD)].into()
    );
}

#[tokio::test]
async fn unknown_names_and_users_without_an_address_see_the_same_page() {
    let f = reset_flow().await;
    let user = f.user(false).await;
    f.save(User {
        email: None,
        ..user
    })
    .await;
    for name in ["nobody", "jane"] {
        let run = choose(&f, name).await;
        assert_eq!(run.result, FlowResult::Challenge(Page::EmailSent));
        assert_eq!(run.notifications, []);
    }
}

async fn otp_credentials(f: &Fixture, user: &User) -> usize {
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let otp = tx
        .credentials()
        .list_for_user(f.realm.context(), user.id)
        .await
        .unwrap()
        .into_iter()
        .filter(|credential| matches!(credential.data, CredentialData::Otp(_)))
        .count();
    tx.rollback().await.unwrap();
    otp
}

#[tokio::test]
async fn users_with_a_second_factor_prove_it_before_choosing_a_password() {
    let f = reset_flow().await;
    let user = with_address(&f, f.user(true).await).await;
    let sent = choose(&f, "jane").await;
    let opened = f.run(opened_by(sent.session, &user), None, None).await;
    assert!(
        matches!(
            opened.result,
            FlowResult::Challenge(Page::Otp { message: None, .. })
        ),
        "{:?}",
        opened.result
    );
    let wrong = f
        .run(
            opened.session,
            Some(Form::new([(field::OTP.to_owned(), WRONG_CODE.to_owned())])),
            None,
        )
        .await;
    assert!(
        matches!(
            wrong.result,
            FlowResult::Challenge(Page::Otp {
                message: Some(Message::InvalidOtp),
                ..
            })
        ),
        "{:?}",
        wrong.result
    );
    let done = f
        .run(wrong.session, Some(otp_code(Timestamp::now())), None)
        .await;
    assert!(matches!(&done.result, FlowResult::Authenticated(done) if done.id == user.id));
    assert_eq!(
        done.session.required_actions,
        [alias(required_action::UPDATE_PASSWORD)].into()
    );
    assert_eq!(otp_credentials(&f, &user).await, 1, "the generator stays");
}

#[tokio::test]
async fn flows_that_reset_otp_make_users_register_a_new_generator() {
    let f = reset_flow().await.with_flow(vec![
        step(auth::RESET_CREDENTIALS_CHOOSE_USER, Required),
        step(auth::RESET_CREDENTIAL_EMAIL, Required),
        step(auth::RESET_PASSWORD, Required),
        sub_flow(
            RESET_OTP_FLOW,
            Conditional,
            vec![
                step(auth::CONDITIONAL_USER_CONFIGURED, Required),
                step(auth::RESET_OTP, Required),
            ],
        ),
    ]);
    let user = with_address(&f, f.user(true).await).await;
    let sent = choose(&f, "jane").await;
    let opened = f.run(opened_by(sent.session, &user), None, None).await;
    assert!(matches!(opened.result, FlowResult::Authenticated(_)));
    assert_eq!(
        opened.session.required_actions,
        [
            alias(required_action::CONFIGURE_TOTP),
            alias(required_action::UPDATE_PASSWORD)
        ]
        .into()
    );
    assert_eq!(otp_credentials(&f, &user).await, 0);
}

#[tokio::test]
async fn links_opened_by_someone_else_do_not_count() {
    let f = reset_flow().await;
    let user = with_address(&f, f.user(false).await).await;
    let sent = choose(&f, "jane").await;
    let stranger = User {
        id: kc_model::UserId::generate(),
        ..user
    };
    let run = f.run(opened_by(sent.session, &stranger), None, None).await;
    assert_eq!(run.result, FlowResult::Challenge(Page::EmailSent));
}
