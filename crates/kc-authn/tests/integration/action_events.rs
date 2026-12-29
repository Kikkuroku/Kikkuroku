use std::time::Duration;

use crate::common::Fixture;
use kc_authn::level::Standing;
use kc_authn::vocabulary::{event_detail, field};
use kc_authn::{ActionEvent, ActionsResult, ActionsRun, Form, Page};
use kc_crypto::from_base32;
use kc_crypto::otp::{hotp, totp_step};
use kc_model::realm::{OtpAlgorithm, OtpDigits};
use kc_model::vocabulary::required_action;
use kc_model::{AuthenticationSession, CredentialKind, EventKind, Timestamp, User};
use kc_storage::Store;

const NEW_PASSWORD: &str = "Another-Secret-42";
const TOTP_PERIOD: Duration = Duration::from_secs(30);

fn pending(f: &Fixture, action: &str) -> AuthenticationSession {
    AuthenticationSession {
        required_actions: [action.parse().unwrap()].into(),
        ..f.session(&[])
    }
}

async fn run(
    f: &Fixture,
    session: AuthenticationSession,
    user: &User,
    answer: Option<Form>,
) -> ActionsRun {
    f.actions_run(
        session,
        user.clone(),
        answer,
        Timestamp::now(),
        &Standing::default(),
    )
    .await
}

fn only_event(run: &ActionsRun) -> &ActionEvent {
    assert!(
        matches!(run.result, ActionsResult::Done { .. }),
        "{:?}",
        run.result
    );
    let [event] = run.events.as_slice() else {
        panic!("one event was expected, got {:?}", run.events);
    };
    event
}

#[tokio::test]
async fn new_passwords_are_recorded() {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(false).await;
    let asked = run(
        &f,
        pending(&f, required_action::UPDATE_PASSWORD),
        &user,
        None,
    )
    .await;
    let ActionsResult::Challenge { session, .. } = asked.result else {
        panic!("the password page expected, got {:?}", asked.result);
    };
    let done = run(
        &f,
        session,
        &user,
        Some(Form::new([
            (field::PASSWORD_NEW.to_owned(), NEW_PASSWORD.to_owned()),
            (field::PASSWORD_CONFIRM.to_owned(), NEW_PASSWORD.to_owned()),
        ])),
    )
    .await;
    let event = only_event(&done);
    assert_eq!(event.kind, EventKind::UpdatePassword);
    assert_eq!(
        event.details[event_detail::CREDENTIAL_TYPE],
        CredentialKind::Password.as_str()
    );
}

#[tokio::test]
async fn new_credentials_are_recorded_with_their_kind_and_id() {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(false).await;
    let offered = run(
        &f,
        pending(&f, required_action::CONFIGURE_TOTP),
        &user,
        None,
    )
    .await;
    let ActionsResult::Challenge {
        session,
        page: Page::ConfigureTotp { secret, .. },
        ..
    } = offered.result
    else {
        panic!("TOTP setup expected, got {:?}", offered.result);
    };
    let code = hotp(
        &from_base32(secret.expose()).unwrap(),
        totp_step(Timestamp::now(), TOTP_PERIOD),
        OtpDigits::Six,
        OtpAlgorithm::Sha1,
    )
    .unwrap();
    let done = run(
        &f,
        session,
        &user,
        Some(Form::new([(field::OTP.to_owned(), code)])),
    )
    .await;
    let event = only_event(&done);
    assert_eq!(event.kind, EventKind::UpdateCredential);
    assert_eq!(
        event.details[event_detail::CREDENTIAL_TYPE],
        CredentialKind::Otp.as_str()
    );
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let otp = tx
        .credentials()
        .list_for_user(f.realm.context(), user.id)
        .await
        .unwrap()
        .into_iter()
        .find(|credential| credential.kind() == CredentialKind::Otp)
        .unwrap();
    assert_eq!(
        event.details[event_detail::CREDENTIAL_ID],
        otp.id.to_string()
    );
}
