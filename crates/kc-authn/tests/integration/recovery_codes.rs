use crate::common::{Fixture, step};
use kc_authn::vocabulary::field;
use kc_authn::{ActionsResult, FlowResult, Form, Message, Page, Run};
use kc_crypto::hash_recovery_code;
use kc_model::Requirement::Required;
use kc_model::vocabulary::{authenticator as auth, required_action};
use kc_model::{
    Alias, AuthenticationSession, Credential, CredentialData, CredentialId, CredentialKind, Secret,
    Timestamp, User,
};
use kc_storage::Store;

const LAST_CODE: &str = "ABCD-EFGH-IJKL-MNOP";

fn challenge(result: ActionsResult) -> (AuthenticationSession, Page) {
    match result {
        ActionsResult::Challenge { session, page, .. } => (session, page),
        other => panic!("a page was expected, got {other:?}"),
    }
}

fn shown_codes(page: Page) -> Vec<Secret> {
    match page {
        Page::ConfigureRecoveryCodes { codes, .. } => codes,
        other => panic!("the recovery codes page was expected, got {other:?}"),
    }
}

fn saved(confirmed: bool) -> Form {
    Form::new(confirmed.then(|| {
        (
            field::RECOVERY_CODES_SAVED.to_owned(),
            field::CHECKED.to_owned(),
        )
    }))
}

fn code(value: &str) -> Form {
    Form::new([(field::RECOVERY_CODE.to_owned(), value.to_owned())])
}

fn recovery_message(run: &Run) -> Option<Message> {
    match &run.result {
        FlowResult::Challenge(Page::RecoveryCode { message }) => *message,
        other => panic!("the recovery code page was expected, got {other:?}"),
    }
}

async fn stored(f: &Fixture, user: &User) -> Option<usize> {
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    tx.credentials()
        .list_for_user(f.realm.context(), user.id)
        .await
        .unwrap()
        .into_iter()
        .find_map(|credential| match credential.data {
            CredentialData::RecoveryCodes(codes) => Some(codes.len()),
            _ => None,
        })
}

/// A realm whose flow asks for the password and then for a recovery code.
async fn recovery_flow() -> (Fixture, User) {
    let f = Fixture::new(|realm| realm).await.with_flow(vec![
        step(auth::USERNAME_PASSWORD_FORM, Required),
        step(auth::RECOVERY_CODE_FORM, Required),
    ]);
    let user = f.user(false).await;
    (f, user)
}

#[tokio::test]
async fn codes_are_shown_once_and_stored_after_confirmation() {
    let (f, user) = recovery_flow().await;
    let session = AuthenticationSession {
        required_actions: [Alias::parse(required_action::CONFIGURE_RECOVERY_CODES).unwrap()].into(),
        ..f.session(&[])
    };
    let (session, page) = challenge(f.actions(session, user.clone(), None).await);
    let first = shown_codes(page);
    assert_eq!(first.len(), 12);
    let (session, page) = challenge(f.actions(session, user.clone(), Some(saved(false))).await);
    assert!(matches!(
        &page,
        Page::ConfigureRecoveryCodes {
            message: Some(Message::RecoveryCodesNotSaved),
            ..
        }
    ));
    let codes = shown_codes(page);
    assert!(codes.iter().all(|code| !first.contains(code)));
    assert_eq!(stored(&f, &user).await, None);
    let ActionsResult::Done { .. } = f.actions(session, user.clone(), Some(saved(true))).await
    else {
        panic!("the action should complete");
    };
    assert_eq!(stored(&f, &user).await, Some(12));

    let asked = f.sign_in(f.session(&[])).await;
    assert_eq!(recovery_message(&asked), None);
    let code_used = codes[3].expose().to_lowercase();
    let done = f.run(asked.session, Some(code(&code_used)), None).await;
    assert_eq!(done.result, FlowResult::Authenticated(user.clone()));
    assert!(
        done.session
            .progress
            .verified
            .contains(&CredentialKind::RecoveryCodes)
    );
    assert_eq!(stored(&f, &user).await, Some(11));

    let again = f.sign_in(f.session(&[])).await;
    let reused = f.run(again.session, Some(code(&code_used)), None).await;
    assert_eq!(
        recovery_message(&reused),
        Some(Message::InvalidRecoveryCode)
    );
}

#[tokio::test]
async fn the_last_code_asks_for_new_codes() {
    let (f, user) = recovery_flow().await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    tx.credentials()
        .create(Credential::new(
            CredentialId::generate(),
            f.realm.context(),
            user.id,
            CredentialData::RecoveryCodes(vec![hash_recovery_code(LAST_CODE)]),
            Timestamp::now(),
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let asked = f.sign_in(f.session(&[])).await;
    let done = f.run(asked.session, Some(code(LAST_CODE)), None).await;
    let FlowResult::Authenticated(signed_in) = done.result else {
        panic!("the user should be signed in");
    };
    assert!(
        signed_in
            .required_actions
            .contains(&Alias::parse(required_action::CONFIGURE_RECOVERY_CODES).unwrap())
    );
    assert_eq!(stored(&f, &user).await, None);
}

#[tokio::test]
async fn users_without_codes_set_them_up() {
    let (f, user) = recovery_flow().await;
    let run = f.sign_in(f.session(&[])).await;
    assert_eq!(run.result, FlowResult::Authenticated(user));
    assert!(
        run.session
            .required_actions
            .contains(&Alias::parse(required_action::CONFIGURE_RECOVERY_CODES).unwrap())
    );
}

#[tokio::test]
async fn locked_out_users_are_refused_even_a_right_code() {
    let (f, user) = recovery_flow().await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    tx.credentials()
        .create(Credential::new(
            CredentialId::generate(),
            f.realm.context(),
            user.id,
            CredentialData::RecoveryCodes(vec![hash_recovery_code(LAST_CODE)]),
            Timestamp::now(),
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let asked = f.sign_in(f.session(&[])).await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let locked = kc_model::LoginFailures {
        locked_until: Some(Timestamp::now() + kc_model::TimeDelta::minutes(5)),
        ..kc_model::LoginFailures::none(f.realm.context(), user.id)
    };
    tx.login_failures().put(locked).await.unwrap();
    tx.commit().await.unwrap();

    let refused = f.run(asked.session, Some(code(LAST_CODE)), None).await;
    assert_eq!(
        recovery_message(&refused),
        Some(Message::InvalidRecoveryCode)
    );
    assert_eq!(stored(&f, &user).await, Some(1), "the code is not used up");
}
