use std::collections::BTreeSet;
use std::num::NonZeroU32;

use crate::common::{Fixture, PASSWORD};
use kc_authn::level::Standing;
use kc_authn::vocabulary::field;
use kc_authn::{
    ActionsResult, CredentialAction, CurrentPassword, Form, Message, Page, RequiredActions,
};
use kc_core::PolicyViolation;
use kc_crypto::otp::{hotp, totp_step};
use kc_crypto::{HashVerifiers, from_base32};
use kc_model::realm::{OtpAlgorithm, OtpDigits, PasswordPolicy};
use kc_model::vocabulary::required_action;
use kc_model::{
    Alias, AuthenticationSession, CredentialData, CredentialKind, Realm, RequiredAction, Timestamp,
    User,
};
use kc_storage::Store;

const NEW_PASSWORD: &str = "Another-Secret-42";
const THIRD_PASSWORD: &str = "Third-Secret-43";

fn alias(raw: &str) -> Alias {
    Alias::parse(raw).unwrap()
}

fn passwords(new: &str, confirm: &str) -> Form {
    Form::new([
        (field::PASSWORD_NEW.to_owned(), new.to_owned()),
        (field::PASSWORD_CONFIRM.to_owned(), confirm.to_owned()),
    ])
}

fn challenge(result: ActionsResult) -> (AuthenticationSession, Page) {
    match result {
        ActionsResult::Challenge { session, page, .. } => (session, page),
        ActionsResult::Done { .. }
        | ActionsResult::Failed { .. }
        | ActionsResult::Redirect { .. }
        | ActionsResult::Ended { .. } => {
            panic!("a page was expected")
        }
    }
}

async fn stored_user(f: &Fixture, user: User) -> User {
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let user = tx.users().update(user).await.unwrap();
    tx.commit().await.unwrap();
    user
}

#[tokio::test]
async fn update_password_enforces_confirmation_and_policy() {
    let f = Fixture::new(|realm| Realm {
        credentials: kc_model::realm::CredentialPolicies {
            password: PasswordPolicy {
                min_length: NonZeroU32::new(12),
                ..PasswordPolicy::default()
            },
            ..realm.credentials
        },
        ..realm
    })
    .await;
    let user = f.user(false).await;
    let user = stored_user(
        &f,
        User {
            required_actions: [alias(required_action::UPDATE_PASSWORD)].into(),
            ..user
        },
    )
    .await;

    let (session, page) = challenge(f.actions(f.session(&[]), user.clone(), None).await);
    assert!(matches!(
        page,
        Page::UpdatePassword {
            current: CurrentPassword::NotAsked,
            message: None,
            ..
        }
    ));
    let (session, page) = challenge(
        f.actions(
            session,
            user.clone(),
            Some(passwords(NEW_PASSWORD, "other")),
        )
        .await,
    );
    assert!(matches!(
        page,
        Page::UpdatePassword {
            message: Some(Message::PasswordMismatch),
            ..
        }
    ));
    let (session, page) = challenge(
        f.actions(session, user.clone(), Some(passwords("short", "short")))
            .await,
    );
    assert_eq!(
        page,
        Page::UpdatePassword {
            current: CurrentPassword::NotAsked,
            message: Some(Message::PasswordPolicy),
            violations: vec![PolicyViolation::TooShort { min: 12 }],
        }
    );
    let ActionsResult::Done { user, session } = f
        .actions(session, user, Some(passwords(NEW_PASSWORD, NEW_PASSWORD)))
        .await
    else {
        panic!("the action should complete");
    };
    assert!(user.required_actions.is_empty());
    assert!(session.required_actions.is_empty());

    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let credentials = tx
        .credentials()
        .list_for_user(f.realm.context(), user.id)
        .await
        .unwrap();
    let hashes: Vec<_> = credentials
        .iter()
        .filter_map(|credential| match &credential.data {
            CredentialData::Password(hash) => Some(hash),
            _ => None,
        })
        .collect();
    assert_eq!(hashes.len(), 1);
    assert!(HashVerifiers::built_in().verify(hashes[0], NEW_PASSWORD));
    assert!(!HashVerifiers::built_in().verify(hashes[0], PASSWORD));
}

#[tokio::test]
async fn configure_totp_stores_the_offered_secret_once_a_code_verifies() {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(false).await;
    let session = AuthenticationSession {
        required_actions: [alias(required_action::CONFIGURE_TOTP)].into(),
        ..f.session(&[])
    };
    let (session, page) = challenge(f.actions(session, user.clone(), None).await);
    let Page::ConfigureTotp {
        secret,
        provisioning_uri,
        ..
    } = page
    else {
        panic!("TOTP setup expected")
    };
    assert!(provisioning_uri.contains(secret.expose()));
    let (session, again) = challenge(f.actions(session, user.clone(), None).await);
    assert!(matches!(&again, Page::ConfigureTotp { secret: same, .. } if same == &secret));

    let code = hotp(
        &from_base32(secret.expose()).unwrap(),
        totp_step(
            kc_model::Timestamp::now(),
            std::time::Duration::from_secs(30),
        ),
        OtpDigits::Six,
        OtpAlgorithm::Sha1,
    )
    .unwrap();
    let ActionsResult::Done { session, .. } = f
        .actions(
            session,
            user.clone(),
            Some(Form::new([(field::OTP.to_owned(), code)])),
        )
        .await
    else {
        panic!("the action should complete");
    };
    assert!(session.required_actions.is_empty());
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let otp = tx
        .credentials()
        .list_for_user(f.realm.context(), user.id)
        .await
        .unwrap()
        .into_iter()
        .filter(|credential| matches!(credential.data, CredentialData::Otp(_)))
        .count();
    assert_eq!(otp, 1);
}

#[tokio::test]
async fn declining_the_terms_ends_the_login() {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(false).await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let terms = tx
        .required_actions()
        .get_by_alias(
            f.realm.context(),
            &alias(required_action::TERMS_AND_CONDITIONS),
        )
        .await
        .unwrap()
        .unwrap();
    tx.required_actions()
        .update(kc_model::RequiredAction {
            enabled: true,
            ..terms
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let session = AuthenticationSession {
        required_actions: [alias(required_action::TERMS_AND_CONDITIONS)].into(),
        ..f.session(&[])
    };
    let (session, page) = challenge(f.actions(session, user.clone(), None).await);
    assert_eq!(page, Page::Terms);
    let declined = f
        .actions(
            session.clone(),
            user.clone(),
            Some(Form::new([(field::TERMS.to_owned(), "decline".to_owned())])),
        )
        .await;
    assert!(matches!(declined, ActionsResult::Failed { .. }));
    let accepted = f
        .actions(
            session,
            user,
            Some(Form::new([(
                field::TERMS.to_owned(),
                field::TERMS_ACCEPT.to_owned(),
            )])),
        )
        .await;
    assert!(matches!(accepted, ActionsResult::Done { .. }));
}

#[tokio::test]
async fn clients_are_told_the_enabled_actions_that_change_credentials() {
    let f = Fixture::new(|realm| realm).await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let defined = tx.required_actions().list(f.realm.context()).await.unwrap();
    tx.rollback().await.unwrap();
    let disabled: Vec<RequiredAction> = defined
        .iter()
        .map(|action| RequiredAction {
            enabled: false,
            ..action.clone()
        })
        .collect();
    let actions = RequiredActions::built_in();
    let offered = |defined: &[RequiredAction], action| {
        actions
            .offering(defined, action)
            .map(|alias| alias.as_str().to_owned())
    };

    let sets_up = |kind| offered(&defined, CredentialAction::SetsUp(kind));
    assert_eq!(
        sets_up(CredentialKind::Otp).as_deref(),
        Some(required_action::CONFIGURE_TOTP)
    );
    assert_eq!(
        sets_up(CredentialKind::Passkey).as_deref(),
        Some(required_action::WEBAUTHN_REGISTER_PASSWORDLESS)
    );
    assert_eq!(
        sets_up(CredentialKind::WebAuthn).as_deref(),
        Some(required_action::WEBAUTHN_REGISTER)
    );
    assert_eq!(sets_up(CredentialKind::PasswordHistory), None);
    assert_eq!(
        offered(&defined, CredentialAction::Removes).as_deref(),
        Some(required_action::DELETE_CREDENTIAL)
    );
    assert_eq!(offered(&disabled, CredentialAction::Removes), None);
}

#[tokio::test]
async fn a_new_password_signs_the_user_out_elsewhere_when_asked() {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(false).await;
    let user = stored_user(
        &f,
        User {
            required_actions: [alias(required_action::UPDATE_PASSWORD)].into(),
            ..user
        },
    )
    .await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let mut elsewhere = Vec::new();
    for _ in 0..2 {
        elsewhere.push(tx.user_sessions().create(f.sso(&user)).await.unwrap().id);
    }
    tx.commit().await.unwrap();
    let answer = |password: &str, logout: bool| {
        Form::new(
            [
                (field::PASSWORD_NEW, password),
                (field::PASSWORD_CONFIRM, password),
            ]
            .into_iter()
            .chain(logout.then_some((field::LOGOUT_SESSIONS, field::CHECKED)))
            .map(|(name, value)| (name.to_owned(), value.to_owned())),
        )
    };

    for (password, logout, ended) in [
        (NEW_PASSWORD, false, Vec::new()),
        (THIRD_PASSWORD, true, elsewhere.clone()),
    ] {
        let (session, _) = challenge(f.actions(f.session(&[]), user.clone(), None).await);
        let run = f
            .actions_run(
                session,
                user.clone(),
                Some(answer(password, logout)),
                Timestamp::now(),
                &Standing::default(),
            )
            .await;
        assert!(matches!(run.result, ActionsResult::Done { .. }));
        assert_eq!(
            run.ending.into_iter().collect::<BTreeSet<_>>(),
            ended.iter().copied().collect::<BTreeSet<_>>(),
            "logout-sessions {logout}"
        );
    }
}

#[tokio::test]
async fn a_new_otp_signs_the_user_out_elsewhere_when_asked() {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(false).await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let elsewhere = tx.user_sessions().create(f.sso(&user)).await.unwrap().id;
    tx.commit().await.unwrap();
    let session = AuthenticationSession {
        required_actions: [alias(required_action::CONFIGURE_TOTP)].into(),
        ..f.session(&[])
    };
    let (session, page) = challenge(f.actions(session, user.clone(), None).await);
    let Page::ConfigureTotp { secret, .. } = page else {
        panic!("TOTP setup expected")
    };
    let code = hotp(
        &from_base32(secret.expose()).unwrap(),
        totp_step(Timestamp::now(), std::time::Duration::from_secs(30)),
        OtpDigits::Six,
        OtpAlgorithm::Sha1,
    )
    .unwrap();
    let answer = Form::new([
        (field::OTP.to_owned(), code),
        (field::LOGOUT_SESSIONS.to_owned(), field::CHECKED.to_owned()),
    ]);

    let run = f
        .actions_run(
            session,
            user,
            Some(answer),
            Timestamp::now(),
            &Standing::default(),
        )
        .await;

    assert!(matches!(run.result, ActionsResult::Done { .. }));
    assert_eq!(run.ending, [elsewhere]);
}
