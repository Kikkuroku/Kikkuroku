use crate::common::{Fixture, ORIGIN, PASSWORD, credentials, step};
use chrono::Utc;
use kc_authn::vocabulary::{TRANSPORTS_SEPARATOR, field};
use kc_authn::{ActionsResult, FlowResult, Form, Message, Page, Run};
use kc_crypto::base64url;
use kc_crypto::webauthn::testkit::SoftwareAuthenticator;
use kc_crypto::webauthn::{AssertionResponse, AttestationResponse, RequestOptions, user_handle};
use kc_model::Requirement::Required;
use kc_model::realm::{CredentialPolicies, SignCountRegression, WebAuthnPolicy};
use kc_model::vocabulary::{authenticator as auth, required_action};
use kc_model::{
    Alias, AuthenticationSession, BackupState, CredentialData, CredentialKind, Realm, User, UserId,
    Username, WebAuthnCredential,
};
use kc_storage::Store;
use serde_json::Value;

const LABEL: &str = "Office key";
const ALLOW_CREDENTIALS: &str = "allowCredentials";
const ID: &str = "id";
const MAX: &str = "max";

fn attestation_form(response: &AttestationResponse) -> Form {
    let transports = response
        .transports
        .iter()
        .map(|transport| serde_json::to_value(transport).unwrap())
        .filter_map(|value| value.as_str().map(str::to_owned))
        .collect::<Vec<_>>()
        .join(&TRANSPORTS_SEPARATOR.to_string());
    Form::new([
        (
            field::CLIENT_DATA_JSON.to_owned(),
            base64url(&response.client_data_json),
        ),
        (
            field::ATTESTATION_OBJECT.to_owned(),
            base64url(&response.attestation_object),
        ),
        (field::TRANSPORTS.to_owned(), transports),
        (field::AUTHENTICATOR_LABEL.to_owned(), LABEL.to_owned()),
    ])
}

fn assertion_form(response: &AssertionResponse) -> Form {
    Form::new(
        [
            (field::CREDENTIAL_ID, &response.credential_id),
            (field::CLIENT_DATA_JSON, &response.client_data_json),
            (field::AUTHENTICATOR_DATA, &response.authenticator_data),
            (field::SIGNATURE, &response.signature),
        ]
        .into_iter()
        .chain(
            response
                .user_handle
                .as_ref()
                .map(|handle| (field::USER_HANDLE, handle)),
        )
        .map(|(name, bytes)| (name.to_owned(), base64url(bytes))),
    )
}

fn browser_error() -> Form {
    Form::new([(
        field::WEBAUTHN_ERROR.to_owned(),
        "NotAllowedError".to_owned(),
    )])
}

fn challenge(result: ActionsResult) -> (AuthenticationSession, Page) {
    match result {
        ActionsResult::Challenge { session, page, .. } => (session, page),
        other => panic!("a page was expected, got {other:?}"),
    }
}

fn pending(action: &str, session: AuthenticationSession) -> AuthenticationSession {
    AuthenticationSession {
        required_actions: [Alias::parse(action).unwrap()].into(),
        ..session
    }
}

async fn webauthn_credentials(
    f: &Fixture,
    user: &User,
) -> Vec<(Option<String>, WebAuthnCredential)> {
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    tx.credentials()
        .list_for_user(f.realm.context(), user.id)
        .await
        .unwrap()
        .into_iter()
        .filter_map(|credential| match credential.data {
            CredentialData::WebAuthn(webauthn) => Some((credential.label, webauthn)),
            _ => None,
        })
        .collect()
}

/// Registers `authenticator` for `user` through the required action `action`.
async fn register(f: &Fixture, user: &User, action: &str, authenticator: &SoftwareAuthenticator) {
    let (session, page) = challenge(
        f.actions(pending(action, f.session(&[])), user.clone(), None)
            .await,
    );
    let options = match page {
        Page::RegisterSecurityKey { options, .. } | Page::RegisterPasskey { options, .. } => {
            options
        }
        other => panic!("a registration page was expected, got {other:?}"),
    };
    let form = attestation_form(&authenticator.register(&options, ORIGIN));
    assert!(matches!(
        f.actions(session, user.clone(), Some(form)).await,
        ActionsResult::Done { .. }
    ));
}

fn security_key_options(run: &Run) -> &RequestOptions {
    match &run.result {
        FlowResult::Challenge(Page::SecurityKey { options, .. }) => options,
        other => panic!("the security key page was expected, got {other:?}"),
    }
}

fn passkey_options(run: &Run) -> &RequestOptions {
    match &run.result {
        FlowResult::Challenge(
            Page::Passkey { options, .. }
            | Page::Login {
                passkey: Some(options),
                ..
            },
        ) => options,
        other => panic!("a passkey page was expected, got {other:?}"),
    }
}

fn message(run: &Run) -> Option<Message> {
    match &run.result {
        FlowResult::Challenge(
            Page::SecurityKey { message, .. }
            | Page::Passkey { message, .. }
            | Page::Login { message, .. },
        ) => *message,
        other => panic!("a WebAuthn page was expected, got {other:?}"),
    }
}

/// A realm whose flow asks for the password and then for a security key.
async fn second_factor(
    change: impl FnOnce(Realm) -> Realm,
) -> (Fixture, User, SoftwareAuthenticator) {
    let f = Fixture::new(change).await.with_flow(vec![
        step(auth::USERNAME_PASSWORD_FORM, Required),
        step(auth::WEBAUTHN, Required),
    ]);
    let user = f.user(false).await;
    let authenticator = SoftwareAuthenticator::new();
    register(
        &f,
        &user,
        required_action::WEBAUTHN_REGISTER,
        &authenticator,
    )
    .await;
    (f, user, authenticator)
}

#[tokio::test]
async fn security_keys_register_and_then_sign_in_as_second_factor() {
    let (f, user, authenticator) = second_factor(|realm| realm).await;
    let stored = webauthn_credentials(&f, &user).await;
    assert_eq!(stored.len(), 1);
    let (label, credential) = &stored[0];
    assert_eq!(label.as_deref(), Some(LABEL));
    assert!(!credential.passkey);
    assert_eq!(
        credential.credential_id,
        base64url(authenticator.credential_id())
    );

    let asked = f.sign_in(f.session(&[])).await;
    let options = security_key_options(&asked);
    let allowed = &serde_json::to_value(options).unwrap()[ALLOW_CREDENTIALS];
    assert_eq!(
        allowed[0][ID],
        Value::String(credential.credential_id.clone())
    );
    let response = authenticator
        .clone()
        .with_sign_count(5)
        .assert(options, ORIGIN, None);
    let done = f
        .run(asked.session, Some(assertion_form(&response)), None)
        .await;
    assert_eq!(done.result, FlowResult::Authenticated(user.clone()));
    assert!(
        done.session
            .progress
            .verified
            .contains(&CredentialKind::WebAuthn)
    );
    assert_eq!(webauthn_credentials(&f, &user).await[0].1.sign_count, 5);
}

#[tokio::test]
async fn foreign_origins_browser_errors_and_cloned_keys_are_refused() {
    let (f, _, authenticator) = second_factor(|realm| realm).await;
    let asked = f.sign_in(f.session(&[])).await;
    let phished = authenticator.assert(
        security_key_options(&asked),
        "https://idp.example.evil",
        None,
    );
    let refused = f
        .run(asked.session, Some(assertion_form(&phished)), None)
        .await;
    assert_eq!(message(&refused), Some(Message::InvalidWebAuthn));
    let cancelled = f.run(refused.session, Some(browser_error()), None).await;
    assert_eq!(message(&cancelled), Some(Message::WebAuthnUnavailable));

    let counted = authenticator.clone().with_sign_count(9);
    let first = counted.assert(security_key_options(&cancelled), ORIGIN, None);
    let done = f
        .run(cancelled.session, Some(assertion_form(&first)), None)
        .await;
    assert!(matches!(done.result, FlowResult::Authenticated(_)));
    let again = f.sign_in(f.session(&[])).await;
    let cloned = counted.assert(security_key_options(&again), ORIGIN, None);
    let rejected = f
        .run(again.session, Some(assertion_form(&cloned)), None)
        .await;
    assert_eq!(message(&rejected), Some(Message::InvalidWebAuthn));
}

#[tokio::test]
async fn a_realm_can_accept_regressed_signature_counters() {
    let (f, _, authenticator) = second_factor(|realm| Realm {
        credentials: CredentialPolicies {
            webauthn: WebAuthnPolicy {
                sign_count_regression: SignCountRegression::Accept,
                ..WebAuthnPolicy::default()
            },
            ..realm.credentials
        },
        ..realm
    })
    .await;
    let counted = authenticator.with_sign_count(3);
    for _ in 0..2 {
        let asked = f.sign_in(f.session(&[])).await;
        let response = counted.assert(security_key_options(&asked), ORIGIN, None);
        let done = f
            .run(asked.session, Some(assertion_form(&response)), None)
            .await;
        assert!(matches!(done.result, FlowResult::Authenticated(_)));
    }
}

#[tokio::test]
async fn passkeys_identify_the_user_by_their_handle() {
    let f = Fixture::new(|realm| realm)
        .await
        .with_flow(vec![step(auth::WEBAUTHN_PASSWORDLESS, Required)]);
    let user = f.user(false).await;
    let authenticator = SoftwareAuthenticator::new().with_backup(BackupState::BackedUp);
    register(
        &f,
        &user,
        required_action::WEBAUTHN_REGISTER_PASSWORDLESS,
        &authenticator,
    )
    .await;
    let stored = webauthn_credentials(&f, &user).await;
    assert!(stored[0].1.passkey);
    assert_eq!(stored[0].1.backup, BackupState::BackedUp);

    let asked = f.run(f.session(&[]), None, None).await;
    let options = passkey_options(&asked);
    assert_eq!(
        serde_json::to_value(options).unwrap()[ALLOW_CREDENTIALS],
        Value::Null
    );
    let anonymous = authenticator.assert(options, ORIGIN, None);
    let refused = f
        .run(asked.session, Some(assertion_form(&anonymous)), None)
        .await;
    assert_eq!(message(&refused), Some(Message::InvalidWebAuthn));
    let stranger = f
        .run(
            refused.session.clone(),
            Some(assertion_form(&authenticator.assert(
                passkey_options(&refused),
                ORIGIN,
                Some(&user_handle(kc_model::UserId::generate())),
            ))),
            None,
        )
        .await;
    assert_eq!(message(&stranger), Some(Message::InvalidWebAuthn));
    let response = authenticator.assert(
        passkey_options(&stranger),
        ORIGIN,
        Some(&user_handle(user.id)),
    );
    let done = f
        .run(stranger.session, Some(assertion_form(&response)), None)
        .await;
    assert_eq!(done.result, FlowResult::Authenticated(user));
    assert!(
        done.session
            .progress
            .verified
            .contains(&CredentialKind::Passkey)
    );
}

#[tokio::test]
async fn the_login_form_offers_passkeys_that_skip_the_second_factor() {
    let f = Fixture::new(|realm| Realm {
        credentials: CredentialPolicies {
            passkeys_enabled: true,
            ..realm.credentials
        },
        ..realm
    })
    .await;
    let user = f.user(true).await;
    let authenticator = SoftwareAuthenticator::new();
    register(
        &f,
        &user,
        required_action::WEBAUTHN_REGISTER_PASSWORDLESS,
        &authenticator,
    )
    .await;

    let login = f.run(f.session(&[]), None, None).await;
    let response =
        authenticator.assert(passkey_options(&login), ORIGIN, Some(&user_handle(user.id)));
    let done = f
        .run(login.session, Some(assertion_form(&response)), None)
        .await;
    assert_eq!(done.result, FlowResult::Authenticated(user.clone()));

    let login = f.run(f.session(&[]), None, None).await;
    let password = f
        .run(login.session, Some(credentials(PASSWORD)), None)
        .await;
    assert!(
        matches!(
            password.result,
            FlowResult::Challenge(Page::Otp { message: None, .. })
        ),
        "{:?}",
        password.result
    );
}

#[tokio::test]
async fn passkey_pages_after_a_username_look_the_same_for_every_name() {
    let f = Fixture::new(|realm| realm).await.with_flow(vec![
        step(auth::USERNAME_FORM, Required),
        step(auth::WEBAUTHN_PASSWORDLESS, Required),
    ]);
    let user = f.user(false).await;
    let authenticator = SoftwareAuthenticator::new();
    register(
        &f,
        &user,
        required_action::WEBAUTHN_REGISTER_PASSWORDLESS,
        &authenticator,
    )
    .await;
    let named = async |name: &str| {
        let start = f.run(f.session(&[]), None, None).await;
        let form = Form::new([(field::USERNAME.to_owned(), name.to_owned())]);
        f.run(start.session, Some(form), None).await
    };
    let known = named("jane").await;
    let unknown = named("nobody").await;
    let members = |run: &Run| {
        serde_json::to_value(passkey_options(run))
            .unwrap()
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(members(&known), members(&unknown));
    assert!(!members(&known).contains(&ALLOW_CREDENTIALS.to_owned()));

    let handle = user_handle(user.id);
    let response = authenticator.assert(passkey_options(&unknown), ORIGIN, Some(&handle));
    let refused = f
        .run(unknown.session, Some(assertion_form(&response)), None)
        .await;
    assert_eq!(message(&refused), Some(Message::InvalidWebAuthn));
    let response = authenticator.assert(passkey_options(&known), ORIGIN, Some(&handle));
    let done = f
        .run(known.session, Some(assertion_form(&response)), None)
        .await;
    assert_eq!(done.result, FlowResult::Authenticated(user));
}

#[tokio::test]
async fn registration_rejects_duplicates_and_reports_browser_errors() {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(false).await;
    let authenticator = SoftwareAuthenticator::new();
    register(
        &f,
        &user,
        required_action::WEBAUTHN_REGISTER,
        &authenticator,
    )
    .await;

    let (session, page) = challenge(
        f.actions(
            pending(required_action::WEBAUTHN_REGISTER, f.session(&[])),
            user.clone(),
            None,
        )
        .await,
    );
    let (session, failed) = challenge(
        f.actions(session, user.clone(), Some(browser_error()))
            .await,
    );
    assert!(matches!(
        failed,
        Page::RegisterSecurityKey {
            message: Some(Message::WebAuthnUnavailable),
            ..
        }
    ));
    let Page::RegisterSecurityKey { options, .. } = page else {
        panic!("the registration page was expected");
    };
    let stale = attestation_form(&authenticator.register(&options, ORIGIN));
    let (session, rejected) = challenge(f.actions(session, user.clone(), Some(stale)).await);
    assert!(matches!(
        rejected,
        Page::RegisterSecurityKey {
            message: Some(Message::WebAuthnRegistrationFailed),
            ..
        }
    ));
    let Page::RegisterSecurityKey { options, .. } = rejected else {
        unreachable!()
    };
    let again = attestation_form(&authenticator.register(&options, ORIGIN));
    let (_, duplicate) = challenge(f.actions(session, user.clone(), Some(again)).await);
    assert!(matches!(
        duplicate,
        Page::RegisterSecurityKey {
            message: Some(Message::WebAuthnAlreadyRegistered),
            ..
        }
    ));
    assert_eq!(webauthn_credentials(&f, &user).await.len(), 1);
}

#[tokio::test]
async fn a_key_another_user_registered_is_refused() {
    let f = Fixture::new(|realm| realm).await;
    let jane = f.user(false).await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let max = tx
        .users()
        .create(User::new(
            UserId::generate(),
            f.realm.context(),
            Username::parse(MAX).unwrap(),
            Utc::now(),
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let authenticator = SoftwareAuthenticator::new();
    register(
        &f,
        &jane,
        required_action::WEBAUTHN_REGISTER,
        &authenticator,
    )
    .await;

    let (session, page) = challenge(
        f.actions(
            pending(required_action::WEBAUTHN_REGISTER, f.session(&[])),
            max.clone(),
            None,
        )
        .await,
    );
    let Page::RegisterSecurityKey { options, .. } = page else {
        panic!("the registration page was expected");
    };
    let form = attestation_form(&authenticator.register(&options, ORIGIN));
    let (_, refused) = challenge(f.actions(session, max.clone(), Some(form)).await);

    assert!(matches!(
        refused,
        Page::RegisterSecurityKey {
            message: Some(Message::WebAuthnAlreadyRegistered),
            ..
        }
    ));
    assert_eq!(webauthn_credentials(&f, &max).await.len(), 0);
    assert_eq!(webauthn_credentials(&f, &jane).await.len(), 1);
}
