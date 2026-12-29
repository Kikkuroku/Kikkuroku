use std::num::NonZeroU32;
use std::sync::Arc;

use crate::common::{Fixture, PASSWORD, credentials, login_message, otp_code};
use kc_authn::vocabulary::field;
use kc_authn::{FlowResult, Form, Message, Page};
use kc_crypto::{HashVerifier, HashVerifiers, PasswordHash, PasswordHashing};
use kc_model::realm::{BruteForcePolicy, BruteForceProtection, Lockout};
use kc_model::vocabulary::required_action;
use kc_model::{
    AuthenticationFlow, Credential, CredentialData, Prompt, Realm, SecretHash, SessionKind,
    TimeDelta, Timestamp, UserSession, UserSessionId,
};
use kc_storage::Store;

/// [`PASSWORD`] as the output of a `plain` hash.
const PLAIN_PASSWORD: &str = "Y29ycmVjdCBob3JzZSBiYXR0ZXJ5IHN0YXBsZQ";

#[tokio::test]
async fn password_users_log_in_after_a_retry() {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(false).await;

    let first = f.run(f.session(&[]), None, None).await;
    assert_eq!(login_message(&first), None);
    let wrong = f.run(first.session, Some(credentials("nope")), None).await;
    assert_eq!(login_message(&wrong), Some(Message::InvalidCredentials));
    let done = f
        .run(wrong.session, Some(credentials(PASSWORD)), None)
        .await;
    assert_eq!(done.result, FlowResult::Authenticated(user.clone()));
    assert_eq!(done.session.user_id, Some(user.id));
    assert!(done.session.required_actions.is_empty());
}

#[tokio::test]
async fn outdated_password_hashes_are_replaced_after_a_login() {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(false).await;
    let realm = f.realm.context();
    let password_credential = |credentials: Vec<Credential>| {
        credentials
            .into_iter()
            .find(|credential| matches!(credential.data, CredentialData::Password(_)))
            .unwrap()
    };
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let stored = password_credential(
        tx.credentials()
            .list_for_user(realm, user.id)
            .await
            .unwrap(),
    );
    let outdated = Credential {
        data: CredentialData::Password(OUTDATED.hash(PASSWORD).unwrap()),
        ..stored
    };
    let outdated = tx.credentials().update(outdated).await.unwrap();
    tx.commit().await.unwrap();

    let first = f.run(f.session(&[]), None, None).await;
    let done = f
        .run(first.session, Some(credentials(PASSWORD)), None)
        .await;
    assert_eq!(done.result, FlowResult::Authenticated(user.clone()));

    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let rehashed = password_credential(
        tx.credentials()
            .list_for_user(realm, user.id)
            .await
            .unwrap(),
    );
    let CredentialData::Password(hash) = &rehashed.data else {
        unreachable!("found by its kind")
    };
    assert!(!PasswordHashing::default().needs_rehash(hash));
    assert!(HashVerifiers::built_in().verify(hash, PASSWORD));
    assert_eq!(rehashed.version, outdated.version + 1);

    let again = f.run(f.session(&[]), None, None).await;
    f.run(again.session, Some(credentials(PASSWORD)), None)
        .await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let current = password_credential(
        tx.credentials()
            .list_for_user(realm, user.id)
            .await
            .unwrap(),
    );
    assert_eq!(current.version, rehashed.version);
}

/// Hashes whose output is the password itself, as a stand-in for another system's algorithm.
struct Plain;

impl HashVerifier for Plain {
    fn handles(&self, algorithm: &str) -> bool {
        algorithm == "plain"
    }

    fn accepts(&self, hash: &PasswordHash) -> bool {
        hash.hash.is_some()
    }

    fn verify(&self, hash: &PasswordHash, password: &str) -> bool {
        hash.hash
            .is_some_and(|output| output.as_bytes() == password.as_bytes())
    }
}

#[tokio::test]
async fn further_verifiers_check_imported_hashes_until_logins_replace_them() {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(false).await;
    let realm = f.realm.context();
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let stored = tx
        .credentials()
        .list_for_user(realm, user.id)
        .await
        .unwrap()
        .into_iter()
        .find(|credential| matches!(credential.data, CredentialData::Password(_)))
        .unwrap();
    let imported = SecretHash::from_phc(format!("$plain$c29tZXNhbHQ${PLAIN_PASSWORD}")).unwrap();
    tx.credentials()
        .update(Credential {
            data: CredentialData::Password(imported),
            ..stored
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let first = f.run(f.session(&[]), None, None).await;
    let refused = f
        .run(first.session, Some(credentials(PASSWORD)), None)
        .await;
    assert_eq!(login_message(&refused), Some(Message::InvalidCredentials));

    let f = Fixture {
        verifiers: HashVerifiers::built_in().with(Arc::new(Plain)),
        ..f
    };
    let first = f.run(f.session(&[]), None, None).await;
    let done = f
        .run(first.session, Some(credentials(PASSWORD)), None)
        .await;
    assert_eq!(done.result, FlowResult::Authenticated(user.clone()));
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let rehashed = tx
        .credentials()
        .list_for_user(realm, user.id)
        .await
        .unwrap()
        .into_iter()
        .find_map(|credential| match credential.data {
            CredentialData::Password(hash) => Some(hash),
            _ => None,
        })
        .unwrap();
    assert!(!PasswordHashing::default().needs_rehash(&rehashed));
}

#[tokio::test]
async fn expired_passwords_must_be_changed_after_the_login() {
    let f = Fixture::new(|realm| Realm {
        credentials: kc_model::realm::CredentialPolicies {
            password: kc_model::realm::PasswordPolicy {
                expire_after: Some(std::time::Duration::from_secs(86_400)),
                ..realm.credentials.password.clone()
            },
            ..realm.credentials
        },
        ..realm
    })
    .await;
    let user = f.user(false).await;
    let realm = f.realm.context();
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let password = tx
        .credentials()
        .list_for_user(realm, user.id)
        .await
        .unwrap()
        .into_iter()
        .find(|credential| matches!(credential.data, CredentialData::Password(_)))
        .unwrap();
    tx.credentials()
        .update(Credential {
            created_at: Timestamp::now() - TimeDelta::days(2),
            ..password
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let first = f.run(f.session(&[]), None, None).await;
    f.run(first.session, Some(credentials(PASSWORD)), None)
        .await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let stored = tx.users().get(realm, user.id).await.unwrap().unwrap();
    assert!(
        stored
            .required_actions
            .iter()
            .any(|action| action.as_str() == required_action::UPDATE_PASSWORD)
    );
}

/// Parameters of an older deployment.
const OUTDATED: PasswordHashing = PasswordHashing {
    memory_kib: 64,
    iterations: 1,
    parallelism: 1,
};

#[tokio::test]
async fn otp_users_need_a_second_factor() {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(true).await;
    let login = f.run(f.session(&[]), None, None).await;
    let otp = f
        .run(login.session, Some(credentials(PASSWORD)), None)
        .await;
    assert!(
        matches!(
            otp.result,
            FlowResult::Challenge(Page::Otp { message: None, .. })
        ),
        "{:?}",
        otp.result
    );
    let wrong = f
        .run(
            otp.session,
            Some(Form::new([(field::OTP.to_owned(), "000000".to_owned())])),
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
    assert_eq!(done.result, FlowResult::Authenticated(user));
}

#[tokio::test]
async fn sso_sessions_skip_the_forms_unless_login_is_prompted() {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(false).await;
    let now = Timestamp::now();
    let sso = UserSession::new(
        UserSessionId::generate(),
        f.realm.context(),
        user.id,
        SessionKind::Online,
        now,
        now + TimeDelta::minutes(30),
    );
    let reused = f.run(f.session(&[]), None, Some(sso.clone())).await;
    assert_eq!(reused.result, FlowResult::Authenticated(user));
    let prompted = f.run(f.session(&[Prompt::Login]), None, Some(sso)).await;
    assert_eq!(login_message(&prompted), None);
}

#[tokio::test]
async fn brute_force_locks_out_even_correct_passwords() {
    let f = Fixture::new(|realm| Realm {
        brute_force: BruteForceProtection::Enabled(BruteForcePolicy {
            lockout: Lockout::Temporary,
            failure_factor: NonZeroU32::new(2).unwrap(),
            ..BruteForcePolicy::default()
        }),
        ..realm
    })
    .await;
    f.user(false).await;
    let first = f.run(f.session(&[]), None, None).await;
    let once = f.run(first.session, Some(credentials("nope")), None).await;
    let twice = f.run(once.session, Some(credentials("nope")), None).await;
    let locked = f
        .run(twice.session, Some(credentials(PASSWORD)), None)
        .await;
    assert_eq!(login_message(&locked), Some(Message::InvalidCredentials));
}

#[tokio::test]
async fn required_steps_users_are_not_set_up_for_become_required_actions() {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(false).await;
    let flow = AuthenticationFlow {
        steps: f.flow.steps.iter().cloned().map(require_otp).collect(),
        ..f.flow.clone()
    };
    let f = Fixture { flow, ..f };
    let login = f.run(f.session(&[]), None, None).await;
    let done = f
        .run(login.session, Some(credentials(PASSWORD)), None)
        .await;
    assert_eq!(done.result, FlowResult::Authenticated(user));
    assert!(
        done.session
            .required_actions
            .iter()
            .any(|action| action == required_action::CONFIGURE_TOTP)
    );
}

/// The browser flow with the second factor sub-flow replaced by a required OTP step.
fn require_otp(step: kc_model::FlowStep) -> kc_model::FlowStep {
    use kc_model::vocabulary::authenticator;
    use kc_model::{FlowStep, FlowStepId, Requirement, StepAction};
    match step.action {
        StepAction::SubFlow(sub_flow) => {
            let steps = sub_flow
                .steps
                .into_iter()
                .map(|inner| match &inner.action {
                    StepAction::SubFlow(_) => FlowStep::authenticator(
                        FlowStepId::generate(),
                        Requirement::Required,
                        authenticator::OTP_FORM.parse().unwrap(),
                    ),
                    StepAction::Authenticator { .. } => inner,
                })
                .collect();
            FlowStep {
                action: StepAction::SubFlow(kc_model::SubFlow { steps, ..sub_flow }),
                ..step
            }
        }
        StepAction::Authenticator { .. } => step,
    }
}
