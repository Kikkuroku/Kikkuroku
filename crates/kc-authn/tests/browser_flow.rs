use std::num::NonZeroU32;
use std::time::Duration;

use chrono::{TimeDelta, Utc};
use kc_authn::vocabulary::field;
use kc_authn::{
    FlowContext, FlowEngine, FlowResult, Form, LoginRequest, Message, Page, Run, builtin,
};
use kc_core::{default_keys, provision_tenant};
use kc_crypto::otp::{hotp, totp_step};
use kc_crypto::{PasswordHashing, from_base32};
use kc_model::realm::{BruteForcePolicy, BruteForceProtection, Lockout, OtpAlgorithm, OtpDigits};
use kc_model::vocabulary::required_action;
use kc_model::{
    AuthenticationFlow, AuthenticationSession, AuthenticationSessionId, AuthorizationRequest,
    Client, ClientId, Credential, CredentialData, CredentialId, OtpCredential, OtpMode, Prompt,
    Realm, RealmId, Secret, SecretHash, SessionKind, Tenant, TenantId, Timestamp, User, UserId,
    UserSession, UserSessionId,
};
use kc_storage::Store;
use kc_storage_memory::MemoryStore;
use url::Url;

const PASSWORD: &str = "correct horse battery staple";
const OTP_SECRET: &str = "JBSWY3DPEHPK3PXP";
const OTP_PERIOD: Duration = Duration::from_secs(30);
const BROWSER_BINDING: &str = "$test$browser";

struct Fixture {
    store: MemoryStore,
    tenant: Tenant,
    realm: Realm,
    client: Client,
    flow: AuthenticationFlow,
    engine: FlowEngine,
}

impl Fixture {
    async fn new(change: impl FnOnce(Realm) -> Realm) -> Self {
        let store = MemoryStore::new();
        let now = Utc::now();
        let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), now);
        let realm_id = RealmId::generate();
        let keys = default_keys(tenant.context().realm(realm_id), now)
            .await
            .unwrap();
        let (tenant, realm) =
            provision_tenant(&store, tenant, realm_id, "main".parse().unwrap(), keys)
                .await
                .unwrap();
        let tx = store.begin(tenant.context()).await.unwrap();
        let realm = tx.realms().update(change(realm)).await.unwrap();
        let client = tx
            .clients()
            .create(Client::new(
                ClientId::generate(),
                realm.context(),
                "app".parse().unwrap(),
            ))
            .await
            .unwrap();
        let flow = tx
            .authentication_flows()
            .get(realm.context(), realm.flows.browser.unwrap())
            .await
            .unwrap()
            .unwrap();
        tx.commit().await.unwrap();
        Self {
            store,
            tenant,
            realm,
            client,
            flow,
            engine: FlowEngine::new(builtin::built_in()),
        }
    }

    async fn user(&self, otp: bool) -> User {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let realm = self.realm.context();
        let now = Utc::now();
        let user = tx
            .users()
            .create(User::new(
                UserId::generate(),
                realm,
                "jane".parse().unwrap(),
                now,
            ))
            .await
            .unwrap();
        let hash = PasswordHashing::default().hash(PASSWORD).unwrap();
        let password = CredentialData::Password(hash);
        let second_factor = otp.then(|| {
            CredentialData::Otp(OtpCredential {
                secret: Secret::new(OTP_SECRET),
                algorithm: OtpAlgorithm::Sha1,
                digits: OtpDigits::Six,
                mode: OtpMode::Totp {
                    period: OTP_PERIOD,
                    last_used_step: None,
                },
            })
        });
        for data in [Some(password), second_factor].into_iter().flatten() {
            tx.credentials()
                .create(Credential::new(
                    CredentialId::generate(),
                    realm,
                    user.id,
                    data,
                    now,
                ))
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();
        user
    }

    fn session(&self, prompt: &[Prompt]) -> AuthenticationSession {
        let now = Utc::now();
        AuthenticationSession {
            request: AuthorizationRequest {
                prompt: prompt.iter().copied().collect(),
                ..AuthorizationRequest::new(Url::parse("https://app.example/cb").unwrap())
            },
            ..AuthenticationSession::new(
                AuthenticationSessionId::generate(),
                self.realm.context(),
                SecretHash::from_phc(BROWSER_BINDING).unwrap(),
                self.client.id,
                AuthorizationRequest::new(Url::parse("https://app.example/cb").unwrap()),
                now,
                now + TimeDelta::minutes(30),
            )
        }
    }

    async fn run(
        &self,
        session: AuthenticationSession,
        answer: Option<Form>,
        sso: Option<UserSession>,
    ) -> Run {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let realm = tx
            .realms()
            .get(self.realm.context())
            .await
            .unwrap()
            .unwrap();
        let request = LoginRequest {
            now: Utc::now(),
            ip_address: None,
            sso,
        };
        let ctx = FlowContext {
            tx: tx.as_ref(),
            realm: &realm,
            client: &self.client,
            request: &request,
        };
        let run = self
            .engine
            .run(ctx, &self.flow, session, answer)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        run
    }
}

fn credentials(password: &str) -> Form {
    Form::new([
        (field::USERNAME.to_owned(), "jane".to_owned()),
        (field::PASSWORD.to_owned(), password.to_owned()),
    ])
}

fn otp_code(now: Timestamp) -> Form {
    let secret = from_base32(OTP_SECRET).unwrap();
    let code = hotp(
        &secret,
        totp_step(now, OTP_PERIOD),
        OtpDigits::Six,
        OtpAlgorithm::Sha1,
    );
    Form::new([(field::OTP.to_owned(), code)])
}

fn login_message(run: &Run) -> Option<Message> {
    match &run.result {
        FlowResult::Challenge(Page::Login { message, .. }) => *message,
        other => panic!("login page expected, got {other:?}"),
    }
}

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
async fn otp_users_need_a_second_factor() {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(true).await;
    let login = f.run(f.session(&[]), None, None).await;
    let otp = f
        .run(login.session, Some(credentials(PASSWORD)), None)
        .await;
    assert_eq!(
        otp.result,
        FlowResult::Challenge(Page::Otp { message: None })
    );
    let wrong = f
        .run(
            otp.session,
            Some(Form::new([(field::OTP.to_owned(), "000000".to_owned())])),
            None,
        )
        .await;
    assert_eq!(
        wrong.result,
        FlowResult::Challenge(Page::Otp {
            message: Some(Message::InvalidOtp)
        })
    );
    let done = f.run(wrong.session, Some(otp_code(Utc::now())), None).await;
    assert_eq!(done.result, FlowResult::Authenticated(user));
}

#[tokio::test]
async fn sso_sessions_skip_the_forms_unless_login_is_prompted() {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(false).await;
    let now = Utc::now();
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
