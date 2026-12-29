use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use kc_authn::level::Standing;
use kc_authn::vocabulary::field;
use kc_authn::{
    ActionsResult, ActionsRun, AuthResult, FlowContext, FlowEngine, FlowResult, Form, LoginRequest,
    Message, Page, RequiredActions, Run, builtin,
};
use kc_core::user_profile::{AsyncValidator, CustomViolation, ValidatorRegistry};
use kc_core::{default_keys, provision_tenant, requested_scopes};
use kc_crypto::otp::{hotp, totp_step};
use kc_crypto::{HashVerifiers, PasswordHashing, from_base32};
use kc_federation::Federations;
use kc_model::realm::{AttributeDefinition, OtpAlgorithm, OtpDigits, UserProfileConfig};
use kc_model::vocabulary::attribute;
use kc_model::{
    AuthenticationFlow, AuthenticationSession, AuthenticationSessionId, AuthorizationRequest,
    Client, ClientId, Credential, CredentialData, CredentialId, FlowStep, FlowStepId,
    OtpCredential, OtpMode, Prompt, ProviderId, Quotas, Realm, RealmContext, RealmId, Requirement,
    Secret, SecretHash, SessionKind, StepAction, StringMap, SubFlow, Tenant, TenantId, TimeDelta,
    Timestamp, User, UserId, UserSession, UserSessionId,
};
use kc_storage::Store;
use kc_storage_memory::MemoryStore;
use url::Url;

pub(crate) const PASSWORD: &str = "correct horse battery staple";
pub(crate) const OTP_SECRET: &str = "JBSWY3DPEHPK3PXP";
pub(crate) const OTP_PERIOD: Duration = Duration::from_secs(30);
pub(crate) const BROWSER_BINDING: &str = "$test$browser";
pub(crate) const ISSUER: &str = "https://idp.example/realms/main";
/// The origin WebAuthn ceremonies run on.
pub(crate) const ORIGIN: &str = "https://idp.example";
pub(crate) const EMAIL: &str = "jane@example.com";
pub(crate) const FIRST_NAME: &str = "Jane";
pub(crate) const LAST_NAME: &str = "Doe";

/// `realm` with a user profile that lets users go without an e-mail address.
pub(crate) fn optional_email(realm: Realm) -> Realm {
    let attributes = realm
        .user_profile
        .attributes
        .iter()
        .cloned()
        .map(|definition| {
            if definition.name.as_str() == attribute::EMAIL {
                AttributeDefinition {
                    required: None,
                    ..definition
                }
            } else {
                definition
            }
        })
        .collect();
    Realm {
        user_profile: UserProfileConfig {
            attributes,
            ..realm.user_profile.clone()
        },
        ..realm
    }
}

/// `user` with the attributes the default user profile requires, where it has none.
pub(crate) fn complete_profile(user: User) -> User {
    let named = User {
        first_name: user
            .first_name
            .clone()
            .or_else(|| Some(FIRST_NAME.to_owned())),
        last_name: user
            .last_name
            .clone()
            .or_else(|| Some(LAST_NAME.to_owned())),
        ..user
    };
    match named.email {
        Some(_) => named,
        None => named.with_email(EMAIL.parse().unwrap(), true),
    }
}

#[derive(Clone)]
pub(crate) struct Fixture {
    pub(crate) store: MemoryStore,
    pub(crate) tenant: Tenant,
    pub(crate) realm: Realm,
    pub(crate) client: Client,
    pub(crate) flow: AuthenticationFlow,
    pub(crate) engine: FlowEngine,
    /// The required actions the fixture runs.
    pub(crate) actions: RequiredActions,
    /// The browser's TLS client certificate.
    pub(crate) certificate: Option<kc_crypto::x509::Certificate>,
    pub(crate) federations: Federations,
    pub(crate) verifiers: HashVerifiers,
    pub(crate) quotas: Quotas,
    pub(crate) validators: ValidatorRegistry,
}

impl Fixture {
    pub(crate) async fn new(change: impl FnOnce(Realm) -> Realm) -> Self {
        let store = MemoryStore::new();
        let now = Timestamp::now();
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
            actions: RequiredActions::built_in(),
            certificate: None,
            federations: Federations::default(),
            verifiers: HashVerifiers::built_in(),
            quotas: Quotas::default(),
            validators: ValidatorRegistry::new(),
        }
    }

    /// Stores `user` as it is now.
    pub(crate) async fn save(&self, user: User) -> User {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let user = tx.users().update(user).await.unwrap();
        tx.commit().await.unwrap();
        user
    }

    pub(crate) async fn user(&self, otp: bool) -> User {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let realm = self.realm.context();
        let now = Timestamp::now();
        let user = tx
            .users()
            .create(complete_profile(User::new(
                UserId::generate(),
                realm,
                "jane".parse().unwrap(),
                now,
            )))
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

    pub(crate) fn session(&self, prompt: &[Prompt]) -> AuthenticationSession {
        let now = Timestamp::now();
        AuthenticationSession {
            request: AuthorizationRequest {
                prompt: prompt.iter().copied().collect(),
                ..AuthorizationRequest::openid_connect(
                    Url::parse("https://app.example/cb").unwrap(),
                )
            },
            ..AuthenticationSession::new(
                AuthenticationSessionId::generate(),
                self.realm.context(),
                SecretHash::from_phc(BROWSER_BINDING).unwrap(),
                self.client.id,
                AuthorizationRequest::openid_connect(Url::parse("https://app.example/cb").unwrap()),
                now,
                now + TimeDelta::minutes(30),
            )
        }
    }

    /// The fixture whose flows check profiles with `validators`.
    pub(crate) fn with_validators(self, validators: ValidatorRegistry) -> Self {
        Self { validators, ..self }
    }

    /// The fixture running `steps` instead of the realm's browser flow.
    pub(crate) fn with_flow(self, steps: Vec<FlowStep>) -> Self {
        Self {
            flow: AuthenticationFlow { steps, ..self.flow },
            ..self
        }
    }

    pub(crate) async fn run(
        &self,
        session: AuthenticationSession,
        answer: Option<Form>,
        sso: Option<UserSession>,
    ) -> Run {
        Box::pin(self.try_run(session, answer, sso)).await.unwrap()
    }

    /// Runs the flow; the transaction is committed only when the run succeeds.
    pub(crate) async fn try_run(
        &self,
        session: AuthenticationSession,
        answer: Option<Form>,
        sso: Option<UserSession>,
    ) -> AuthResult<Run> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let realm = tx
            .realms()
            .get(self.realm.context())
            .await
            .unwrap()
            .unwrap();
        let request = LoginRequest {
            compensations: kc_authn::Compensations::default(),
            now: Timestamp::now(),
            ip_address: None,
            sso,
            issuer: Url::parse(ISSUER).unwrap(),
            client_certificate: self.certificate.clone(),
        };
        let scopes = requested_scopes(
            tx.as_ref(),
            realm.context(),
            &self.client,
            session.request.scope(),
        )
        .await
        .unwrap();
        let ctx = FlowContext {
            tx: tx.as_ref(),
            realm: &realm,
            client: &self.client,
            request: &request,
            scopes: &scopes,
            validators: &self.validators,
            federation: &self.federations,
            verifiers: &self.verifiers,
            breaches: &kc_core::NoBreachSource,
            quotas: self.quotas,
        };
        let run = self.engine.run(ctx, &self.flow, session, answer).await?;
        tx.commit().await?;
        Ok(run)
    }

    /// A live single sign-on session of `user`.
    pub(crate) fn sso(&self, user: &User) -> UserSession {
        let now = Timestamp::now();
        UserSession::new(
            UserSessionId::generate(),
            self.realm.context(),
            user.id,
            SessionKind::Online,
            now,
            now + TimeDelta::minutes(30),
        )
    }

    /// Signs `jane` in through the flow's username and password form.
    pub(crate) async fn sign_in(&self, session: AuthenticationSession) -> Run {
        self.try_sign_in(session).await.unwrap()
    }

    /// Like [`Fixture::sign_in`], for flows that may fail to run.
    pub(crate) async fn try_sign_in(&self, session: AuthenticationSession) -> AuthResult<Run> {
        let login = self.try_run(session, None, None).await?;
        self.try_run(login.session, Some(credentials(PASSWORD)), None)
            .await
    }
}

impl Fixture {
    pub(crate) async fn actions(
        &self,
        session: AuthenticationSession,
        user: User,
        answer: Option<Form>,
    ) -> ActionsResult {
        self.actions_at(session, user, answer, Timestamp::now())
            .await
    }

    /// Runs the pending required actions as of `now`.
    pub(crate) async fn actions_at(
        &self,
        session: AuthenticationSession,
        user: User,
        answer: Option<Form>,
        now: Timestamp,
    ) -> ActionsResult {
        self.actions_run(session, user, answer, now, &Standing::default())
            .await
            .result
    }

    /// Runs the pending required actions as of `now` for a login that proved `standing`.
    pub(crate) async fn actions_run(
        &self,
        session: AuthenticationSession,
        user: User,
        answer: Option<Form>,
        now: Timestamp,
        standing: &Standing,
    ) -> ActionsRun {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let realm = tx
            .realms()
            .get(self.realm.context())
            .await
            .unwrap()
            .unwrap();
        let request = LoginRequest {
            compensations: kc_authn::Compensations::default(),
            now,
            ip_address: None,
            sso: None,
            issuer: Url::parse(ISSUER).unwrap(),
            client_certificate: None,
        };
        let scopes = requested_scopes(
            tx.as_ref(),
            realm.context(),
            &self.client,
            session.request.scope(),
        )
        .await
        .unwrap();
        let ctx = FlowContext {
            tx: tx.as_ref(),
            realm: &realm,
            client: &self.client,
            request: &request,
            scopes: &scopes,
            validators: &self.validators,
            federation: &self.federations,
            verifiers: &self.verifiers,
            breaches: &kc_core::NoBreachSource,
            quotas: self.quotas,
        };
        let result = self
            .actions
            .run(ctx, standing, session, user, answer)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        result
    }
}

pub(crate) fn provider(id: &str) -> ProviderId {
    ProviderId::parse(id).unwrap()
}

pub(crate) fn step(id: &str, requirement: Requirement) -> FlowStep {
    FlowStep::authenticator(FlowStepId::generate(), requirement, provider(id))
}

pub(crate) fn configured(id: &str, requirement: Requirement, config: &[(&str, &str)]) -> FlowStep {
    let config: StringMap = config
        .iter()
        .map(|&(key, value)| (key.to_owned(), value.to_owned()))
        .collect();
    FlowStep::new(
        FlowStepId::generate(),
        requirement,
        StepAction::Authenticator {
            provider: provider(id),
            config: Some(config),
        },
    )
}

pub(crate) fn sub_flow(name: &str, requirement: Requirement, steps: Vec<FlowStep>) -> FlowStep {
    FlowStep::sub_flow(
        FlowStepId::generate(),
        requirement,
        SubFlow::new(name, steps),
    )
}

pub(crate) fn credentials(password: &str) -> Form {
    Form::new([
        (field::USERNAME.to_owned(), "jane".to_owned()),
        (field::PASSWORD.to_owned(), password.to_owned()),
    ])
}

pub(crate) fn otp_code(now: Timestamp) -> Form {
    let secret = from_base32(OTP_SECRET).unwrap();
    let code = hotp(
        &secret,
        totp_step(now, OTP_PERIOD),
        OtpDigits::Six,
        OtpAlgorithm::Sha1,
    )
    .unwrap();
    Form::new([(field::OTP.to_owned(), code)])
}

pub(crate) fn login_message(run: &Run) -> Option<Message> {
    match &run.result {
        FlowResult::Challenge(Page::Login { message, .. }) => *message,
        other => panic!("login page expected, got {other:?}"),
    }
}

/// Names the awaited test validator.
pub(crate) const REMOTE: &str = "remote";
/// What the awaited test validator refuses.
pub(crate) const BAD: &str = "bad";
/// The message the awaited test validator refuses with.
pub(crate) const BAD_VALUE: &str = "badValue";

/// Refuses values containing [`BAD`] after yielding: an awaited validator, as components are.
pub(crate) struct Remote;

#[async_trait]
impl AsyncValidator for Remote {
    async fn check(
        &self,
        _: RealmContext,
        _: &StringMap,
        value: &str,
    ) -> Result<(), CustomViolation> {
        tokio::task::yield_now().await;
        if value.contains(BAD) {
            Err(CustomViolation::new(BAD_VALUE))
        } else {
            Ok(())
        }
    }
}

/// The validators with [`Remote`] as [`REMOTE`].
pub(crate) fn remote() -> ValidatorRegistry {
    ValidatorRegistry::new().with_awaited(REMOTE.parse().unwrap(), Arc::new(Remote))
}

/// `realm` whose attribute `name` is also validated by [`REMOTE`].
pub(crate) fn checked_remotely(realm: Realm, name: &str) -> Realm {
    let custom = kc_model::realm::Validation::Custom {
        validator: REMOTE.parse().unwrap(),
        config: StringMap::new(),
    };
    Realm {
        user_profile: UserProfileConfig {
            attributes: realm
                .user_profile
                .attributes
                .iter()
                .cloned()
                .map(|definition| {
                    if definition.name.as_str() == name {
                        AttributeDefinition {
                            validations: definition
                                .validations
                                .iter()
                                .cloned()
                                .chain([custom.clone()])
                                .collect(),
                            ..definition
                        }
                    } else {
                        definition
                    }
                })
                .collect(),
            ..realm.user_profile.clone()
        },
        ..realm
    }
}

/// Whether `errors` refuse `attribute` with [`BAD_VALUE`].
pub(crate) fn refused_remotely(errors: &[kc_authn::FormError], attribute: &str) -> bool {
    errors.iter().any(|error| {
        matches!(
            error,
            kc_authn::FormError::Attribute(error)
                if error.attribute() == attribute
                    && error.kind()
                        == &kc_core::user_profile::FieldErrorKind::Custom(CustomViolation::new(BAD_VALUE))
        )
    })
}
