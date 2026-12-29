mod stored_tokens;
mod token_retrieval;

use crate::common::complete_profile;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use kc_authn::vocabulary::field;
use kc_authn::{Duplicate, Form, FormError, Message, Page};
use kc_broker::testkit::{FakeClientCheck, FakeIdp};
use kc_broker::vocabulary::first_login::field as broker_field;
use kc_broker::{
    Broker, Connectors, OidcConnector, endpoint_url, with_first_login_steps, with_link_action,
};
use kc_core::{default_keys, provision_tenant};
use kc_crypto::otp::{hotp, totp_step};
use kc_crypto::{KeyRing, PasswordHashing, from_base32, s256_challenge};
use kc_login::vocabulary::link;
use kc_login::{
    BackchannelLogout, Browser, BrowserIdentity, Login, LoginService, Logout, LogoutOutcome,
    MailKind, Navigation, Outcome,
};
use kc_model::realm::{OtpAlgorithm, OtpDigits, SmtpEncryption, SmtpSettings};
use kc_model::vocabulary::{action_status, attribute, authenticator};
use kc_model::{
    Alias, AuthenticationFlow, AuthenticationFlowId, AuthenticationSessionId, BrokerSession,
    Client, ClientId, Credential, CredentialData, CredentialId, FlowKind, FlowStep, FlowStepId,
    GrantType, IdentityProvider, IdentityProviderId, IdentityProviderMapper,
    IdentityProviderMapperId, IdpHardcodedSessionNote, IdpMapping, OidcProviderConfig,
    OidcSettings, OtpCredential, OtpMode, ProviderClientAuthentication, ProviderId, ProviderLogout,
    Quotas, Realm, RealmId, Requirement, Secret, SubFlow, Tenant, TenantId, TimeDelta, Timestamp,
    TokenParameters, User, UserId,
};
use kc_oidc::authorize::AuthorizationResponse;
use kc_oidc::endpoint::EndpointContext;
use kc_oidc::vocabulary::{param, pkce, response_type};
use kc_oidc::{Issuer, KeySource, MapperRegistry, Params, StoredKeys};
use kc_storage::Store;
use kc_storage_memory::MemoryStore;
use serde_json::{Value, json};
use url::Url;

const ISSUER: &str = "https://auth.example/realms/main";
const UPSTREAM: &str = "https://upstream.example";
const ALIAS: &str = "corp";
const CLIENT_ID: &str = "main-realm";
const CLIENT_SECRET: &str = "upstream-secret";
const REDIRECT_URI: &str = "https://app.example/cb";
const PASSWORD: &str = "correct horse battery staple";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const JANE: &str = "jane";
const JANE_EMAIL: &str = "jane@corp.example";
const GIVEN_NAME: &str = "Jane";
const FAMILY_NAME: &str = "Doe";
const OTHER_USERNAME: &str = "jane-corp";
const OTHER_EMAIL: &str = "jane.doe@corp.example";
const SMTP_HOST: &str = "smtp.example";
const SMTP_PORT: u16 = 587;
const SENDER: &str = "noreply@auth.example";
const POST_LOGIN_FLOW: &str = "after-corp";
const SECOND_FACTOR: &str = "second factor";
const OTP_SECRET: &str = "JBSWY3DPEHPK3PXP";
const OTP_PERIOD: Duration = Duration::from_secs(30);

fn otp_code() -> Form {
    let code = hotp(
        &from_base32(OTP_SECRET).unwrap(),
        totp_step(Timestamp::now(), OTP_PERIOD),
        OtpDigits::Six,
        OtpAlgorithm::Sha1,
    )
    .unwrap();
    Form::new([(field::OTP.to_owned(), code)])
}

/// The claims of a user with a complete profile at the provider.
fn complete(subject: &str, username: &str, email: &str) -> Value {
    json!({
        "sub": subject,
        "preferred_username": username,
        "email": email,
        "email_verified": true,
        "given_name": GIVEN_NAME,
        "family_name": FAMILY_NAME,
    })
}

fn sending_mail(realm: Realm) -> Realm {
    Realm {
        email: Some(SmtpSettings {
            host: SMTP_HOST.to_owned(),
            port: SMTP_PORT,
            encryption: SmtpEncryption::StartTls,
            auth: None,
            from: SENDER.parse().unwrap(),
            from_display_name: None,
            reply_to: None,
            envelope_from: None,
        }),
        ..realm
    }
}

struct Fixture {
    store: MemoryStore,
    tenant: Tenant,
    realm: Realm,
    idp: FakeIdp,
    service: LoginService,
}

#[derive(Default, Clone)]
struct Jar {
    binding: Option<Secret>,
    identity: Option<String>,
}

impl Jar {
    fn absorb(self, login: &Login) -> Self {
        Self {
            binding: login.cookies.binding.clone().or(self.binding),
            identity: login
                .cookies
                .identity
                .as_ref()
                .map(|identity| identity.value.clone())
                .or(self.identity),
        }
    }
}

fn upstream_user(claims: Value) -> FakeIdp {
    FakeIdp::new(
        UPSTREAM,
        CLIENT_ID,
        FakeClientCheck::Secret(Secret::new(CLIENT_SECRET)),
    )
    .with_user(claims)
}

impl Fixture {
    async fn new(idp: FakeIdp) -> Self {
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
        let client = realm.defaults.client_scopes.iter().fold(
            Client::new(
                ClientId::generate(),
                realm.context(),
                "spa".parse().unwrap(),
            )
            .with_oidc(OidcSettings {
                grant_types: [GrantType::AuthorizationCode].into(),
                redirect_uris: BTreeSet::from([Url::parse(REDIRECT_URI).unwrap()]),
                ..OidcSettings::default()
            }),
            |client, (id, binding)| client.with_scope(*id, *binding),
        );
        tx.clients().create(client).await.unwrap();
        tx.identity_providers()
            .create(IdentityProvider::new(
                IdentityProviderId::generate(),
                realm.context(),
                ALIAS.parse().unwrap(),
                OidcProviderConfig::new(
                    UPSTREAM,
                    CLIENT_ID.parse().unwrap(),
                    ProviderClientAuthentication::ClientSecretPost {
                        secret: Secret::new(CLIENT_SECRET),
                    },
                )
                .into(),
            ))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let broker = Broker::new(Connectors::new(Arc::new(OidcConnector::new(
            Arc::new(idp.http()),
            Arc::new(idp.jwks()),
        ))));
        Self {
            store,
            tenant,
            realm,
            idp,
            service: LoginService::new(
                kc_authn::FlowEngine::new(with_first_login_steps(kc_authn::builtin::built_in())),
                with_link_action(kc_authn::RequiredActions::built_in()),
            )
            .with_broker(broker),
        }
    }

    /// The fixture with its realm changed by `change`.
    async fn with_realm(self, change: impl FnOnce(Realm) -> Realm) -> Self {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let realm = tx
            .realms()
            .update(change(self.realm.clone()))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        Self { realm, ..self }
    }

    /// The fixture whose provider has a post broker login flow asking for an OTP code from
    /// users who have one.
    async fn with_post_login_otp(self) -> Self {
        let step = |requirement, provider: &str| {
            FlowStep::authenticator(
                FlowStepId::generate(),
                requirement,
                ProviderId::parse(provider).unwrap(),
            )
        };
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let flow = tx
            .authentication_flows()
            .create(
                AuthenticationFlow::new(
                    AuthenticationFlowId::generate(),
                    self.realm.context(),
                    Alias::parse(POST_LOGIN_FLOW).unwrap(),
                    FlowKind::User,
                )
                .with_steps([FlowStep::sub_flow(
                    FlowStepId::generate(),
                    Requirement::Conditional,
                    SubFlow::new(
                        SECOND_FACTOR,
                        [
                            step(
                                Requirement::Required,
                                authenticator::CONDITIONAL_USER_CONFIGURED,
                            ),
                            step(Requirement::Required, authenticator::OTP_FORM),
                        ],
                    ),
                )]),
            )
            .await
            .unwrap();
        let provider = tx
            .identity_providers()
            .get_by_alias(self.realm.context(), &ALIAS.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        tx.identity_providers()
            .update(IdentityProvider {
                post_broker_login_flow: Some(flow.id),
                ..provider
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
        self
    }

    async fn add_otp(&self, user: UserId) {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        tx.credentials()
            .create(Credential::new(
                CredentialId::generate(),
                self.realm.context(),
                user,
                CredentialData::Otp(OtpCredential {
                    secret: Secret::new(OTP_SECRET),
                    algorithm: OtpAlgorithm::Sha1,
                    digits: OtpDigits::Six,
                    mode: OtpMode::Totp {
                        period: OTP_PERIOD,
                        last_used_step: None,
                    },
                }),
                Timestamp::now(),
            ))
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    /// The fixture whose provider gets `parameters` in token requests.
    async fn with_token_parameters(self, parameters: &[(&str, &str)]) -> Self {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let provider = tx
            .identity_providers()
            .get_by_alias(self.realm.context(), &ALIAS.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        let config = OidcProviderConfig {
            token_parameters: TokenParameters::parse(
                parameters
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                    .collect(),
            )
            .unwrap(),
            ..provider.config.oidc().unwrap().clone()
        };
        tx.identity_providers()
            .update(IdentityProvider {
                config: config.into(),
                ..provider
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
        self
    }

    /// The fixture whose provider logs browsers out too.
    async fn logging_out_at_the_provider(self) -> Self {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let provider = tx
            .identity_providers()
            .get_by_alias(self.realm.context(), &ALIAS.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        let config = OidcProviderConfig {
            logout: ProviderLogout::Browser,
            ..provider.config.oidc().unwrap().clone()
        };
        tx.identity_providers()
            .update(IdentityProvider {
                config: config.into(),
                ..provider
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
        self
    }

    /// The browser's logout, confirmed.
    async fn log_out(&self, jar: &Jar) -> Logout {
        let registry = MapperRegistry::default();
        let asked = self
            .with_browser(jar, async |browser| {
                self.service
                    .log_out(browser, &registry, &Params::default())
                    .await
                    .unwrap()
            })
            .await;
        let LogoutOutcome::Confirm { confirmation } = asked.outcome else {
            panic!("a confirmation expected, got {:?}", asked.outcome)
        };
        self.with_browser(jar, async |browser| {
            self.service
                .confirm_log_out(browser, &registry, &confirmation)
                .await
                .unwrap()
        })
        .await
    }

    async fn backchannel_logout(&self, token: &str) -> BackchannelLogout {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let keys = self.keys().await;
        let registry = MapperRegistry::default();
        let ctx = EndpointContext {
            tx: tx.as_ref(),
            realm: &self.realm,
            issuer: Issuer {
                url: ISSUER,
                keys: &keys,
                now: Timestamp::now(),
            },
            registry: &registry,
        };
        let outcome = self
            .service
            .backchannel_logout(&ctx, &ALIAS.parse().unwrap(), token)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        outcome
    }

    async fn answer(&self, jar: &Jar, session: AuthenticationSessionId, form: Form) -> Login {
        self.with_browser(jar, async |browser| {
            crate::common::post_current(&self.service, browser, session, form).await
        })
        .await
    }

    async fn open(&self, jar: &Jar, link: &Url) -> Login {
        let key = link
            .query_pairs()
            .find(|(name, _)| name == link::KEY)
            .map(|(_, value)| value.into_owned())
            .unwrap();
        self.with_browser(jar, async |browser| {
            Box::pin(self.service.open_link(browser, &key, false))
                .await
                .unwrap()
        })
        .await
    }

    async fn local_user(&self, username: &str, email: &str) -> User {
        self.local_user_with(username, email, false).await
    }

    async fn local_user_with(&self, username: &str, email: &str, verified: bool) -> User {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let now = Timestamp::now();
        let user = tx
            .users()
            .create(complete_profile(
                User::new(
                    UserId::generate(),
                    self.realm.context(),
                    username.parse().unwrap(),
                    now,
                )
                .with_email(email.parse().unwrap(), verified),
            ))
            .await
            .unwrap();
        tx.credentials()
            .create(Credential::new(
                CredentialId::generate(),
                self.realm.context(),
                user.id,
                CredentialData::Password(PasswordHashing::default().hash(PASSWORD).unwrap()),
                now,
            ))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        user
    }

    async fn keys(&self) -> Arc<KeyRing> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let keys = StoredKeys
            .key_ring(tx.as_ref(), self.realm.context())
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        keys
    }

    async fn with_browser<T>(&self, jar: &Jar, run: impl AsyncFnOnce(Browser<'_>) -> T) -> T {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let keys = self.keys().await;
        let result = run(Browser {
            tx: tx.as_ref(),
            realm: &self.realm,
            issuer: Issuer {
                url: ISSUER,
                keys: &keys,
                now: Timestamp::now(),
            },
            ip_address: None,
            user_agent: None,
            binding: jar.binding.as_ref(),
            identity: jar.identity.as_deref(),
            restart: None,
            locale: None,
            client_certificate: None,
            quotas: &Quotas::default(),
            navigation: Navigation::default(),
            compensations: &kc_authn::Compensations::default(),
        })
        .await;
        tx.commit().await.unwrap();
        result
    }

    /// An authorization request naming the provider with `kc_idp_hint`.
    async fn authorize(&self, jar: &Jar) -> Login {
        self.authorize_with(jar, &[(param::IDP_HINT, ALIAS)]).await
    }

    /// An authorization request of the test client with `extra` parameters.
    async fn authorize_with(&self, jar: &Jar, extra: &[(&str, &str)]) -> Login {
        let challenge = s256_challenge(VERIFIER);
        let params = Params::parse(
            [
                (param::CLIENT_ID, "spa"),
                (param::RESPONSE_TYPE, response_type::CODE),
                (param::REDIRECT_URI, REDIRECT_URI),
                (param::SCOPE, "openid"),
                (param::CODE_CHALLENGE, &challenge),
                (param::CODE_CHALLENGE_METHOD, pkce::S256),
            ]
            .into_iter()
            .chain(extra.iter().copied())
            .map(|(name, value)| (name.to_owned(), value.to_owned())),
        )
        .unwrap();
        self.with_browser(jar, async |browser| {
            Box::pin(self.service.authorize(browser, &params))
                .await
                .unwrap()
        })
        .await
    }

    async fn callback(&self, jar: &Jar, answer: &Url) -> Login {
        let params = Params::parse(answer.query_pairs().into_owned()).unwrap();
        let alias: Alias = ALIAS.parse().unwrap();
        self.with_browser(jar, async |browser| {
            Box::pin(self.service.broker_endpoint(browser, &alias, &params))
                .await
                .unwrap()
        })
        .await
    }

    /// Starts a login and signs `subject` in at the provider: the browser's cookies and the
    /// provider's answer.
    async fn at_provider(&self, subject: &str) -> (Jar, Url) {
        let started = self.authorize(&Jar::default()).await;
        let Outcome::Redirect(location) = &started.outcome else {
            panic!(
                "a redirect to the provider expected, got {:?}",
                started.outcome
            )
        };
        assert!(location.as_str().starts_with(UPSTREAM));
        let answer = self.idp.sign_in(location, subject).await;
        (Jar::default().absorb(&started), answer)
    }

    async fn sessions_of(&self, user: UserId) -> Vec<Option<BrokerSession>> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let sessions = tx
            .user_sessions()
            .list_for_user(self.realm.context(), user, Timestamp::now())
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        sessions.into_iter().map(|session| session.broker).collect()
    }

    async fn authenticated_at_of(&self, user: UserId) -> Vec<i64> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let sessions = tx
            .user_sessions()
            .list_for_user(self.realm.context(), user, Timestamp::now())
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        sessions
            .into_iter()
            .map(|session| session.authenticated_at.unix_seconds())
            .collect()
    }

    async fn linked_user(&self, subject: &str) -> Option<UserId> {
        let tx = self.store.begin(self.tenant.context()).await.unwrap();
        let link = tx
            .federated_identities()
            .get_by_subject(self.realm.context(), &ALIAS.parse().unwrap(), subject)
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        link.map(|link| link.user_id)
    }
}

fn code(login: &Login) -> Option<String> {
    match &login.outcome {
        Outcome::Respond(AuthorizationResponse::Redirect(url)) => url
            .query_pairs()
            .find(|(name, _)| name == param::CODE)
            .map(|(_, value)| value.into_owned()),
        _ => None,
    }
}

#[tokio::test]
async fn a_new_user_signs_in_through_the_provider() {
    let f = Fixture::new(upstream_user(json!({
        "sub": "u-1",
        "preferred_username": "max",
        "email": "max@corp.example",
        "email_verified": true,
        "name": "Max Mustermann",
    })))
    .await;
    let (jar, answer) = f.at_provider("u-1").await;
    let done = f.callback(&jar, &answer).await;
    assert!(
        code(&done).is_some(),
        "a code expected, got {:?}",
        done.outcome
    );
    assert!(done.cookies.identity.is_some());
    let user = f.linked_user("u-1").await.unwrap();
    assert_eq!(
        f.sessions_of(user).await,
        [Some(BrokerSession {
            identity_provider: ALIAS.parse().unwrap(),
            session_id: Some("sid-u-1".to_owned()),
            subject: "u-1".to_owned(),
        })]
    );
}

const NOTE: &str = "tenant";
const NOTE_VALUE: &str = "acme";
const NOTE_MAPPER: &str = "tenant note";

#[tokio::test]
async fn session_note_mappers_annotate_the_user_session() {
    let f = Fixture::new(upstream_user(complete("u-9", JANE, JANE_EMAIL))).await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    tx.identity_provider_mappers()
        .create(IdentityProviderMapper::new(
            IdentityProviderMapperId::generate(),
            f.realm.context(),
            ALIAS.parse().unwrap(),
            NOTE_MAPPER.parse().unwrap(),
            IdpMapping::HardcodedSessionNote(IdpHardcodedSessionNote {
                note: NOTE.to_owned(),
                value: NOTE_VALUE.to_owned(),
            }),
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let (jar, answer) = f.at_provider("u-9").await;
    let done = f.callback(&jar, &answer).await;

    assert!(code(&done).is_some(), "{:?}", done.outcome);
    let user = f.linked_user("u-9").await.unwrap();
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let sessions = tx
        .user_sessions()
        .list_for_user(f.realm.context(), user, Timestamp::now())
        .await
        .unwrap();
    assert_eq!(
        sessions[0].notes.get(NOTE).map(String::as_str),
        Some(NOTE_VALUE)
    );
}

#[tokio::test]
async fn existing_accounts_confirm_the_link_with_their_password() {
    let f = Fixture::new(upstream_user(complete("u-2", JANE, JANE_EMAIL))).await;
    let jane = f.local_user(JANE, JANE_EMAIL).await;
    let (jar, answer) = f.at_provider("u-2").await;
    let asked = f.callback(&jar, &answer).await;
    let Outcome::Page {
        page: Page::ConfirmLink {
            provider,
            duplicate,
        },
        session,
        ..
    } = &asked.outcome
    else {
        panic!("the confirm-link page expected, got {:?}", asked.outcome)
    };
    assert_eq!(provider, ALIAS);
    assert_eq!(
        duplicate,
        &Duplicate {
            attribute: attribute::EMAIL,
            value: JANE_EMAIL.to_owned(),
        }
    );
    let confirm = f
        .answer(
            &jar,
            *session,
            Form::new([(
                broker_field::SUBMIT_ACTION.to_owned(),
                broker_field::LINK_ACCOUNT.to_owned(),
            )]),
        )
        .await;
    let Outcome::Page {
        page: Page::Password { username, .. },
        session,
        ..
    } = &confirm.outcome
    else {
        panic!("the password page expected, got {:?}", confirm.outcome)
    };
    assert_eq!(username, JANE);
    assert_eq!(f.linked_user("u-2").await, None);

    let wrong = f
        .answer(
            &jar,
            *session,
            Form::new([(field::PASSWORD.to_owned(), "nope".to_owned())]),
        )
        .await;
    assert!(matches!(
        wrong.outcome,
        Outcome::Page {
            page: Page::Password {
                message: Some(Message::InvalidCredentials),
                ..
            },
            ..
        }
    ));
    let done = f
        .answer(
            &jar,
            *session,
            Form::new([(field::PASSWORD.to_owned(), PASSWORD.to_owned())]),
        )
        .await;
    assert!(
        code(&done).is_some(),
        "a code expected, got {:?}",
        done.outcome
    );
    assert_eq!(f.linked_user("u-2").await, Some(jane.id));
    assert!(f.sessions_of(jane.id).await[0].is_some());
}

#[tokio::test]
async fn accounts_with_an_unverified_address_are_not_linked_by_email() {
    let f = Fixture::new(upstream_user(complete("u-5", JANE, JANE_EMAIL)))
        .await
        .with_realm(sending_mail)
        .await;
    f.local_user(JANE, JANE_EMAIL).await;
    let (jar, answer) = f.at_provider("u-5").await;
    let asked = f.callback(&jar, &answer).await;
    let Outcome::Page { session, .. } = &asked.outcome else {
        panic!("the confirm-link page expected, got {:?}", asked.outcome)
    };
    let link = Form::new([(
        broker_field::SUBMIT_ACTION.to_owned(),
        broker_field::LINK_ACCOUNT.to_owned(),
    )]);
    let next = f.answer(&jar, *session, link).await;
    assert!(
        matches!(
            &next.outcome,
            Outcome::Page {
                page: Page::Password { .. },
                ..
            }
        ),
        "only the password proves such an account, got {:?}",
        next.outcome
    );
    assert_eq!(f.linked_user("u-5").await, None);
}

#[tokio::test]
async fn existing_accounts_confirm_the_link_by_email() {
    let f = Fixture::new(upstream_user(complete("u-5", JANE, JANE_EMAIL)))
        .await
        .with_realm(sending_mail)
        .await;
    let jane = f.local_user_with(JANE, JANE_EMAIL, true).await;
    let (jar, answer) = f.at_provider("u-5").await;
    let asked = f.callback(&jar, &answer).await;
    let Outcome::Page { session, .. } = &asked.outcome else {
        panic!("the confirm-link page expected, got {:?}", asked.outcome)
    };
    let sent = f
        .answer(
            &jar,
            *session,
            Form::new([(
                broker_field::SUBMIT_ACTION.to_owned(),
                broker_field::LINK_ACCOUNT.to_owned(),
            )]),
        )
        .await;
    assert!(
        matches!(
            &sent.outcome,
            Outcome::Page {
                page: Page::LinkEmailSent { provider, address },
                ..
            } if provider == ALIAS && address.as_str() == JANE_EMAIL
        ),
        "the e-mail page expected, got {:?}",
        sent.outcome
    );
    let [mail] = sent.mails.as_slice() else {
        panic!("one e-mail expected, got {:?}", sent.mails)
    };
    assert_eq!(
        mail.kind,
        MailKind::LinkAccount {
            provider: ALIAS.to_owned()
        }
    );
    assert_eq!(f.linked_user("u-5").await, None);

    let done = f.open(&jar, &mail.link).await;
    assert!(
        code(&done).is_some(),
        "a code expected, got {:?}",
        done.outcome
    );
    assert_eq!(f.linked_user("u-5").await, Some(jane.id));
}

#[tokio::test]
async fn incomplete_profiles_are_reviewed_before_the_account_is_created() {
    let f = Fixture::new(upstream_user(json!({ "sub": "u-6", "email": JANE_EMAIL }))).await;
    let (jar, answer) = f.at_provider("u-6").await;
    let asked = f.callback(&jar, &answer).await;
    let Outcome::Page {
        page: Page::ReviewProfile { attributes, .. },
        session,
        ..
    } = &asked.outcome
    else {
        panic!("the profile page expected, got {:?}", asked.outcome)
    };
    let email = attributes
        .iter()
        .find(|found| found.name == attribute::EMAIL)
        .and_then(|found| found.value.as_deref());
    assert_eq!(email, Some(JANE_EMAIL));

    let profile = |given: Option<&str>| {
        Form::new(
            [
                (attribute::USERNAME, Some(JANE)),
                (attribute::EMAIL, Some(JANE_EMAIL)),
                (attribute::FIRST_NAME, given),
                (attribute::LAST_NAME, Some(FAMILY_NAME)),
            ]
            .into_iter()
            .filter_map(|(name, value)| value.map(|value| (name.to_owned(), value.to_owned()))),
        )
    };
    let incomplete = f.answer(&jar, *session, profile(None)).await;
    let Outcome::Page {
        page: Page::ReviewProfile { errors, .. },
        ..
    } = &incomplete.outcome
    else {
        panic!("the profile page expected, got {:?}", incomplete.outcome)
    };
    assert_eq!(
        errors.iter().map(FormError::field).collect::<Vec<_>>(),
        [attribute::FIRST_NAME]
    );
    let done = f.answer(&jar, *session, profile(Some(GIVEN_NAME))).await;
    assert!(
        code(&done).is_some(),
        "a code expected, got {:?}",
        done.outcome
    );
    let user = f.linked_user("u-6").await.unwrap();
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let created = tx
        .users()
        .get(f.realm.context(), user)
        .await
        .unwrap()
        .unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(created.username.as_str(), JANE);
    assert_eq!(created.first_name.as_deref(), Some(GIVEN_NAME));
}

#[tokio::test]
async fn reviewing_the_profile_again_leads_to_a_separate_account() {
    let f = Fixture::new(upstream_user(complete("u-7", JANE, JANE_EMAIL))).await;
    let jane = f.local_user(JANE, JANE_EMAIL).await;
    let (jar, answer) = f.at_provider("u-7").await;
    let asked = f.callback(&jar, &answer).await;
    let Outcome::Page { session, .. } = &asked.outcome else {
        panic!("the confirm-link page expected, got {:?}", asked.outcome)
    };
    let review = f
        .answer(
            &jar,
            *session,
            Form::new([(
                broker_field::SUBMIT_ACTION.to_owned(),
                broker_field::REVIEW_PROFILE.to_owned(),
            )]),
        )
        .await;
    let Outcome::Page {
        page: Page::ReviewProfile { .. },
        session,
        ..
    } = &review.outcome
    else {
        panic!("the profile page expected, got {:?}", review.outcome)
    };
    let done = f
        .answer(
            &jar,
            *session,
            Form::new(
                [
                    (attribute::USERNAME, OTHER_USERNAME),
                    (attribute::EMAIL, OTHER_EMAIL),
                    (attribute::FIRST_NAME, GIVEN_NAME),
                    (attribute::LAST_NAME, FAMILY_NAME),
                ]
                .map(|(name, value)| (name.to_owned(), value.to_owned())),
            ),
        )
        .await;
    assert!(
        code(&done).is_some(),
        "a code expected, got {:?}",
        done.outcome
    );
    let linked = f.linked_user("u-7").await.unwrap();
    assert_ne!(linked, jane.id);
}

#[tokio::test]
async fn answers_from_other_browsers_or_refusals_do_not_sign_in() {
    let f = Fixture::new(upstream_user(complete("u-3", JANE, JANE_EMAIL))).await;
    let (jar, answer) = f.at_provider("u-3").await;
    let elsewhere = f.callback(&Jar::default(), &answer).await;
    assert_eq!(elsewhere.outcome, Outcome::Error(Message::SessionExpired));

    let (jar_denied, _) = f.at_provider("u-3").await;
    let (_, mine) = f.at_provider("u-3").await;
    let replayed = f.callback(&jar_denied, &mine).await;
    assert_eq!(replayed.outcome, Outcome::Error(Message::SessionExpired));

    let done = f.callback(&jar, &answer).await;
    assert!(code(&done).is_some());
    let replay = f.callback(&jar, &answer).await;
    assert_eq!(replay.outcome, Outcome::Error(Message::SessionExpired));
}

#[tokio::test]
async fn provider_errors_show_a_page() {
    let f = Fixture::new(upstream_user(json!({ "sub": "u-4" }))).await;
    let (jar, answer) = f.at_provider("u-4").await;
    let state = answer
        .query_pairs()
        .find(|(name, _)| name == param::STATE)
        .map(|(_, value)| value.into_owned())
        .unwrap();
    let endpoint = endpoint_url(ISSUER, &ALIAS.parse().unwrap()).unwrap();
    let denied = Url::parse_with_params(
        endpoint.as_str(),
        [(param::ERROR, "access_denied"), (param::STATE, &state)],
    )
    .unwrap();
    let shown = f.callback(&jar, &denied).await;
    assert_eq!(
        shown.outcome,
        Outcome::Error(Message::IdentityProviderFailed)
    );
}

#[tokio::test]
async fn post_broker_login_flows_check_users_the_provider_signed_in() {
    let f = Fixture::new(upstream_user(complete("u-8", JANE, JANE_EMAIL)))
        .await
        .with_post_login_otp()
        .await;
    let (jar, answer) = f.at_provider("u-8").await;
    let first = f.callback(&jar, &answer).await;
    assert!(
        code(&first).is_some(),
        "users without a code generator pass, got {:?}",
        first.outcome
    );
    let user = f.linked_user("u-8").await.unwrap();
    f.add_otp(user).await;

    let (jar, answer) = f.at_provider("u-8").await;
    let asked = f.callback(&jar, &answer).await;
    let Outcome::Page {
        page: Page::Otp { .. },
        session,
        ..
    } = &asked.outcome
    else {
        panic!("the OTP page expected, got {:?}", asked.outcome)
    };
    let done = f.answer(&jar, *session, otp_code()).await;
    assert!(
        code(&done).is_some(),
        "a code expected, got {:?}",
        done.outcome
    );
    assert!(f.sessions_of(user).await.iter().all(Option::is_some));
}

#[tokio::test]
async fn logging_out_of_the_realm_logs_out_at_the_provider_too() {
    let f = Fixture::new(upstream_user(complete("u-9", JANE, JANE_EMAIL)))
        .await
        .logging_out_at_the_provider()
        .await;
    let (jar, answer) = f.at_provider("u-9").await;
    let done = f.callback(&jar, &answer).await;
    let jar = jar.absorb(&done);
    let user = f.linked_user("u-9").await.unwrap();

    let logout = f.log_out(&jar).await;
    let LogoutOutcome::LoggedOut {
        logged_out,
        then: Some(AuthorizationResponse::Redirect(upstream)),
        identity: BrowserIdentity::Cleared,
    } = &logout.outcome
    else {
        panic!(
            "a redirect to the provider expected, got {:?}",
            logout.outcome
        )
    };
    assert_eq!(logged_out.sessions.len(), 1);
    assert!(upstream.as_str().starts_with(UPSTREAM), "{upstream}");
    assert_eq!(f.sessions_of(user).await, []);

    let back = f.idp.log_out(upstream).await;
    let alias: Alias = ALIAS.parse().unwrap();
    assert_eq!(
        back.path(),
        endpoint_url(ISSUER, &alias).unwrap().path().replace(
            kc_broker::vocabulary::path::ENDPOINT,
            kc_broker::vocabulary::path::LOGOUT_RESPONSE
        )
    );
    let params = Params::parse(back.query_pairs().into_owned()).unwrap();
    let finished = f
        .with_browser(&jar, async |browser| {
            f.service
                .broker_logged_out(browser, &alias, &params)
                .await
                .unwrap()
        })
        .await;
    assert!(matches!(
        finished.outcome,
        LogoutOutcome::LoggedOut {
            then: None,
            identity: BrowserIdentity::Kept,
            ..
        }
    ));
    let forged = Params::parse([(param::STATE.to_owned(), JANE.to_owned())]).unwrap();
    let refused = f
        .with_browser(&jar, async |browser| {
            f.service
                .broker_logged_out(browser, &alias, &forged)
                .await
                .unwrap()
        })
        .await;
    assert_eq!(
        refused.outcome,
        LogoutOutcome::Error(Message::InvalidRequest)
    );
}

#[tokio::test]
async fn a_logout_state_works_once_and_only_in_the_browser_that_started_the_logout() {
    let f = Fixture::new(upstream_user(complete("u-9", JANE, JANE_EMAIL)))
        .await
        .logging_out_at_the_provider()
        .await;
    let (jar, answer) = f.at_provider("u-9").await;
    let done = f.callback(&jar, &answer).await;
    let jar = jar.absorb(&done);
    let logout = f.log_out(&jar).await;
    let LogoutOutcome::LoggedOut {
        then: Some(AuthorizationResponse::Redirect(upstream)),
        ..
    } = &logout.outcome
    else {
        panic!(
            "a redirect to the provider expected, got {:?}",
            logout.outcome
        )
    };
    let back = f.idp.log_out(upstream).await;
    let alias: Alias = ALIAS.parse().unwrap();
    let params = Params::parse(back.query_pairs().into_owned()).unwrap();
    let returned = async |jar: &Jar| {
        f.with_browser(jar, async |browser| {
            f.service
                .broker_logged_out(browser, &alias, &params)
                .await
                .unwrap()
        })
        .await
        .outcome
    };
    let refused = LogoutOutcome::Error(Message::InvalidRequest);

    let (elsewhere, answer) = f.at_provider("u-9").await;
    let done = f.callback(&elsewhere, &answer).await;
    let elsewhere = elsewhere.absorb(&done);
    assert_eq!(returned(&elsewhere).await, refused, "another browser");
    assert_eq!(returned(&Jar::default()).await, refused, "no browser");
    assert!(
        matches!(
            returned(&jar).await,
            LogoutOutcome::LoggedOut {
                identity: BrowserIdentity::Kept,
                ..
            }
        ),
        "the browser that logged out"
    );
    assert_eq!(returned(&jar).await, refused, "a second time");
}

#[tokio::test]
async fn a_browser_without_a_binding_gets_one_for_the_way_back() {
    let f = Fixture::new(upstream_user(complete("u-9", JANE, JANE_EMAIL)))
        .await
        .logging_out_at_the_provider()
        .await;
    let (jar, answer) = f.at_provider("u-9").await;
    let done = f.callback(&jar, &answer).await;
    let unbound = Jar {
        binding: None,
        ..jar.absorb(&done)
    };
    let logout = f.log_out(&unbound).await;
    let LogoutOutcome::LoggedOut {
        then: Some(AuthorizationResponse::Redirect(upstream)),
        ..
    } = &logout.outcome
    else {
        panic!(
            "a redirect to the provider expected, got {:?}",
            logout.outcome
        )
    };
    assert!(logout.binding.is_some());
    let back = f.idp.log_out(upstream).await;
    let alias: Alias = ALIAS.parse().unwrap();
    let params = Params::parse(back.query_pairs().into_owned()).unwrap();
    let bound = Jar {
        binding: logout.binding.clone(),
        ..unbound
    };
    let finished = f
        .with_browser(&bound, async |browser| {
            f.service
                .broker_logged_out(browser, &alias, &params)
                .await
                .unwrap()
        })
        .await;
    assert!(
        matches!(finished.outcome, LogoutOutcome::LoggedOut { .. }),
        "got {:?}",
        finished.outcome
    );
}

#[tokio::test]
async fn providers_end_the_sessions_they_signed_in() {
    let f = Fixture::new(upstream_user(complete("u-10", JANE, JANE_EMAIL))).await;
    for _ in 0..2 {
        let (jar, answer) = f.at_provider("u-10").await;
        assert!(code(&f.callback(&jar, &answer).await).is_some());
    }
    let user = f.linked_user("u-10").await.unwrap();
    assert_eq!(f.sessions_of(user).await.len(), 2);

    assert!(matches!(
        f.backchannel_logout(JANE).await,
        BackchannelLogout::Refused
    ));
    let BackchannelLogout::Done { logged_out, .. } = f
        .backchannel_logout(&f.idp.logout_token("u-10", false))
        .await
    else {
        panic!("the provider's logout ends the user's sessions")
    };
    assert_eq!(logged_out.sessions.len(), 2);
    assert_eq!(f.sessions_of(user).await, []);
}

const LINKING: &str = "idp-link:corp";
const MAX: &str = "max";
const MAX_EMAIL: &str = "max@corp.example";

/// A browser of `username`, signed in with their password.
async fn signed_in_locally(f: &Fixture, username: &str) -> Jar {
    let started = f.authorize_with(&Jar::default(), &[]).await;
    let jar = Jar::default().absorb(&started);
    let Outcome::Page { session, .. } = &started.outcome else {
        panic!("the login page expected, got {:?}", started.outcome)
    };
    let done = f
        .answer(
            &jar,
            *session,
            Form::new([
                (field::USERNAME.to_owned(), username.to_owned()),
                (field::PASSWORD.to_owned(), PASSWORD.to_owned()),
            ]),
        )
        .await;
    assert!(code(&done).is_some(), "{:?}", done.outcome);
    jar.absorb(&done)
}

fn action_status(login: &Login) -> Option<String> {
    match &login.outcome {
        Outcome::Respond(AuthorizationResponse::Redirect(url)) => url
            .query_pairs()
            .find(|(name, _)| name == param::ACTION_STATUS)
            .map(|(_, value)| value.into_owned()),
        _ => None,
    }
}

/// The browser `jar` asks to link `subject` at the provider; the provider's answer, followed.
async fn linking(f: &Fixture, jar: &Jar, subject: &str) -> Login {
    let asked = f.authorize_with(jar, &[(param::ACTION, LINKING)]).await;
    let Outcome::Redirect(at_provider) = &asked.outcome else {
        panic!(
            "a redirect to the provider expected, got {:?}",
            asked.outcome
        )
    };
    assert!(at_provider.as_str().starts_with(UPSTREAM));
    let jar = jar.clone().absorb(&asked);
    let answer = f.idp.sign_in(at_provider, subject).await;
    f.callback(&jar, &answer).await
}

#[tokio::test]
async fn users_link_their_accounts_at_their_clients_request() {
    let f = Fixture::new(upstream_user(complete("u-12", JANE, JANE_EMAIL))).await;
    let jane = f.local_user(JANE, JANE_EMAIL).await;
    let max = f.local_user(MAX, MAX_EMAIL).await;

    let jar = signed_in_locally(&f, JANE).await;
    let done = linking(&f, &jar, "u-12").await;
    assert!(code(&done).is_some(), "{:?}", done.outcome);
    assert_eq!(
        action_status(&done).as_deref(),
        Some(action_status::SUCCESS)
    );
    assert_eq!(f.linked_user("u-12").await, Some(jane.id));

    let jar = signed_in_locally(&f, MAX).await;
    let refused = linking(&f, &jar, "u-12").await;
    assert!(code(&refused).is_some(), "{:?}", refused.outcome);
    assert_eq!(
        action_status(&refused).as_deref(),
        Some(action_status::ERROR)
    );
    assert_eq!(f.linked_user("u-12").await, Some(jane.id));
    assert_ne!(f.linked_user("u-12").await, Some(max.id));
}

const AUDIENCE_PARAMETER: &str = "audience";
const AUDIENCE: &str = "https://api.corp.example";

#[tokio::test]
async fn token_requests_carry_the_providers_extra_parameters() {
    let idp = upstream_user(json!({
        "sub": "u-9",
        "preferred_username": "ann",
        "email": "ann@corp.example",
        "email_verified": true,
        "name": "Ann Example",
    }))
    .requiring_token_parameter(AUDIENCE_PARAMETER, AUDIENCE);
    let f = Fixture::new(idp).await;
    let (jar, answer) = f.at_provider("u-9").await;
    let refused = f.callback(&jar, &answer).await;
    assert_eq!(
        refused.outcome,
        Outcome::Error(Message::IdentityProviderFailed)
    );

    let f = f
        .with_token_parameters(&[(AUDIENCE_PARAMETER, AUDIENCE)])
        .await;
    let (jar, answer) = f.at_provider("u-9").await;
    let done = f.callback(&jar, &answer).await;
    assert!(
        code(&done).is_some(),
        "a code expected, got {:?}",
        done.outcome
    );
}

#[tokio::test]
async fn logins_through_the_provider_pass_max_age_on_and_take_its_authentication_time() {
    let earlier = (Timestamp::now() - TimeDelta::hours(2)).unix_seconds();
    let mut claims = complete("u-1", "max", "max@corp.example");
    claims["auth_time"] = json!(earlier);
    let f = Fixture::new(upstream_user(claims)).await;
    let started = f
        .authorize_with(
            &Jar::default(),
            &[(param::IDP_HINT, ALIAS), (param::MAX_AGE, "600")],
        )
        .await;
    let location = match &started.outcome {
        Outcome::Redirect(location) => Some(location.clone()),
        _ => None,
    };
    let location = location.unwrap();
    assert!(
        location
            .query_pairs()
            .any(|(name, value)| name == param::MAX_AGE && value == "600"),
        "{location}"
    );
    let answer = f.idp.sign_in(&location, "u-1").await;
    let done = f.callback(&Jar::default().absorb(&started), &answer).await;
    assert!(code(&done).is_some(), "{:?}", done.outcome);
    let user = f.linked_user("u-1").await.unwrap();
    assert_eq!(f.authenticated_at_of(user).await, [earlier]);
}
