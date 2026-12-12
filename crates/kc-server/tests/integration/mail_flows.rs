use crate::common::{complete_profile, otp, otp_code};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;

use axum::Router;
use axum::body::Body;
use axum::http::header::{CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE};
use axum::http::{Request, StatusCode};
use chrono::Utc;
use http_body_util::BodyExt;
use kc_authn::{AuthResult, ConfigError, HumanCheck, Widget};
use kc_core::{default_keys, provision_tenant};
use kc_crypto::{PasswordHashing, s256_challenge};
use kc_email::Email;
use kc_email::testkit::RecordingSender;
use kc_media::MediaType;
use kc_model::realm::{EventSettings, LoginSettings, SmtpEncryption, SmtpSettings};
use kc_model::vocabulary::authenticator::{self, config};
use kc_model::vocabulary::flow;
use kc_model::{
    AuthenticationFlow, Client, ClientId, Credential, CredentialData, CredentialId, FlowStep,
    GrantType, OidcSettings, Realm, RealmId, Requirement, StepAction, StringMap, SubFlow, Tenant,
    TenantId, Timestamp, User, UserId,
};
use kc_oidc::vocabulary::{param, pkce, response_type};
use kc_server::config::{CacheConfig, StorageConfig};
use kc_server::jobs::OutboxJob;
use kc_server::{
    AppState, EMAIL_LISTENER, Extensions, OidcServices, ServerConfig, app, open_store,
};
use kc_storage::{Store, TenantTransaction};
use tower::ServiceExt;
use url::Url;

const REALM: &str = "/t/acme/realms/main";
const REDIRECT_URI: &str = "https://app.example/cb";
const PASSWORD: &str = "correct horse battery staple";
const NEW_PASSWORD: &str = "Brand-New-Secret-99";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const JANE: &str = "jane@example.com";
const OTP_PAGE: &str = "autocomplete=\"one-time-code\"";
const NEW_PASSWORD_PAGE: &str = "autocomplete=\"new-password\"";
const INVALID_CODE: &str = "Invalid authenticator code.";
const WRONG_CODE: &str = "000000";
/// Rounds of waiting for e-mails sent in the background.
struct Server {
    app: Router,
    outbox: RecordingSender,
    job: OutboxJob,
}

fn mail_realm(realm: Realm) -> Realm {
    Realm {
        login: LoginSettings {
            user_registration: true,
            verify_email: true,
            reset_password: true,
            ..realm.login
        },
        email: Some(SmtpSettings {
            host: "smtp.example".to_owned(),
            port: 587,
            encryption: SmtpEncryption::StartTls,
            auth: None,
            from: kc_model::Email::parse("noreply@example.com").unwrap(),
            from_display_name: Some("ACME".to_owned()),
            reply_to: None,
            envelope_from: None,
        }),
        ..realm
    }
}

/// How a test's realm and user differ from the defaults.
#[derive(Debug, Clone, Copy, Default)]
struct Setup {
    /// The realm names the e-mail event listener.
    mails_events: bool,
    /// Jane's address is verified.
    verified: bool,
    /// Registration and credential reset run the fake human check.
    checks_humans: bool,
    credentials: Credentials,
}

/// What Jane signs in with.
#[derive(Debug, Clone, Copy, Default)]
enum Credentials {
    #[default]
    Password,
    PasswordAndOtp,
}

impl Credentials {
    fn data(self) -> Vec<CredentialData> {
        let password = CredentialData::Password(PasswordHashing::default().hash(PASSWORD).unwrap());
        match self {
            Self::Password => vec![password],
            Self::PasswordAndOtp => vec![password, otp()],
        }
    }
}

const HUMAN_CHECK: &str = "fake-check";
const SITE_KEY: &str = "sitekey";
const SITE: &str = "site-key-of-acme";
const CHECK_SCRIPT: &str = "https://check.example/api.js";
const CHECK_ORIGIN: &str = "https://check.example";
const CHECK_CLASS: &str = "fake-check";
const ANSWER_FIELD: &str = "fake-check-response";
const HUMAN: &str = "human";
const STRICT_DYNAMIC: &str = "'strict-dynamic'";
const NOT_A_PERSON: &str = "Please confirm that you are a person.";

/// Passes the answer [`HUMAN`] only; the realm configures its site key.
struct FakeCheck;

#[async_trait]
impl HumanCheck for FakeCheck {
    fn check_config(&self, config: &StringMap) -> Result<(), ConfigError> {
        config
            .get(SITE_KEY)
            .map(|_| ())
            .ok_or(ConfigError::missing(SITE_KEY))
    }

    fn widget(&self, config: &StringMap) -> Widget {
        Widget {
            script: Url::parse(CHECK_SCRIPT).unwrap(),
            class: CHECK_CLASS.to_owned(),
            data: config
                .get(SITE_KEY)
                .map(|site| (SITE_KEY.to_owned(), site.clone()))
                .into_iter()
                .collect(),
            field: ANSWER_FIELD.to_owned(),
            frames: [CHECK_ORIGIN.to_owned()].into(),
        }
    }

    async fn verify(&self, _: &StringMap, answer: &str, _: Option<IpAddr>) -> AuthResult<bool> {
        Ok(answer == HUMAN)
    }
}

/// The server's state over `store`, sending e-mails to `outbox`, with the fake check.
fn app_state(store: Arc<dyn Store>, outbox: &RecordingSender) -> AppState {
    let config = ServerConfig::default();
    let extensions =
        Extensions::default().with_human_check(HUMAN_CHECK.parse().unwrap(), Arc::new(FakeCheck));
    let oidc = OidcServices {
        senders: Arc::new(outbox.clone()),
        ..OidcServices::extended(&config, &extensions).unwrap()
    };
    AppState::new(store, config)
        .with_oidc(oidc)
        .with_extensions(extensions)
}

/// `steps` with the steps of `provider` required and running the fake check.
fn checking(steps: Vec<FlowStep>, provider: &str) -> Vec<FlowStep> {
    steps
        .into_iter()
        .map(|step| match step.action {
            StepAction::Authenticator {
                provider: id,
                config: _,
            } if id.as_str() == provider => FlowStep {
                requirement: Requirement::Required,
                action: StepAction::Authenticator {
                    provider: id,
                    config: Some(StringMap::from([
                        (config::HUMAN_CHECK.to_owned(), HUMAN_CHECK.to_owned()),
                        (SITE_KEY.to_owned(), SITE.to_owned()),
                    ])),
                },
                ..step
            },
            StepAction::SubFlow(sub_flow) => FlowStep {
                action: StepAction::SubFlow(SubFlow {
                    steps: checking(sub_flow.steps, provider),
                    ..sub_flow
                }),
                ..step
            },
            action @ StepAction::Authenticator { .. } => FlowStep { action, ..step },
        })
        .collect()
}

/// Makes the realm's flow `alias` run the fake check in its `provider` steps.
async fn check_humans(tx: &dyn TenantTransaction, realm: &Realm, alias: &str, provider: &str) {
    let flow = tx
        .authentication_flows()
        .get_by_alias(realm.context(), &alias.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    tx.authentication_flows()
        .update(AuthenticationFlow {
            steps: checking(flow.steps.clone(), provider),
            ..flow
        })
        .await
        .unwrap();
}

async fn server() -> Server {
    server_with(Setup::default()).await
}

async fn server_with(setup: Setup) -> Server {
    let store = open_store(&StorageConfig::Memory, Some(CacheConfig::default()))
        .await
        .unwrap();
    let now = Utc::now();
    let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), now);
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), now)
        .await
        .unwrap();
    let (tenant, realm) = provision_tenant(
        store.as_ref(),
        tenant,
        realm_id,
        "main".parse().unwrap(),
        keys,
    )
    .await
    .unwrap();
    let tx = store.begin(tenant.context()).await.unwrap();
    let listeners = setup
        .mails_events
        .then(|| EMAIL_LISTENER.parse().unwrap())
        .into_iter()
        .collect();
    let realm = Realm {
        events: EventSettings {
            listeners,
            ..realm.events.clone()
        },
        ..mail_realm(realm)
    };
    let realm = tx.realms().update(realm).await.unwrap();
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
    create_jane(tx.as_ref(), &realm, setup, now).await;
    if setup.checks_humans {
        check_humans(
            tx.as_ref(),
            &realm,
            flow::REGISTRATION,
            authenticator::REGISTRATION_HUMAN_CHECK,
        )
        .await;
        check_humans(
            tx.as_ref(),
            &realm,
            flow::RESET_CREDENTIALS,
            authenticator::HUMAN_CHECK,
        )
        .await;
    }
    tx.commit().await.unwrap();
    let outbox = RecordingSender::new();
    let state = app_state(store, &outbox);
    Server {
        job: OutboxJob::for_state(&state),
        app: app(state),
        outbox,
    }
}

async fn create_jane(tx: &dyn TenantTransaction, realm: &Realm, setup: Setup, now: Timestamp) {
    let user = tx
        .users()
        .create(complete_profile(
            User::new(
                UserId::generate(),
                realm.context(),
                "jane".parse().unwrap(),
                now,
            )
            .with_email(kc_model::Email::parse(JANE).unwrap(), setup.verified),
        ))
        .await
        .unwrap();
    for data in setup.credentials.data() {
        tx.credentials()
            .create(Credential::new(
                CredentialId::generate(),
                realm.context(),
                user.id,
                data,
                now,
            ))
            .await
            .unwrap();
    }
}

struct Response {
    status: StatusCode,
    location: Option<String>,
    cookies: Vec<String>,
    /// Every Content Security Policy the response carries.
    policies: Vec<String>,
    body: String,
}

/// The cookies a browser keeps, by name.
#[derive(Default, Clone)]
struct Jar(BTreeMap<String, String>);

impl Jar {
    fn absorb(self, response: &Response) -> Self {
        Self(
            self.0
                .into_iter()
                .chain(response.cookies.iter().filter_map(|cookie| {
                    cookie
                        .split_once('=')
                        .map(|(name, value)| (name.to_owned(), value.to_owned()))
                }))
                .collect(),
        )
    }

    fn header(&self) -> String {
        self.0
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

impl Server {
    async fn send(&self, request: Request<Body>) -> Response {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let location = response
            .headers()
            .get(LOCATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let cookies = response
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .filter_map(|value| value.split(';').next())
            .map(str::to_owned)
            .collect();
        let policies = response
            .headers()
            .get_all(CONTENT_SECURITY_POLICY)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .map(str::to_owned)
            .collect();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        Response {
            status,
            location,
            cookies,
            policies,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }

    async fn get(&self, jar: &Jar, uri: &str) -> Response {
        self.send(
            Request::get(uri)
                .header(COOKIE, jar.header())
                .body(Body::empty())
                .unwrap(),
        )
        .await
    }

    /// Posts `fields` from the form of the page `html`, with the page's token when it has one.
    async fn submit(&self, jar: &Jar, html: &str, fields: &[(&str, &str)]) -> Response {
        let token = html
            .split(TOKEN_VALUE)
            .nth(1)
            .and_then(|rest| rest.split('"').next());
        let fields: Vec<(&str, &str)> = fields
            .iter()
            .copied()
            .chain(token.map(|token| (FORM_TOKEN, token)))
            .collect();
        self.post(jar, &form_action(html), &fields).await
    }

    async fn post(&self, jar: &Jar, uri: &str, fields: &[(&str, &str)]) -> Response {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields)
            .finish();
        self.send(
            Request::post(uri)
                .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
                .header(COOKIE, jar.header())
                .body(Body::from(body))
                .unwrap(),
        )
        .await
    }

    /// Starts a login; the browser's jar and the login page.
    async fn authorize(&self) -> (Jar, Response) {
        let challenge = s256_challenge(VERIFIER);
        let query = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                (param::CLIENT_ID, "spa"),
                (param::RESPONSE_TYPE, response_type::CODE),
                (param::REDIRECT_URI, REDIRECT_URI),
                (param::SCOPE, "openid"),
                (param::STATE, "st"),
                (param::CODE_CHALLENGE, challenge.as_str()),
                (param::CODE_CHALLENGE_METHOD, pkce::S256),
            ])
            .finish();
        let page = self
            .get(
                &Jar::default(),
                &format!("{REALM}/protocol/openid-connect/auth?{query}"),
            )
            .await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        (Jar::default().absorb(&page), page)
    }

    /// The e-mails sent so far, once the outbox job sent what is queued.
    async fn delivered(&self) -> Vec<Email> {
        self.job.round().await.unwrap();
        self.outbox.sent()
    }
}

/// `value` of an HTML attribute, unescaped.
fn unescaped(value: &str) -> String {
    value.replace("&#x2f;", "/").replace("&amp;", "&")
}

/// `html` without the session ids of its links, its CSP nonces and its form tokens.
fn without_sessions(html: &str) -> String {
    [SESSION_MARKER, NONCE_MARKER, TOKEN_VALUE]
        .into_iter()
        .fold(without_session_paths(html), |html, marker| {
            without_values(&html, marker)
        })
}

/// `html` without the session ids in the paths of its login actions.
fn without_session_paths(html: &str) -> String {
    html.split(LOGIN_ACTIONS_MARKER)
        .enumerate()
        .map(|(index, part)| match part.get(SESSION_ID_LENGTH..) {
            Some(rest) if index > 0 => rest,
            _ => part,
        })
        .collect::<Vec<_>>()
        .join(LOGIN_ACTIONS_MARKER)
}

/// `html` without the values that follow `marker`, up to the closing quote.
fn without_values(html: &str, marker: &str) -> String {
    html.split(marker)
        .enumerate()
        .map(|(index, part)| match part.split_once('"') {
            Some((_, rest)) if index > 0 => format!("\"{rest}"),
            _ => part.to_owned(),
        })
        .collect::<Vec<_>>()
        .join(marker)
}

const SESSION_MARKER: &str = "session=";
const TOKEN_VALUE: &str = "name=\"form_token\" value=\"";
const FORM_TOKEN: &str = "form_token";
const NONCE_MARKER: &str = "nonce=\"";
const LOGIN_ACTIONS_MARKER: &str = "login-actions&#x2f;";
/// The length of a session id in text.
const SESSION_ID_LENGTH: usize = 36;

/// The request path (with query) of an absolute URL.
fn path_of(url: &str) -> String {
    let url = Url::parse(url).unwrap();
    url.query().map_or_else(
        || url.path().to_owned(),
        |query| format!("{}?{query}", url.path()),
    )
}

/// The path the page's form posts to.
fn form_action(html: &str) -> String {
    let action = html
        .split("action=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("the page has a form");
    path_of(&unescaped(action))
}

/// The path of the link whose text is `text`.
fn link_to(html: &str, text: &str) -> String {
    let href = html
        .split("<a href=\"")
        .skip(1)
        .find_map(|rest| {
            let (href, after) = rest.split_once('"')?;
            after
                .trim_start_matches('>')
                .starts_with(text)
                .then(|| unescaped(href))
        })
        .unwrap_or_else(|| panic!("no link `{text}` in {html}"));
    path_of(&href)
}

/// The path of the action link in an e-mail's text body.
fn mailed_link(email: &Email) -> String {
    let link = email
        .content
        .text
        .lines()
        .find(|line| line.starts_with("http"))
        .expect("the e-mail carries a link");
    path_of(link)
}

/// The key of the action link in an e-mail.
fn link_key(email: &Email) -> String {
    Url::parse(&format!("http://localhost{}", mailed_link(email)))
        .unwrap()
        .query_pairs()
        .find(|(name, _)| name == "key")
        .map(|(_, value)| value.into_owned())
        .unwrap()
}

fn code_issued(response: &Response) -> bool {
    response.status == StatusCode::SEE_OTHER
        && response.location.as_deref().is_some_and(|location| {
            location.starts_with(REDIRECT_URI) && location.contains("code=")
        })
}

#[tokio::test]
async fn users_verify_their_address_before_they_get_a_code() {
    let server = server().await;
    let (jar, login) = server.authorize().await;
    let asked = server
        .submit(
            &jar,
            &login.body,
            &[("username", "jane"), ("password", PASSWORD)],
        )
        .await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
    assert!(asked.body.contains("Verify your email address"));
    let sent = server.delivered().await;
    let [email] = sent.as_slice() else {
        panic!("one e-mail expected, got {sent:?}")
    };
    assert_eq!(email.to.address.as_str(), JANE);
    assert_eq!(email.content.subject.as_str(), "Verify your email");

    let resent = server.submit(&jar, &asked.body, &[]).await;
    assert!(resent.body.contains("Please wait a moment"));
    assert_eq!(server.delivered().await.len(), 1, "the resend is throttled");

    let done = server.get(&jar, &mailed_link(email)).await;
    assert!(code_issued(&done), "{} {}", done.status, done.body);
    let again = server.get(&jar, &mailed_link(email)).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
    assert!(
        again
            .body
            .contains("This link has expired or has been used already.")
    );
}

#[tokio::test]
async fn forgotten_passwords_are_reset_through_the_mailed_link() {
    let server = server().await;
    let (jar, login) = server.authorize().await;
    let choose = server
        .get(&jar, &link_to(&login.body, "Forgot password?"))
        .await;
    assert!(
        choose.body.contains("Forgot your password?"),
        "{}",
        choose.body
    );
    let unknown = server
        .submit(&jar, &choose.body, &[("username", "nobody")])
        .await;
    assert!(unknown.body.contains("Check your email"));

    let (jar, login) = server.authorize().await;
    let choose = server
        .get(&jar, &link_to(&login.body, "Forgot password?"))
        .await;
    let sent = server
        .submit(&jar, &choose.body, &[("username", JANE)])
        .await;
    assert_eq!(
        without_sessions(&sent.body),
        without_sessions(&unknown.body),
        "known and unknown users see the same page"
    );
    let emails = server.delivered().await;
    let [email] = emails.as_slice() else {
        panic!("one e-mail expected, got {emails:?}")
    };
    assert_eq!(email.content.subject.as_str(), "Reset your password");

    let phone = Jar::default();
    let confirm = server.get(&phone, &mailed_link(email)).await;
    assert_eq!(confirm.status, StatusCode::OK);
    assert!(confirm.body.contains("Continue in this browser?"));
    assert!(
        confirm.body.contains(JANE),
        "the page names the address the link acts on: {}",
        confirm.body
    );
    let update = server
        .submit(&phone, &confirm.body, &[("key", &link_key(email))])
        .await;
    assert!(update.body.contains("Update password"), "{}", update.body);
    let phone = phone.absorb(&update);
    let done = server
        .submit(
            &phone,
            &update.body,
            &[
                ("password-new", NEW_PASSWORD),
                ("password-confirm", NEW_PASSWORD),
            ],
        )
        .await;
    assert!(code_issued(&done), "{} {}", done.status, done.body);

    let (jar, login) = server.authorize().await;
    let signed_in = server
        .submit(
            &jar,
            &login.body,
            &[("username", "jane"), ("password", NEW_PASSWORD)],
        )
        .await;
    assert!(code_issued(&signed_in), "{}", signed_in.body);
}

#[tokio::test]
async fn resets_ask_for_the_second_factor_before_a_new_password() {
    let server = server_with(Setup {
        credentials: Credentials::PasswordAndOtp,
        ..Setup::default()
    })
    .await;
    let (jar, login) = server.authorize().await;
    let choose = server
        .get(&jar, &link_to(&login.body, "Forgot password?"))
        .await;
    server
        .submit(&jar, &choose.body, &[("username", JANE)])
        .await;
    let emails = server.delivered().await;
    assert_eq!(emails.len(), 1, "{emails:?}");
    let email = emails.first().unwrap();

    let phone = Jar::default();
    let confirm = server.get(&phone, &mailed_link(email)).await;
    let asked = server
        .submit(&phone, &confirm.body, &[("key", &link_key(email))])
        .await;
    assert!(asked.body.contains(OTP_PAGE), "{}", asked.body);
    assert!(!asked.body.contains(NEW_PASSWORD_PAGE));
    let phone = phone.absorb(&asked);
    let wrong = server
        .submit(&phone, &asked.body, &[("otp", WRONG_CODE)])
        .await;
    assert!(wrong.body.contains(INVALID_CODE), "{}", wrong.body);
    let update = server
        .submit(&phone, &wrong.body, &[("otp", &otp_code())])
        .await;
    assert!(update.body.contains(NEW_PASSWORD_PAGE), "{}", update.body);
}

#[tokio::test]
async fn new_users_register_and_verify_their_address() {
    let server = server().await;
    let (jar, login) = server.authorize().await;
    let form = server.get(&jar, &link_to(&login.body, "Register")).await;
    assert!(form.body.contains("Create an account"), "{}", form.body);
    let fields = |username: &'static str, email: &'static str| {
        [
            ("username", username),
            ("email", email),
            ("firstName", "John"),
            ("lastName", "Doe"),
            ("password", NEW_PASSWORD),
            ("password-confirm", NEW_PASSWORD),
        ]
    };
    let taken = server.submit(&jar, &form.body, &fields("jane", JANE)).await;
    assert!(
        taken.body.contains("Username already exists."),
        "{}",
        taken.body
    );
    assert!(taken.body.contains("Email already exists."));

    let registered = server
        .submit(&jar, &taken.body, &fields("john", "john@example.com"))
        .await;
    assert!(
        registered.body.contains("Verify your email address"),
        "{}",
        registered.body
    );
    let emails = server.delivered().await;
    let [email] = emails.as_slice() else {
        panic!("one e-mail expected, got {emails:?}")
    };
    assert_eq!(email.to.address.as_str(), "john@example.com");
    let done = server.get(&jar, &mailed_link(email)).await;
    assert!(code_issued(&done), "{} {}", done.status, done.body);
}

#[tokio::test]
async fn users_hear_of_failed_logins_when_the_realm_mails_events() {
    let wrong = [("username", "jane"), ("password", "not the password")];
    for (setup, mailed) in [
        (
            Setup {
                mails_events: true,
                verified: true,
                ..Setup::default()
            },
            true,
        ),
        (
            Setup {
                mails_events: true,
                verified: false,
                ..Setup::default()
            },
            false,
        ),
        (
            Setup {
                mails_events: false,
                verified: true,
                ..Setup::default()
            },
            false,
        ),
    ] {
        let server = server_with(setup).await;
        let (jar, login) = server.authorize().await;

        let failed = server.submit(&jar, &login.body, &wrong).await;

        assert!(failed.body.contains("Invalid username or password."));
        let sent = server.delivered().await;
        assert_eq!(sent.len(), usize::from(mailed), "{setup:?}");
        if let [email] = sent.as_slice() {
            assert_eq!(email.to.address.as_str(), JANE);
            assert_eq!(email.content.subject.as_str(), "Login error");
            assert!(
                email
                    .content
                    .text
                    .contains("A failed login attempt was detected to your account on 2")
            );
            assert!(email.content.text.contains("UTC from an unknown address."));
        }
    }
}

#[tokio::test]
async fn repeated_failed_logins_send_one_notice_per_period() {
    let wrong = [("username", "jane"), ("password", "not the password")];
    let server = server_with(Setup {
        mails_events: true,
        verified: true,
        ..Setup::default()
    })
    .await;
    let (jar, login) = server.authorize().await;

    let failed = server.submit(&jar, &login.body, &wrong).await;
    let again = server.submit(&jar, &failed.body, &wrong).await;

    assert!(again.body.contains("Invalid username or password."));
    assert_eq!(server.delivered().await.len(), 1);
}

/// Whether `page` shows the fake check's widget and lets it load and frame its vendor.
fn shows_the_check(page: &Response) -> bool {
    let widget = format!(r#"<div class="{CHECK_CLASS}" data-{SITE_KEY}="{SITE}"></div>"#);
    page.body.contains(&widget)
        && page
            .body
            .contains(r#"src="https:&#x2f;&#x2f;check.example&#x2f;api.js""#)
        && page
            .policies
            .iter()
            .any(|policy| policy.contains(STRICT_DYNAMIC))
        && page
            .policies
            .iter()
            .any(|policy| policy.contains(CHECK_ORIGIN))
}

#[tokio::test]
async fn registrations_need_a_person_when_the_form_checks_humans() {
    let server = server_with(Setup {
        checks_humans: true,
        ..Setup::default()
    })
    .await;
    let (jar, login) = server.authorize().await;
    assert!(
        !login
            .policies
            .iter()
            .any(|policy| policy.contains(STRICT_DYNAMIC))
    );
    let form = server.get(&jar, &link_to(&login.body, "Register")).await;
    assert!(shows_the_check(&form), "{:?} {}", form.policies, form.body);
    let fields = [
        ("username", "john"),
        ("email", "john@example.com"),
        ("firstName", "John"),
        ("lastName", "Doe"),
        ("password", NEW_PASSWORD),
        ("password-confirm", NEW_PASSWORD),
    ];

    let bot = server.submit(&jar, &form.body, &fields).await;
    assert!(bot.body.contains(NOT_A_PERSON), "{}", bot.body);
    assert!(shows_the_check(&bot));
    let answered: Vec<_> = fields
        .iter()
        .copied()
        .chain([(ANSWER_FIELD, HUMAN)])
        .collect();
    let person = server.submit(&jar, &bot.body, &answered).await;

    assert!(
        person.body.contains("Verify your email address"),
        "{}",
        person.body
    );
}

#[tokio::test]
async fn credential_resets_start_with_a_human_check_when_the_flow_has_one() {
    let server = server_with(Setup {
        checks_humans: true,
        ..Setup::default()
    })
    .await;
    let (jar, login) = server.authorize().await;
    let check = server
        .get(&jar, &link_to(&login.body, "Forgot password?"))
        .await;
    assert!(
        check.body.contains("Confirm you are a person"),
        "{}",
        check.body
    );
    assert!(shows_the_check(&check));

    let bot = server
        .submit(&jar, &check.body, &[(ANSWER_FIELD, "robot")])
        .await;
    assert!(bot.body.contains(NOT_A_PERSON), "{}", bot.body);
    let person = server
        .submit(&jar, &bot.body, &[(ANSWER_FIELD, HUMAN)])
        .await;

    assert!(
        person.body.contains("Forgot your password?"),
        "{}",
        person.body
    );
}
