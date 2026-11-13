//! Login journeys over HTTP, driven by a browser that keeps its cookies and follows the pages'
//! forms as a user would.

use crate::common::{complete_profile, otp, otp_code};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, COOKIE, LOCATION, ORIGIN, SET_COOKIE};
use axum::http::request::Builder;
use axum::http::{HeaderMap, Request, StatusCode};
use chrono::Utc;
use http_body_util::BodyExt;
use kc_core::{default_keys, provision_tenant};
use kc_crypto::{PasswordHashing, from_base64url, s256_challenge};
use kc_media::MediaType;
use kc_model::realm::{FlowBindings, TokenSettings};
use kc_model::vocabulary::authenticator::{self as auth, config};
use kc_model::vocabulary::{attribute, required_action};
use kc_model::{
    AcrLevels, Alias, AuthenticationFlow, AuthenticationFlowId, AuthenticationLevel, Client,
    ClientId, Credential, CredentialData, CredentialId, FlowKind, FlowStep, FlowStepId, GrantType,
    OidcSettings, ProviderId, Realm, RealmId, Requirement, StepAction, StringMap, SubFlow, Tenant,
    TenantId, Timestamp, User, UserId,
};
use kc_oidc::vocabulary::{param, pkce, prompt, response_type};
use kc_server::config::{CacheConfig, StorageConfig};
use kc_server::{AppState, ServerConfig, app, open_store};
use kc_storage::{Store, TenantTransaction};
use serde_json::Value;
use tower::ServiceExt;
use url::Url;

const AUTHORIZE: &str = "/t/acme/realms/main/protocol/openid-connect/auth";
const TOKEN: &str = "/t/acme/realms/main/protocol/openid-connect/token";
const SERVER_ORIGIN: &str = "http://localhost:8080";
const REDIRECT_URI: &str = "https://app.example/cb";
const PASSWORD: &str = "correct horse battery staple";
const NEW_PASSWORD: &str = "a brand new passphrase";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const USERNAME: &str = "jane";
const SPA: &str = "spa";
const SHOP: &str = "shop";
const OPENID: &str = "openid";
const OPENID_PROFILE: &str = "openid profile";
const ACCEPT: &str = "accept";
const CHECKED: &str = "true";
const STEP_UP: &str = "step-up";
const EMAIL: &str = "jane@example.com";
const FIRST_NAME: &str = "Jane";
const LAST_NAME: &str = "Doe";
const LEVELS: &str = "levels";
const SILVER: &str = "silver";
const GOLD: &str = "gold";
const ID_TOKEN: &str = "id_token";
const ACR: &str = "acr";
const JWS_SEPARATOR: char = '.';
/// A `max_age` any earlier sign-in exceeds.
const IMMEDIATELY: &str = "0";

/// Form fields and markers of the built-in theme's pages.
mod page {
    pub(super) const ACTION: &str = "action=\"";
    pub(super) const TOKEN: &str = "name=\"form_token\" value=\"";
    pub(super) const TOKEN_FIELD: &str = "form_token";
    pub(super) const USERNAME: &str = "username";
    pub(super) const PASSWORD: &str = "password";
    pub(super) const PASSWORD_NEW: &str = "password-new";
    pub(super) const PASSWORD_CONFIRM: &str = "password-confirm";
    pub(super) const LOGOUT_SESSIONS: &str = "logout-sessions";
    pub(super) const CHECKED: &str = "on";
    pub(super) const CONSENT: &str = "consent";
    pub(super) const RESTART: &str = "restart";
    pub(super) const OTP: &str = "otp";
    pub(super) const OTP_PAGE: &str = "autocomplete=\"one-time-code\"";
    pub(super) const LOGIN: &str = "autocomplete=\"current-password\"";
    pub(super) const UPDATE_PASSWORD: &str = "autocomplete=\"new-password\"";
    pub(super) const CONSENT_BUTTON: &str = "name=\"consent\"";
    pub(super) const RESTART_BUTTON: &str = "name=\"restart\"";
    pub(super) const LAST_NAME_FIELD: &str = "name=\"lastName\"";
    pub(super) const ESCAPED_SLASH: &str = "&#x2f;";
    pub(super) const SLASH: &str = "/";
    pub(super) const ATTRIBUTE_END: char = '"';
}

/// How the realm and its users start out.
#[derive(Default, Clone, Copy)]
struct Start {
    /// `shop` asks users to consent to its scopes.
    consent: bool,
    /// The browser flow asks for the password at level 1 (`silver`) and an OTP code at level 2
    /// (`gold`); the user has both.
    step_up: bool,
    user: UserStart,
}

/// What the user has to do once signed in.
#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum UserStart {
    #[default]
    Nothing,
    /// Choose a new password.
    UpdatePassword,
    /// Add the last name the default user profile requires.
    CompleteProfile,
}

/// A conditional sub-flow that `authenticator` guards `level` with.
fn level(level: u32, authenticator: &str) -> FlowStep {
    let config: StringMap = [(config::LEVEL.to_owned(), level.to_string())].into();
    let condition = FlowStep::new(
        FlowStepId::generate(),
        Requirement::Required,
        StepAction::Authenticator {
            provider: ProviderId::parse(auth::CONDITIONAL_LEVEL_OF_AUTHENTICATION).unwrap(),
            config: Some(config),
        },
    );
    FlowStep::sub_flow(
        FlowStepId::generate(),
        Requirement::Conditional,
        SubFlow::new(
            LEVELS,
            [
                condition,
                FlowStep::authenticator(
                    FlowStepId::generate(),
                    Requirement::Required,
                    ProviderId::parse(authenticator).unwrap(),
                ),
            ],
        ),
    )
}

/// Makes the realm's browser flow ask for more at higher levels, and gives `user` an OTP
/// credential.
async fn with_step_up(tx: &dyn TenantTransaction, realm: &Realm, user: &User, now: Timestamp) {
    let flow = tx
        .authentication_flows()
        .create(
            AuthenticationFlow::new(
                AuthenticationFlowId::generate(),
                realm.context(),
                Alias::parse(STEP_UP).unwrap(),
                FlowKind::User,
            )
            .with_steps([
                FlowStep::authenticator(
                    FlowStepId::generate(),
                    Requirement::Alternative,
                    ProviderId::parse(auth::COOKIE).unwrap(),
                ),
                FlowStep::sub_flow(
                    FlowStepId::generate(),
                    Requirement::Alternative,
                    SubFlow::new(
                        LEVELS,
                        [
                            level(1, auth::USERNAME_PASSWORD_FORM),
                            level(2, auth::OTP_FORM),
                        ],
                    ),
                ),
            ]),
        )
        .await
        .unwrap();
    let acr_levels: AcrLevels = [(SILVER, 1), (GOLD, 2)]
        .into_iter()
        .map(|(acr, level)| (acr.parse().unwrap(), AuthenticationLevel::new(level)))
        .collect();
    tx.realms()
        .update(Realm {
            acr_levels,
            flows: FlowBindings {
                browser: Some(flow.id),
                ..realm.flows.clone()
            },
            ..realm.clone()
        })
        .await
        .unwrap();
    tx.credentials()
        .create(Credential::new(
            CredentialId::generate(),
            realm.context(),
            user.id,
            otp(),
            now,
        ))
        .await
        .unwrap();
}

async fn server(start: Start) -> Router {
    served(start).await.0
}

/// The server, its store and the realm `main`.
async fn served(start: Start) -> (Router, Arc<dyn Store>, Realm) {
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
    for (name, consent) in [(SPA, false), (SHOP, start.consent)] {
        let client = realm.defaults.client_scopes.iter().fold(
            Client {
                consent_required: consent,
                ..Client::new(ClientId::generate(), realm.context(), name.parse().unwrap())
            }
            .with_oidc(OidcSettings {
                grant_types: [GrantType::AuthorizationCode].into(),
                redirect_uris: BTreeSet::from([Url::parse(REDIRECT_URI).unwrap()]),
                ..OidcSettings::default()
            }),
            |client, (id, binding)| client.with_scope(*id, *binding),
        );
        tx.clients().create(client).await.unwrap();
    }
    let user = complete_profile(User::new(
        UserId::generate(),
        realm.context(),
        USERNAME.parse().unwrap(),
        now,
    ));
    let user = match start.user {
        UserStart::Nothing => user,
        UserStart::UpdatePassword => {
            user.with_required_action(Alias::parse(required_action::UPDATE_PASSWORD).unwrap())
        }
        UserStart::CompleteProfile => User {
            last_name: None,
            ..user
        },
    };
    let user = tx.users().create(user).await.unwrap();
    tx.credentials()
        .create(Credential::new(
            CredentialId::generate(),
            realm.context(),
            user.id,
            CredentialData::Password(PasswordHashing::default().hash(PASSWORD).unwrap()),
            now,
        ))
        .await
        .unwrap();
    if start.step_up {
        with_step_up(tx.as_ref(), &realm, &user, now).await;
    }
    tx.commit().await.unwrap();
    (
        app(AppState::new(store.clone(), ServerConfig::default())),
        store,
        realm,
    )
}

struct Response {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Response {
    /// The value following `marker` on the page, up to the closing quote.
    fn value_after(&self, marker: &str) -> Option<&str> {
        self.body
            .split(marker)
            .nth(1)
            .and_then(|rest| rest.split(page::ATTRIBUTE_END).next())
    }

    /// The `code` the response redirects the browser to the client with.
    fn code(&self) -> Option<String> {
        let location = self.headers.get(LOCATION)?.to_str().ok()?;
        Url::parse(location)
            .ok()?
            .query_pairs()
            .find(|(name, _)| name == param::CODE)
            .map(|(_, value)| value.into_owned())
    }

    fn shows(&self, marker: &str) -> bool {
        self.status == StatusCode::OK && self.body.contains(marker)
    }
}

/// A browser keeping the cookies the server sets.
#[derive(Default)]
struct Browser {
    cookies: BTreeMap<String, String>,
}

impl Browser {
    async fn send(&mut self, app: &Router, request: Builder, body: Body) -> Response {
        let header = self
            .cookies
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ");
        let request = request.header(COOKIE, header).body(body).unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        for cookie in headers
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|value| cookie::Cookie::parse(value.to_str().ok()?.to_owned()).ok())
        {
            if cookie
                .max_age()
                .is_some_and(cookie::time::Duration::is_zero)
            {
                self.cookies.remove(cookie.name());
            } else {
                self.cookies
                    .insert(cookie.name().to_owned(), cookie.value().to_owned());
            }
        }
        Response {
            status,
            headers,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }

    /// Asks `client` for a code with PKCE and the `extra` parameters.
    async fn authorize(&mut self, app: &Router, client: &str, extra: &[(&str, &str)]) -> Response {
        let challenge = s256_challenge(VERIFIER);
        let query = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(
                [
                    (param::CLIENT_ID, client),
                    (param::RESPONSE_TYPE, response_type::CODE),
                    (param::REDIRECT_URI, REDIRECT_URI),
                    (param::CODE_CHALLENGE, challenge.as_str()),
                    (param::CODE_CHALLENGE_METHOD, pkce::S256),
                ]
                .into_iter()
                .chain(extra.iter().copied()),
            )
            .finish();
        let uri = format!("{AUTHORIZE}?{query}");
        self.send(app, Request::get(uri), Body::empty()).await
    }

    /// Posts `fields` from the form of `page`, with the page's token, as the user would.
    async fn submit(&mut self, app: &Router, page: &Response, fields: &[(&str, &str)]) -> Response {
        let action = page.value_after(page::ACTION).expect("the page has a form");
        let action = Url::parse(&action.replace(page::ESCAPED_SLASH, page::SLASH)).unwrap();
        let token = page
            .value_after(page::TOKEN)
            .expect("the form carries a token");
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields.iter().copied().chain([(page::TOKEN_FIELD, token)]))
            .finish();
        let request = Request::post(action.path())
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .header(ORIGIN, SERVER_ORIGIN);
        self.send(app, request, Body::from(body)).await
    }

    async fn sign_in(&mut self, app: &Router, page: &Response) -> Response {
        self.submit(
            app,
            page,
            &[(page::USERNAME, USERNAME), (page::PASSWORD, PASSWORD)],
        )
        .await
    }
}

/// Exchanges `code` of `client`; the token response's status.
async fn exchange(app: &Router, client: &str, code: &str) -> StatusCode {
    tokens(app, client, code).await.0
}

/// The `acr` of the ID token `code` of `client` brings.
async fn acr(app: &Router, client: &str, code: &str) -> Option<String> {
    let (_, body) = tokens(app, client, code).await;
    let id_token = body.get(ID_TOKEN)?.as_str()?;
    let payload = id_token.split(JWS_SEPARATOR).nth(1)?;
    let claims: Value = serde_json::from_slice(&from_base64url(payload).ok()?).ok()?;
    claims.get(ACR)?.as_str().map(str::to_owned)
}

/// Exchanges `code` of `client`; the status and body of the token response.
async fn tokens(app: &Router, client: &str, code: &str) -> (StatusCode, Value) {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            (param::GRANT_TYPE, GrantType::AuthorizationCode.as_str()),
            (param::CLIENT_ID, client),
            (param::CODE, code),
            (param::REDIRECT_URI, REDIRECT_URI),
            (param::CODE_VERIFIER, VERIFIER),
        ])
        .finish();
    let request = Request::post(TOKEN)
        .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
        .body(Body::from(body))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn single_sign_on_spans_clients_until_a_prompt_or_max_age_asks_again() {
    let app = server(Start::default()).await;
    let mut browser = Browser::default();
    let login = browser.authorize(&app, SPA, &[]).await;
    assert!(login.shows(page::LOGIN), "{}", login.body);
    let signed_in = browser.sign_in(&app, &login).await;
    let code = signed_in.code().expect("the password leads to a code");
    assert_eq!(exchange(&app, SPA, &code).await, StatusCode::OK);

    let shop = browser.authorize(&app, SHOP, &[]).await;
    let code = shop.code().expect("single sign-on answers at once");
    assert_eq!(exchange(&app, SHOP, &code).await, StatusCode::OK);
    let silent = browser
        .authorize(&app, SHOP, &[(param::PROMPT, prompt::NONE)])
        .await;
    assert!(silent.code().is_some());

    let prompted = browser
        .authorize(&app, SHOP, &[(param::PROMPT, prompt::LOGIN)])
        .await;
    assert!(prompted.shows(page::LOGIN));
    let aged = browser
        .authorize(&app, SHOP, &[(param::MAX_AGE, IMMEDIATELY)])
        .await;
    assert!(aged.shows(page::LOGIN), "an older sign-in asks again");
    assert!(browser.sign_in(&app, &aged).await.code().is_some());

    let elsewhere = Browser::default()
        .authorize(&app, SHOP, &[(param::PROMPT, prompt::NONE)])
        .await;
    assert!(
        elsewhere.code().is_none(),
        "another browser is not signed in"
    );
}

#[tokio::test]
async fn a_revocation_ends_single_sign_on_until_the_user_signs_in_again() {
    let (app, store, realm) = served(Start::default()).await;
    let mut browser = Browser::default();
    let login = browser.authorize(&app, SPA, &[]).await;
    assert!(browser.sign_in(&app, &login).await.code().is_some());

    let tx = store.begin(realm.context().tenant()).await.unwrap();
    let current = tx.realms().get_by_name(&realm.name).await.unwrap().unwrap();
    tx.realms()
        .update(Realm {
            tokens: TokenSettings {
                revoked_before: Some(Utc::now()),
                ..current.tokens.clone()
            },
            ..current
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let silent = browser
        .authorize(&app, SHOP, &[(param::PROMPT, prompt::NONE)])
        .await;
    assert!(
        silent.code().is_none(),
        "single sign-on ends with the revocation"
    );
    let again = browser.authorize(&app, SHOP, &[]).await;
    assert!(again.shows(page::LOGIN), "{}", again.body);
    assert!(browser.sign_in(&app, &again).await.code().is_some());
}

#[tokio::test]
async fn authenticating_again_replaces_the_single_sign_on_cookie() {
    let app = server(Start::default()).await;
    let mut browser = Browser::default();
    let login = browser.authorize(&app, SPA, &[]).await;
    assert!(browser.sign_in(&app, &login).await.code().is_some());
    let mut copied = Browser {
        cookies: browser.cookies.clone(),
    };

    let prompted = browser
        .authorize(&app, SHOP, &[(param::PROMPT, prompt::LOGIN)])
        .await;
    assert!(browser.sign_in(&app, &prompted).await.code().is_some());
    let silent = browser
        .authorize(&app, SHOP, &[(param::PROMPT, prompt::NONE)])
        .await;
    assert!(silent.code().is_some(), "the new cookie signs in");
    let old = copied
        .authorize(&app, SHOP, &[(param::PROMPT, prompt::NONE)])
        .await;
    assert!(
        old.code().is_none(),
        "the cookie from before the authentication signs nobody in"
    );
}

#[tokio::test]
async fn a_new_password_signs_the_user_out_of_other_browsers_when_asked() {
    let app = server(Start::default()).await;
    let mut elsewhere = Browser::default();
    let login = elsewhere.authorize(&app, SPA, &[]).await;
    assert!(elsewhere.sign_in(&app, &login).await.code().is_some());

    let mut browser = Browser::default();
    let login = browser
        .authorize(
            &app,
            SPA,
            &[(param::ACTION, required_action::UPDATE_PASSWORD)],
        )
        .await;
    let asked = browser.sign_in(&app, &login).await;
    assert!(asked.shows(page::UPDATE_PASSWORD), "{}", asked.body);
    assert!(asked.body.contains(page::LOGOUT_SESSIONS), "offered");
    let updated = browser
        .submit(
            &app,
            &asked,
            &[
                (page::PASSWORD_NEW, NEW_PASSWORD),
                (page::PASSWORD_CONFIRM, NEW_PASSWORD),
                (page::LOGOUT_SESSIONS, page::CHECKED),
            ],
        )
        .await;
    assert!(updated.code().is_some(), "{}", updated.body);

    let signed_out = elsewhere
        .authorize(&app, SHOP, &[(param::PROMPT, prompt::NONE)])
        .await;
    assert!(
        signed_out.code().is_none(),
        "the other browser is signed out"
    );
    let kept = browser
        .authorize(&app, SHOP, &[(param::PROMPT, prompt::NONE)])
        .await;
    assert!(kept.code().is_some(), "this browser stays signed in");
}

#[tokio::test]
async fn consent_is_asked_once_and_remembered() {
    let app = server(Start {
        consent: true,
        ..Start::default()
    })
    .await;
    let mut browser = Browser::default();
    let scope = [(param::SCOPE, OPENID_PROFILE)];
    let login = browser.authorize(&app, SHOP, &scope).await;
    let asked = browser.sign_in(&app, &login).await;
    assert!(asked.shows(page::CONSENT_BUTTON), "{}", asked.body);
    let granted = browser
        .submit(&app, &asked, &[(page::CONSENT, ACCEPT)])
        .await;
    assert!(granted.code().is_some());

    let again = browser.authorize(&app, SHOP, &scope).await;
    assert!(again.code().is_some(), "the consent is remembered");
}

#[tokio::test]
async fn required_actions_come_before_the_code() {
    let app = server(Start {
        user: UserStart::UpdatePassword,
        ..Start::default()
    })
    .await;
    let mut browser = Browser::default();
    let login = browser
        .authorize(&app, SPA, &[(param::SCOPE, OPENID)])
        .await;
    let asked = browser.sign_in(&app, &login).await;
    assert!(asked.shows(page::UPDATE_PASSWORD), "{}", asked.body);
    let updated = browser
        .submit(
            &app,
            &asked,
            &[
                (page::PASSWORD_NEW, NEW_PASSWORD),
                (page::PASSWORD_CONFIRM, NEW_PASSWORD),
            ],
        )
        .await;
    assert!(updated.code().is_some(), "{}", updated.body);

    let mut other = Browser::default();
    let login = other.authorize(&app, SPA, &[]).await;
    let old = other.sign_in(&app, &login).await;
    assert!(old.code().is_none(), "the old password is gone");
    let new = other
        .submit(
            &app,
            &old,
            &[(page::USERNAME, USERNAME), (page::PASSWORD, NEW_PASSWORD)],
        )
        .await;
    assert!(new.code().is_some());
}

#[tokio::test]
async fn incomplete_profiles_are_completed_before_the_code() {
    let app = server(Start {
        user: UserStart::CompleteProfile,
        ..Start::default()
    })
    .await;
    let mut browser = Browser::default();
    let login = browser
        .authorize(&app, SPA, &[(param::SCOPE, OPENID)])
        .await;
    let asked = browser.sign_in(&app, &login).await;
    assert!(asked.shows(page::LAST_NAME_FIELD), "{}", asked.body);
    assert!(asked.code().is_none());
    let completed = browser
        .submit(
            &app,
            &asked,
            &[
                (attribute::EMAIL, EMAIL),
                (attribute::FIRST_NAME, FIRST_NAME),
                (attribute::LAST_NAME, LAST_NAME),
            ],
        )
        .await;
    assert!(completed.code().is_some(), "{}", completed.body);

    let mut other = Browser::default();
    let login = other.authorize(&app, SPA, &[]).await;
    assert!(
        other.sign_in(&app, &login).await.code().is_some(),
        "the completed profile is not asked for again"
    );
}

#[tokio::test]
async fn back_navigation_shows_the_current_page_and_restart_starts_over() {
    let app = server(Start {
        user: UserStart::UpdatePassword,
        ..Start::default()
    })
    .await;
    let mut browser = Browser::default();
    let login = browser.authorize(&app, SPA, &[]).await;
    let asked = browser.sign_in(&app, &login).await;
    assert!(asked.shows(page::UPDATE_PASSWORD));
    assert!(asked.body.contains(page::RESTART_BUTTON));

    let resubmitted = browser.sign_in(&app, &login).await;
    assert!(
        resubmitted.shows(page::UPDATE_PASSWORD),
        "the login page's form, posted again, shows the current page"
    );

    let restarted = browser
        .submit(&app, &resubmitted, &[(page::RESTART, CHECKED)])
        .await;
    assert!(restarted.shows(page::LOGIN), "{}", restarted.body);
    assert!(!restarted.body.contains(page::RESTART_BUTTON));
    let again = browser.sign_in(&app, &restarted).await;
    assert!(again.shows(page::UPDATE_PASSWORD));
}

#[tokio::test]
async fn higher_levels_ask_only_for_what_the_session_lacks() {
    let app = server(Start {
        step_up: true,
        ..Start::default()
    })
    .await;
    let mut browser = Browser::default();
    let login = browser
        .authorize(
            &app,
            SPA,
            &[(param::SCOPE, OPENID), (param::ACR_VALUES, SILVER)],
        )
        .await;
    assert!(login.shows(page::LOGIN), "{}", login.body);
    let silver = browser.sign_in(&app, &login).await;
    let code = silver.code().expect("the password reaches silver");
    assert_eq!(acr(&app, SPA, &code).await.as_deref(), Some(SILVER));

    let asked = browser
        .authorize(
            &app,
            SHOP,
            &[(param::SCOPE, OPENID), (param::ACR_VALUES, GOLD)],
        )
        .await;
    assert!(
        asked.shows(page::OTP_PAGE),
        "the session has the password, so only the OTP code is asked: {}",
        asked.body
    );
    let gold = browser
        .submit(&app, &asked, &[(page::OTP, &otp_code())])
        .await;
    let code = gold.code().expect("the code reaches gold");
    assert_eq!(acr(&app, SHOP, &code).await.as_deref(), Some(GOLD));
}
