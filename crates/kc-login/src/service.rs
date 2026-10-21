use std::fmt;
use std::net::IpAddr;

use chrono::TimeDelta;
use kc_authn::vocabulary::field;
use kc_authn::{
    ActionsResult, Failure, FlowContext, FlowEngine, FlowResult, Form, LoginRequest, Message, Page,
    RequiredActions, Run,
};
use kc_core::{Dispatch, EventPublisher};
use kc_crypto::{hash_secret, random_token};
use kc_model::realm::RememberMe;
use kc_model::{
    AuthenticationSession, AuthenticationSessionId, AuthorizationRequest, Client, ClientIdentifier,
    EventId, EventKind, LoginEvent, Prompt, Realm, Secret, User, UserId, UserSession,
    UserSessionId,
};
use kc_oidc::authorize::{
    AuthorizationResponse, AuthorizeError, Completion, ResponseTarget, complete, establish_session,
    resolve, validate,
};
use kc_oidc::grant::{decide_device, pending_device};
use kc_oidc::vocabulary::param;
use kc_oidc::{Issuer, Params, Reason};
use kc_storage::TenantTransaction;
use url::Url;

use crate::consent;
use crate::error::{LoginError, LoginResult};
use crate::identity::{identity_cookie, sso_session};
use crate::restart::{restart_cookie, restart_params};
use crate::vocabulary::{BINDING_BYTES, acr, event_error, note};

/// One browser request to a realm.
#[derive(Clone, Copy)]
pub struct Browser<'a> {
    pub tx: &'a dyn TenantTransaction,
    pub realm: &'a Realm,
    pub issuer: Issuer<'a>,
    pub ip_address: Option<IpAddr>,
    /// The binding secret from the browser's authentication cookie.
    pub binding: Option<&'a Secret>,
    /// The browser's identity (single sign-on) cookie.
    pub identity: Option<&'a str>,
    /// The browser's restart cookie.
    pub restart: Option<&'a str>,
}

impl fmt::Debug for Browser<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Browser")
            .field("realm", &self.realm.name)
            .finish_non_exhaustive()
    }
}

/// What the browser is shown next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Render `page`; its form posts the answer for `session`.
    Page {
        page: Page,
        session: AuthenticationSessionId,
    },
    /// Send the authorization response to the client.
    Respond(AuthorizationResponse),
    /// The request cannot go on.
    Error(Message),
    /// The flow failed; the failure names the text to show.
    Failed(Failure),
    /// The user signed in on this browser to approve a device, which can now get its tokens.
    DeviceApproved,
}

/// Cookies to set alongside the outcome.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Cookies {
    /// A new binding secret, when the browser had none.
    pub binding: Option<Secret>,
    /// The identity cookie of the user session the browser is now signed in with.
    pub identity: Option<Identity>,
    /// Lets the login start over with the same request if its session expires.
    pub restart: Option<Identity>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub value: String,
    pub expires_at: kc_model::Timestamp,
    /// Kept beyond the browser session (remember me); otherwise a session cookie.
    pub persistent: bool,
}

#[derive(Debug)]
pub struct Login {
    pub outcome: Outcome,
    pub cookies: Cookies,
    /// Events stored with the login; send them after the transaction committed.
    pub events: Vec<Dispatch>,
}

impl Login {
    fn shown(outcome: Outcome) -> Self {
        Self {
            outcome,
            cookies: Cookies::default(),
            events: Vec::new(),
        }
    }

    #[must_use]
    fn with_event(self, event: Option<Dispatch>) -> Self {
        Self {
            events: self.events.into_iter().chain(event).collect(),
            ..self
        }
    }

    #[must_use]
    fn with_restart(self, (value, expires_at): (String, kc_model::Timestamp)) -> Self {
        Self {
            cookies: Cookies {
                restart: Some(Identity {
                    value,
                    expires_at,
                    persistent: true,
                }),
                ..self.cookies
            },
            ..self
        }
    }

    #[must_use]
    fn with_binding(self, binding: Option<Secret>) -> Self {
        Self {
            cookies: Cookies {
                binding,
                ..self.cookies
            },
            ..self
        }
    }
}

/// Runs browser logins: validates authorization requests, drives the realm's browser flow and
/// the user's required actions, and finishes with an authorization code. Ends single sign-on
/// sessions on RP-initiated logout.
#[derive(Debug, Clone, Default)]
pub struct LoginService {
    engine: FlowEngine,
    actions: RequiredActions,
    events: EventPublisher,
}

impl LoginService {
    pub fn new(engine: FlowEngine, actions: RequiredActions) -> Self {
        Self {
            engine,
            actions,
            events: EventPublisher::default(),
        }
    }

    #[must_use]
    pub fn with_events(self, events: EventPublisher) -> Self {
        Self { events, ..self }
    }

    /// Where login and logout events go.
    pub(crate) fn publisher(&self) -> &EventPublisher {
        &self.events
    }

    /// Stores a login event for `client` and `user` within the request's transaction.
    async fn event(
        &self,
        browser: Browser<'_>,
        client: &Client,
        user: Option<UserId>,
        session: Option<UserSessionId>,
        error: Option<&str>,
    ) -> LoginResult<Dispatch> {
        let event = LoginEvent::new(
            EventId::generate(),
            browser.realm.context(),
            EventKind::Login,
            browser.issuer.now,
        )
        .for_client(client.client_id.clone());
        let event = user.into_iter().fold(event, LoginEvent::for_user);
        let event = session.into_iter().fold(event, LoginEvent::in_session);
        let event = browser
            .ip_address
            .into_iter()
            .fold(event, LoginEvent::from_ip);
        let event = error.into_iter().fold(event, LoginEvent::failed);
        Ok(self
            .events
            .record_login(browser.tx, browser.realm, event)
            .await?)
    }

    /// Starts a login for the authorization request in `params`.
    pub async fn authorize(&self, browser: Browser<'_>, params: &Params) -> LoginResult<Login> {
        let context = browser.realm.context();
        let client = match params
            .get(param::CLIENT_ID)
            .and_then(|id| ClientIdentifier::parse(id).ok())
        {
            Some(id) => browser.tx.clients().get_by_client_id(context, &id).await?,
            None => None,
        };
        let params = match resolve(
            browser.tx,
            browser.realm,
            client.as_ref(),
            params,
            browser.issuer.now,
        )
        .await
        {
            Ok(params) => params,
            Err(err) => return Ok(refused(browser, err)),
        };
        let realm_scopes = browser.tx.client_scopes().list(context).await?;
        let request = match validate(client.as_ref(), realm_scopes, &params) {
            Ok(request) => request,
            Err(err) => return Ok(refused(browser, err)),
        };
        let Some(client) = client else {
            return Ok(Login::shown(Outcome::Error(Message::InvalidRequest)));
        };
        let new_binding = match browser.binding {
            Some(_) => None,
            None => Some(random_token(BINDING_BYTES)?),
        };
        let binding = browser
            .binding
            .or(new_binding.as_ref())
            .map(|secret| hash_secret(secret.expose()))
            .ok_or_else(|| LoginError::internal("no browser binding"))?;
        let sso = sso_session(browser.tx, browser.realm, &browser.issuer, browser.identity).await?;
        let now = browser.issuer.now;
        if request.prompt.contains(&Prompt::None) {
            let target = ResponseTarget::of(&request);
            let session = AuthenticationSession::new(
                AuthenticationSessionId::generate(),
                context,
                binding,
                client.id,
                request,
                now,
                now,
            );
            let login = match sso.filter(|(session_, _)| fresh(session_, &session, now)) {
                Some((sso, user))
                    if consent::missing(browser, &client, &session, &user)
                        .await?
                        .is_empty() =>
                {
                    self.finish(browser, &client, &session, &user, Some(&sso))
                        .await?
                }
                Some(_) => Login::shown(Outcome::Respond(
                    target.error(browser.issuer.url, &Reason::ConsentRequired.into()),
                )),
                None => Login::shown(Outcome::Respond(
                    target.error(browser.issuer.url, &Reason::LoginRequired.into()),
                )),
            };
            return Ok(login.with_binding(new_binding));
        }
        let expires_at = TimeDelta::from_std(browser.realm.tokens.login_timeout)
            .ok()
            .and_then(|timeout| now.checked_add_signed(timeout))
            .unwrap_or(now);
        let session = browser
            .tx
            .authentication_sessions()
            .create(AuthenticationSession::new(
                AuthenticationSessionId::generate(),
                context,
                binding,
                client.id,
                request,
                now,
                expires_at,
            ))
            .await?;
        let login = self.proceed(browser, &client, session, sso, None).await?;
        let restart = restart_cookie(
            &browser.issuer,
            &params,
            TimeDelta::from_std(browser.realm.tokens.login_timeout).unwrap_or_default(),
        )?;
        Ok(login.with_binding(new_binding).with_restart(restart))
    }

    /// Starts a login that approves the device `user_code` names (RFC 8628) instead of
    /// issuing a code.
    pub async fn verify_device(&self, browser: Browser<'_>, user_code: &str) -> LoginResult<Login> {
        let context = browser.realm.context();
        let now = browser.issuer.now;
        let invalid = || Ok(Login::shown(Outcome::Error(Message::InvalidRequest)));
        let Some(device) = pending_device(browser.tx, browser.realm, user_code, now).await? else {
            return invalid();
        };
        let Some(client) = browser
            .tx
            .clients()
            .get(context, device.client_id)
            .await?
            .filter(|client| client.enabled)
        else {
            return invalid();
        };
        let new_binding = match browser.binding {
            Some(_) => None,
            None => Some(random_token(BINDING_BYTES)?),
        };
        let binding = browser
            .binding
            .or(new_binding.as_ref())
            .map(|secret| hash_secret(secret.expose()))
            .ok_or_else(|| LoginError::internal("no browser binding"))?;
        let verification = Url::parse(browser.issuer.url)
            .map_err(|_| LoginError::internal("the issuer is not a URL"))?;
        let expires_at = TimeDelta::from_std(browser.realm.tokens.login_timeout)
            .ok()
            .and_then(|timeout| now.checked_add_signed(timeout))
            .unwrap_or(now);
        let request = AuthorizationRequest {
            scope: device.scope.clone(),
            ..AuthorizationRequest::new(verification)
        };
        let session = AuthenticationSession::new(
            AuthenticationSessionId::generate(),
            context,
            binding,
            client.id,
            request,
            now,
            expires_at,
        );
        let session = browser
            .tx
            .authentication_sessions()
            .create(with_value(session, note::DEVICE_USER_CODE, user_code))
            .await?;
        let sso = sso_session(browser.tx, browser.realm, &browser.issuer, browser.identity).await?;
        let login = self.proceed(browser, &client, session, sso, None).await?;
        Ok(login.with_binding(new_binding))
    }

    async fn approve_device(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: &AuthenticationSession,
        user: &User,
        completion: &Completion<'_>,
        user_code: &str,
    ) -> LoginResult<Login> {
        let user_session = establish_session(completion).await?;
        let decided = decide_device(
            browser.tx,
            browser.realm,
            user_code,
            Some(&user_session),
            browser.issuer.now,
        )
        .await?;
        browser
            .tx
            .authentication_sessions()
            .delete(browser.realm.context(), session.id)
            .await?;
        if !decided {
            return Ok(Login::shown(Outcome::Error(Message::SessionExpired)));
        }
        let event = self
            .event(browser, client, Some(user.id), Some(user_session.id), None)
            .await?;
        Ok(Login {
            outcome: Outcome::DeviceApproved,
            cookies: Cookies {
                binding: None,
                identity: Some(Identity {
                    value: identity_cookie(&browser.issuer, &user_session)?,
                    expires_at: user_session.expires_at,
                    persistent: user_session.remember_me,
                }),
                restart: None,
            },
            events: vec![event],
        })
    }

    /// Continues `session` with the answer to the page it showed.
    pub async fn answer(
        &self,
        browser: Browser<'_>,
        session: AuthenticationSessionId,
        form: Form,
    ) -> LoginResult<Login> {
        let context = browser.realm.context();
        let now = browser.issuer.now;
        let expired = || Ok(Login::shown(Outcome::Error(Message::SessionExpired)));
        let Some(session) = browser
            .tx
            .authentication_sessions()
            .get(context, session, now)
            .await?
        else {
            return match restart_params(&browser.issuer, browser.restart) {
                Some(params) => Box::pin(self.authorize(browser, &params)).await,
                None => expired(),
            };
        };
        let bound = browser
            .binding
            .is_some_and(|secret| kc_crypto::verify_secret(&session.browser, secret.expose()));
        if !bound {
            return expired();
        }
        let Some(client) = browser
            .tx
            .clients()
            .get(context, session.client_id)
            .await?
            .filter(|client| client.enabled)
        else {
            return expired();
        };
        let sso = sso_session(browser.tx, browser.realm, &browser.issuer, browser.identity).await?;
        let remember = matches!(browser.realm.sessions.remember_me, RememberMe::Enabled(_))
            && form.get(field::REMEMBER_ME) == Some(field::CHECKED);
        let session = if remember {
            with_note(session, note::REMEMBER_ME)
        } else {
            session
        };
        self.proceed(browser, &client, session, sso, Some(form))
            .await
    }

    async fn proceed(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: AuthenticationSession,
        sso: Option<(UserSession, User)>,
        answer: Option<Form>,
    ) -> LoginResult<Login> {
        let context = browser.realm.context();
        let request = LoginRequest {
            now: browser.issuer.now,
            ip_address: browser.ip_address,
            sso: sso.as_ref().map(|(session, _)| session.clone()),
        };
        let flow_context = FlowContext {
            tx: browser.tx,
            realm: browser.realm,
            client,
            request: &request,
        };
        let in_actions = session.notes.contains_key(note::ACTIONS_PHASE);
        let (session, user, answer) = if in_actions {
            let user = match session.user_id {
                Some(id) => browser.tx.users().get(context, id).await?,
                None => None,
            };
            let Some(user) = user.filter(|user| user.enabled) else {
                return Ok(Login::shown(Outcome::Error(Message::SessionExpired)));
            };
            (session, user, answer)
        } else {
            let flow_id = client.browser_flow.or(browser.realm.flows.browser);
            let flow = match flow_id {
                Some(id) => browser.tx.authentication_flows().get(context, id).await?,
                None => None,
            }
            .ok_or_else(|| LoginError::internal("the realm has no browser flow"))?;
            let Run {
                session, result, ..
            } = self
                .engine
                .run(flow_context, &flow, session, answer)
                .await?;
            match result {
                FlowResult::Authenticated(user) => {
                    (with_note(session, note::ACTIONS_PHASE), user, None)
                }
                FlowResult::Challenge(page) => {
                    return self.show(browser, client, session, page).await;
                }
                FlowResult::Failed(failure) => {
                    let user = session.user_id;
                    browser.tx.authentication_sessions().update(session).await?;
                    let event = self
                        .event(browser, client, user, None, Some(failure_code(&failure)))
                        .await?;
                    return Ok(Login::shown(Outcome::Failed(failure)).with_event(Some(event)));
                }
            }
        };
        let (session, user, consent_answer) = if session.notes.contains_key(note::CONSENT_PHASE) {
            (session, user, answer)
        } else {
            match self
                .actions
                .run(flow_context, session, user, answer)
                .await?
            {
                ActionsResult::Challenge { session, page, .. } => {
                    return self.show(browser, client, session, page).await;
                }
                ActionsResult::Done { session, user } => (session, user, None),
                ActionsResult::Failed { session, failure } => {
                    let user = session.user_id;
                    browser.tx.authentication_sessions().update(session).await?;
                    let event = self
                        .event(browser, client, user, None, Some(failure_code(&failure)))
                        .await?;
                    return Ok(Login::shown(Outcome::Failed(failure)).with_event(Some(event)));
                }
            }
        };
        self.conclude(browser, client, session, user, sso, consent_answer)
            .await
    }

    /// Asks for missing consent, then finishes the login.
    async fn conclude(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: AuthenticationSession,
        user: User,
        sso: Option<(UserSession, User)>,
        consent_answer: Option<Form>,
    ) -> LoginResult<Login> {
        let context = browser.realm.context();
        let missing = consent::missing(browser, client, &session, &user).await?;
        if !missing.is_empty() {
            let target = ResponseTarget::of(&session.request);
            let refuse = |reason: Reason| {
                Login::shown(Outcome::Respond(
                    target.error(browser.issuer.url, &reason.into()),
                ))
            };
            match consent_answer.as_ref().map(consent::accepted) {
                Some(true) => consent::grant(browser, client, &user, &missing).await?,
                Some(false) => {
                    browser
                        .tx
                        .authentication_sessions()
                        .delete(context, session.id)
                        .await?;
                    return Ok(refuse(Reason::AccessDenied));
                }
                None if session.request.prompt.contains(&Prompt::None) => {
                    return Ok(refuse(Reason::ConsentRequired));
                }
                None => {
                    let page = consent::page(client, &missing);
                    return self
                        .show(
                            browser,
                            client,
                            with_note(session, note::CONSENT_PHASE),
                            page,
                        )
                        .await;
                }
            }
        }
        let session = browser.tx.authentication_sessions().update(session).await?;
        let sso = sso
            .filter(|(sso, _)| sso.user_id == user.id)
            .map(|(sso, _)| sso);
        self.finish(browser, client, &session, &user, sso.as_ref())
            .await
    }

    async fn show(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: AuthenticationSession,
        page: Page,
    ) -> LoginResult<Login> {
        let session = browser
            .tx
            .authentication_sessions()
            .update(with_note(session, note::INTERACTED))
            .await?;
        let event = match rejection(&page) {
            Some(error) => Some(
                self.event(browser, client, session.user_id, None, Some(error))
                    .await?,
            ),
            None => None,
        };
        Ok(Login::shown(Outcome::Page {
            page,
            session: session.id,
        })
        .with_event(event))
    }

    async fn finish(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: &AuthenticationSession,
        user: &User,
        sso: Option<&UserSession>,
    ) -> LoginResult<Login> {
        let reused = sso.is_some() && !session.notes.contains_key(note::INTERACTED);
        let completion = Completion {
            tx: browser.tx,
            realm: browser.realm,
            client,
            session,
            user,
            sso,
            ip_address: browser.ip_address,
            remember_me: session.notes.contains_key(note::REMEMBER_ME),
            acr: Some(if reused { acr::SSO } else { acr::AUTHENTICATED }),
            now: browser.issuer.now,
        };
        if let Some(user_code) = session.notes.get(note::DEVICE_USER_CODE) {
            return self
                .approve_device(browser, client, session, user, &completion, user_code)
                .await;
        }
        let completed = complete(completion).await?;
        let identity = Identity {
            value: identity_cookie(&browser.issuer, &completed.user_session)?,
            expires_at: completed.user_session.expires_at,
            persistent: completed.user_session.remember_me,
        };
        let event = self
            .event(
                browser,
                client,
                Some(user.id),
                Some(completed.user_session.id),
                None,
            )
            .await?;
        Ok(Login {
            outcome: Outcome::Respond(
                completed
                    .target
                    .success(browser.issuer.url, completed.code.expose()),
            ),
            cookies: Cookies {
                binding: None,
                identity: Some(identity),
                restart: None,
            },
            events: vec![event],
        })
    }
}

/// The response to a refused authorization request.
fn refused(browser: Browser<'_>, err: AuthorizeError) -> Login {
    match err {
        AuthorizeError::Show(error) => {
            tracing::debug!(%error, "authorization request refused");
            Login::shown(Outcome::Error(Message::InvalidRequest))
        }
        AuthorizeError::Redirect { target, error } => {
            Login::shown(Outcome::Respond(target.error(browser.issuer.url, &error)))
        }
    }
}

/// The event error for a page that rejected the user's answer.
fn rejection(page: &Page) -> Option<&'static str> {
    match page {
        Page::Login {
            message: Some(Message::InvalidCredentials),
            ..
        }
        | Page::Otp {
            message: Some(Message::InvalidOtp),
        } => Some(event_error::INVALID_CREDENTIALS),
        Page::Login {
            message: Some(Message::AccountDisabled),
            ..
        } => Some(event_error::USER_DISABLED),
        _ => None,
    }
}

fn failure_code(failure: &Failure) -> &'static str {
    match failure {
        Failure::UnknownUser => event_error::UNKNOWN_USER,
        Failure::CredentialSetupRequired => event_error::CREDENTIAL_SETUP_REQUIRED,
        Failure::UserDisabled => event_error::USER_DISABLED,
        Failure::UserLocked => event_error::USER_LOCKED,
        Failure::AccessDenied(_) => event_error::ACCESS_DENIED,
        _ => event_error::NOT_AUTHENTICATED,
    }
}

/// The single sign-on session is recent enough for the request's `max_age`.
fn fresh(sso: &UserSession, session: &AuthenticationSession, now: kc_model::Timestamp) -> bool {
    session.request.max_age.is_none_or(|max_age| {
        TimeDelta::from_std(max_age).is_ok_and(|max_age| now - sso.started_at <= max_age)
    })
}

fn with_value(session: AuthenticationSession, key: &str, value: &str) -> AuthenticationSession {
    AuthenticationSession {
        notes: session
            .notes
            .into_iter()
            .chain([(key.to_owned(), value.to_owned())])
            .collect(),
        ..session
    }
}

fn with_note(session: AuthenticationSession, key: &str) -> AuthenticationSession {
    AuthenticationSession {
        notes: session
            .notes
            .into_iter()
            .chain([(key.to_owned(), note::SET.to_owned())])
            .collect(),
        ..session
    }
}
