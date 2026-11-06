use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use kc_crypto::x509::Certificate;

use chrono::TimeDelta;
use futures::{StreamExt, TryStreamExt, stream};
use kc_authn::component::{RealmActions, RealmSteps};
use kc_authn::level::{Achievement, CredentialLevels, FlowLevels, SsoDecision, Standing};
use kc_authn::vocabulary::{field, note as authn_note};
use kc_authn::{
    ActionEvent, ActionsResult, ActionsRun, AuthError, Failure, FlowContext, FlowEngine,
    FlowResult, Form, LoginRequest, Message, Notification, Page, Redirect, RequiredActions, Run,
    requested_action_shown, requested_action_status,
};
use kc_broker::{Broker, RealmIdpMappers, broker_session, first_login, post_login};
use kc_core::user_profile::ValidatorRegistry;
use kc_core::{Dispatch, EventPublisher, requested_scopes};
use kc_crypto::{HashVerifiers, hash_secret, random_token, verify_secret};
use kc_federation::Federations;
use kc_model::realm::RememberMe;
use kc_model::vocabulary::attribute;
use kc_model::{
    AcrValue, Alias, AuthenticationFlow, AuthenticationLevel, AuthenticationSession,
    AuthenticationSessionId, AuthorizationRequest, BrokerSession, Client, ClientIdentifier,
    ClientScope, EventId, EventKind, Locale, LoginEvent, OidcRequest, OrganizationId, Prompt,
    ProtocolRequest, Quotas, REDACTED, Realm, Secret, SecretHash, StepStatus, StringMap, Timestamp,
    User, UserAgent, UserId, UserSession, UserSessionId,
};
use kc_oidc::authorize::{
    AuthorizationResponse, AuthorizeError, Completion, RequestObjectContext, Responder,
    ResponseTarget, complete, establish_session, resolve, sign_in, validate, with_id_token_hint,
};
use kc_oidc::client_auth::{JwksResolver, NoRemoteJwks};
use kc_oidc::client_policy::{PolicyEvent, enforce};
use kc_oidc::grant::{decide_device, pending_device};
use kc_oidc::logout::{LoggedOut, log_out_session};
use kc_oidc::organization::OrganizationScope;
use kc_oidc::vocabulary::param;
use kc_oidc::{
    GrantedScopes, Issuer, MapperRegistry, OAuthError, OAuthResult, Params, Reason, ScopeRequest,
};
use kc_saml::Received;
use kc_storage::TenantTransaction;
use url::Url;

use crate::action::ActionTokens;
use crate::brokering::Brokering;
use crate::consent;
use crate::ending::{self, Ready};
use crate::error::{LoginError, LoginResult};
use crate::flows::LoginFlow;
use crate::identity::{SsoSecret, sso_session};
use crate::logout;
use crate::mail::{Mail, Outgoing};
use crate::restart::{restart_cookie, restart_params};
use crate::saml;
use crate::step::{FormToken, Freshness, Posted, Step};
use crate::vocabulary::{BINDING_BYTES, event_detail, event_error, field as login_field, note};

/// One browser request to a realm.
#[derive(Clone, Copy)]
pub struct Browser<'a> {
    pub tx: &'a dyn TenantTransaction,
    pub realm: &'a Realm,
    pub issuer: Issuer<'a>,
    pub ip_address: Option<IpAddr>,
    pub user_agent: Option<&'a UserAgent>,
    /// The binding secret from the browser's authentication cookie.
    pub binding: Option<&'a Secret>,
    /// The browser's identity (single sign-on) cookie.
    pub identity: Option<&'a str>,
    /// The browser's restart cookie.
    pub restart: Option<&'a str>,
    /// The locale the user picked on this request (`kc_locale`), one the realm supports.
    pub locale: Option<&'a Locale>,
    /// The browser's TLS client certificate, checked by the server's trust anchors if any.
    pub client_certificate: Option<&'a Certificate>,
    /// How many users the realm's tenant may hold, among others.
    pub quotas: Quotas,
}

impl<'a> Browser<'a> {
    /// Answers the client's authorization request on this browser's realm.
    pub(crate) fn responder(&self) -> Responder<'a> {
        Responder {
            issuer: self.issuer,
            realm: self.realm,
        }
    }
}

/// The refusal of `request` that a client policy did not allow.
fn policy_refusal(request: &AuthorizationRequest, error: OAuthError) -> AuthorizeError {
    match request.oidc() {
        Some(oidc) => AuthorizeError::Redirect {
            target: Box::new(ResponseTarget::of(oidc)),
            error,
        },
        None => AuthorizeError::Show(error),
    }
}

/// The client's answer to `request` refusing it for `reason`: the OpenID Connect error
/// response, or the SAML failure response.
pub(crate) fn refusal_of(
    browser: Browser<'_>,
    client: &Client,
    request: &AuthorizationRequest,
    reason: Reason,
) -> Outcome {
    match &request.protocol {
        ProtocolRequest::OpenIdConnect(oidc) => {
            responded(ResponseTarget::of(oidc).error(&browser.responder(), &reason.into()))
        }
        ProtocolRequest::Saml(saml) => saml::refusal(browser, client, saml, &reason),
    }
}

/// The client's authorization response, or the error page when signing it failed.
pub(crate) fn responded(response: OAuthResult<AuthorizationResponse>) -> Outcome {
    response.map_or_else(
        |error| {
            tracing::error!(%error, "authorization response not signed");
            Outcome::Error(Message::InvalidRequest)
        },
        Outcome::Respond,
    )
}

impl Browser<'_> {
    /// Whether `session` belongs to this browser.
    pub(crate) fn owns(&self, session: &AuthenticationSession) -> bool {
        self.binding
            .is_some_and(|secret| verify_secret(&session.browser, secret.expose()))
    }

    /// The hash of the browser's binding secret, and the new secret when it had none.
    pub(crate) fn binding_hash(&self) -> LoginResult<(SecretHash, Option<Secret>)> {
        let new_binding = match self.binding {
            Some(_) => None,
            None => Some(random_token(BINDING_BYTES)?),
        };
        let hash = self
            .binding
            .or(new_binding.as_ref())
            .map(|secret| hash_secret(secret.expose()))
            .ok_or_else(|| LoginError::internal("no browser binding"))?;
        Ok((hash, new_binding))
    }

    /// When a login that starts now expires.
    pub(crate) fn login_expiry(&self) -> Timestamp {
        let now = self.issuer.now;
        TimeDelta::from_std(self.realm.tokens.login_timeout)
            .ok()
            .and_then(|timeout| now.checked_add_signed(timeout))
            .unwrap_or(now)
    }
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
    /// Render `page`, the page `step` of `session`; its forms post the answer with `token`.
    Page {
        page: Page,
        session: AuthenticationSessionId,
        step: Step,
        token: FormToken,
    },
    /// Send the browser on: the client's authorization response, or a form to an identity
    /// provider.
    Respond(AuthorizationResponse),
    /// The request cannot go on.
    Error(Message),
    /// The flow failed; the failure names the text to show.
    Failed(Failure),
    /// The user signed in on this browser to approve a device, which can now get its tokens.
    DeviceApproved,
    /// Tell the user `message`; `link` leads back to the application.
    Info { message: Message, link: Option<Url> },
    /// Ask whether to open the action link carrying `key` in this browser; the answer posts
    /// `key` back.
    Confirm { key: String },
    /// Send the browser to an identity provider to sign in there.
    Redirect(Url),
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

/// `Debug` redacts the value.
#[derive(Clone, PartialEq, Eq)]
pub struct Identity {
    pub value: String,
    pub expires_at: kc_model::Timestamp,
    /// Kept beyond the browser session (remember me); otherwise a session cookie.
    pub persistent: bool,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("value", &REDACTED)
            .field("expires_at", &self.expires_at)
            .field("persistent", &self.persistent)
            .finish()
    }
}

#[derive(Debug)]
pub struct Login {
    pub outcome: Outcome,
    pub cookies: Cookies,
    /// Events stored with the login; send them after the transaction committed.
    pub events: Vec<Dispatch>,
    /// E-mails to send after the transaction committed.
    pub mails: Vec<Mail>,
    /// The page shows the action the client asked for (`kc_action`), which the user may
    /// cancel.
    pub cancellable: bool,
    /// The page knows the user and offers to start the login over, e.g. as someone else.
    pub restartable: bool,
    /// The page shows one of several ways to authenticate and offers the others
    /// (`try_another_way`).
    pub another_way: bool,
    /// The locales the page prefers, most preferred first: the one the user picked during the
    /// login, their profile's, then those the client asked for (`ui_locales`).
    pub locales: Vec<Locale>,
    /// The flow the page belongs to.
    pub flow: Option<LoginFlow>,
    /// The organization the page's login is for: the one identity-first login found, else the
    /// one the authorization request names.
    pub organization: Option<Alias>,
    /// Sessions the login ended, e.g. to keep within a session limit; tell their clients once
    /// the transaction committed.
    pub logged_out: LoggedOut,
}

impl Login {
    /// The request cannot go on; nothing else happens.
    pub fn error(message: Message) -> Self {
        Self::shown(Outcome::Error(message))
    }

    /// A page sending the browser on with `response`.
    pub fn sending(response: AuthorizationResponse) -> Self {
        Self::shown(Outcome::Respond(response))
    }

    pub(crate) fn shown(outcome: Outcome) -> Self {
        Self {
            outcome,
            cookies: Cookies::default(),
            events: Vec::new(),
            mails: Vec::new(),
            cancellable: false,
            restartable: false,
            another_way: false,
            locales: Vec::new(),
            flow: None,
            organization: None,
            logged_out: LoggedOut::default(),
        }
    }

    /// The login whose page offers the other ways to authenticate when `another_way`.
    #[must_use]
    fn offering_another_way(self, another_way: bool) -> Self {
        Self {
            another_way,
            ..self
        }
    }

    #[must_use]
    pub(crate) fn with_logged_out(self, logged_out: LoggedOut) -> Self {
        Self {
            logged_out: self.logged_out.and(logged_out),
            ..self
        }
    }

    #[must_use]
    pub(crate) fn with_event(self, event: Option<Dispatch>) -> Self {
        self.with_events(event)
    }

    #[must_use]
    pub(crate) fn with_events(self, events: impl IntoIterator<Item = Dispatch>) -> Self {
        Self {
            events: self.events.into_iter().chain(events).collect(),
            ..self
        }
    }

    #[must_use]
    fn with_outgoing(self, outgoing: Vec<Outgoing>) -> Self {
        let (mails, events): (Vec<_>, Vec<_>) = outgoing
            .into_iter()
            .map(|outgoing| (outgoing.mail, outgoing.event))
            .unzip();
        Self {
            events: self.events.into_iter().chain(events).collect(),
            mails: self.mails.into_iter().chain(mails).collect(),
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
    pub(crate) fn with_binding(self, binding: Option<Secret>) -> Self {
        Self {
            cookies: Cookies {
                binding: binding.or(self.cookies.binding),
                ..self.cookies
            },
            ..self
        }
    }
}

/// Runs browser logins: validates authorization requests, drives the realm's flows (browser,
/// registration, credential reset) and the user's required actions, opens action links, and
/// finishes with an authorization code. Ends single sign-on sessions on RP-initiated logout.
#[derive(Debug, Clone, Default)]
pub struct LoginService {
    engine: FlowEngine,
    actions: RequiredActions,
    events: EventPublisher,
    pub(crate) links: ActionTokens,
    pub(crate) broker: Broker,
    validators: ValidatorRegistry,
    federations: Federations,
    verifiers: HashVerifiers,
    client_keys: ClientKeys,
}

/// Fetches the key sets request objects are verified with; without remote access by default.
#[derive(Clone)]
struct ClientKeys(Arc<dyn JwksResolver>);

impl Default for ClientKeys {
    fn default() -> Self {
        Self(Arc::new(NoRemoteJwks))
    }
}

/// What the flows learn of `browser`'s request.
fn login_request(browser: Browser<'_>, sso: Option<&UserSession>) -> LoginResult<LoginRequest> {
    Ok(LoginRequest {
        now: browser.issuer.now,
        ip_address: browser.ip_address,
        sso: sso.cloned(),
        issuer: Url::parse(browser.issuer.url)
            .map_err(|_| LoginError::internal("the issuer is not a URL"))?,
        client_certificate: browser.client_certificate.cloned(),
    })
}

impl fmt::Debug for ClientKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientKeys").finish_non_exhaustive()
    }
}

impl LoginService {
    /// The engine running the realms' flows, with its providers.
    pub fn engine(&self) -> &FlowEngine {
        &self.engine
    }

    /// The required actions users go through, by provider id.
    pub fn actions(&self) -> &RequiredActions {
        &self.actions
    }

    /// With the built-in action links.
    pub fn new(engine: FlowEngine, actions: RequiredActions) -> Self {
        Self {
            engine,
            actions,
            events: EventPublisher::default(),
            links: ActionTokens::built_in(),
            broker: Broker::default(),
            validators: ValidatorRegistry::new(),
            federations: Federations::default(),
            verifiers: HashVerifiers::built_in(),
            client_keys: ClientKeys::default(),
        }
    }

    /// Verifies request objects with remote client key sets fetched through `client_keys`.
    #[must_use]
    pub fn with_client_keys(self, client_keys: Arc<dyn JwksResolver>) -> Self {
        Self {
            client_keys: ClientKeys(client_keys),
            ..self
        }
    }

    /// Signs users in through identity providers with `broker`.
    #[must_use]
    pub fn with_broker(self, broker: Broker) -> Self {
        Self { broker, ..self }
    }

    /// The service also running the identity provider mappers realms install.
    #[must_use]
    pub fn with_realm_idp_mappers(self, realms: Arc<dyn RealmIdpMappers>) -> Self {
        Self {
            broker: self.broker.with_realm_mappers(realms),
            ..self
        }
    }

    /// The service also running the flow steps realms install.
    #[must_use]
    pub fn with_realm_steps(self, realms: Arc<dyn RealmSteps>) -> Self {
        Self {
            engine: self.engine.with_realm_steps(realms),
            ..self
        }
    }

    /// The service also running the required actions realms install.
    #[must_use]
    pub fn with_realm_actions(self, realms: Arc<dyn RealmActions>) -> Self {
        Self {
            actions: self.actions.with_realm_actions(realms),
            ..self
        }
    }

    #[must_use]
    pub fn with_events(self, events: EventPublisher) -> Self {
        Self { events, ..self }
    }

    /// Validates user profiles with `validators`, custom ones included.
    #[must_use]
    pub fn with_validators(self, validators: ValidatorRegistry) -> Self {
        Self { validators, ..self }
    }

    pub(crate) fn validators(&self) -> &ValidatorRegistry {
        &self.validators
    }

    /// The kinds of user federation provider logins find users at.
    pub fn federations(&self) -> &Federations {
        &self.federations
    }

    /// Finds and checks users in the realms' user federation providers through `federations`.
    #[must_use]
    pub fn with_federations(self, federations: Federations) -> Self {
        Self {
            federations,
            ..self
        }
    }

    /// Checks stored passwords with `verifiers`, e.g. besides the built-in ones some for hashes
    /// imported from another system.
    #[must_use]
    pub fn with_password_verifiers(self, verifiers: HashVerifiers) -> Self {
        Self { verifiers, ..self }
    }

    /// What stored passwords are checked with.
    pub fn password_verifiers(&self) -> &HashVerifiers {
        &self.verifiers
    }

    #[must_use]
    pub fn with_action_tokens(self, links: ActionTokens) -> Self {
        Self { links, ..self }
    }

    /// Where login and logout events go.
    pub(crate) fn publisher(&self) -> &EventPublisher {
        &self.events
    }

    /// The `acr` values clients can ask `realm` for: its mapped values, then the levels its
    /// browser flow guards as numbers, single sign-on included.
    pub async fn supported_acr_values(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
    ) -> LoginResult<Vec<AcrValue>> {
        let flow = match realm.flows.browser {
            Some(id) => tx.authentication_flows().get(realm.context(), id).await?,
            None => None,
        };
        let levels = flow
            .map(|flow| self.levels(&flow))
            .transpose()?
            .unwrap_or_default();
        let guarded: Vec<AuthenticationLevel> = levels.levels().collect();
        let numbered = if guarded.is_empty() {
            vec![AuthenticationLevel::AUTHENTICATED]
        } else {
            guarded
        };
        Ok(realm
            .acr_levels
            .values()
            .cloned()
            .chain(
                [AuthenticationLevel::SINGLE_SIGN_ON]
                    .into_iter()
                    .chain(numbered)
                    .map(AcrValue::from),
            )
            .fold(Vec::new(), |values, acr| {
                if values.contains(&acr) {
                    values
                } else {
                    values.into_iter().chain([acr]).collect()
                }
            }))
    }

    /// Stores `events` of `user` at `client`, e.g. those of the required actions they completed,
    /// within the request's transaction.
    pub(crate) async fn record_events(
        &self,
        browser: Browser<'_>,
        client: &Client,
        user: Option<UserId>,
        events: Vec<ActionEvent>,
    ) -> LoginResult<Vec<Dispatch>> {
        let recorded = stream::iter(events).then(|action| {
            let event = LoginEvent::new(
                EventId::generate(),
                browser.realm.context(),
                action.kind,
                browser.issuer.now,
            )
            .for_client(client.client_id.clone());
            let event = action
                .user
                .or(user)
                .into_iter()
                .fold(event, LoginEvent::for_user);
            let event = browser
                .ip_address
                .into_iter()
                .fold(event, LoginEvent::from_ip);
            let event = action
                .details
                .into_iter()
                .fold(event, |event, (key, value)| event.with_detail(key, value));
            self.events.record_login(browser.tx, browser.realm, event)
        });
        Ok(recorded.try_collect().await?)
    }

    /// Records that a login started over from its restart cookie, for the client it is for.
    async fn restarted(
        &self,
        browser: Browser<'_>,
        params: &Params,
    ) -> LoginResult<Option<Dispatch>> {
        let Some(client) = params
            .get(param::CLIENT_ID)
            .and_then(|client| client.parse::<ClientIdentifier>().ok())
        else {
            return Ok(None);
        };
        Ok(Some(
            self.event(
                browser,
                &client,
                EventKind::RestartAuthentication,
                None,
                None,
                None,
            )
            .await?,
        ))
    }

    /// Stores a `kind` event for `client` and `user` within the request's transaction.
    pub(crate) async fn event(
        &self,
        browser: Browser<'_>,
        client: &ClientIdentifier,
        kind: EventKind,
        user: Option<UserId>,
        session: Option<UserSessionId>,
        error: Option<&str>,
    ) -> LoginResult<Dispatch> {
        let event = login_event(browser, client, kind, user, session);
        let event = error.into_iter().fold(event, LoginEvent::failed);
        Ok(self
            .events
            .record_login(browser.tx, browser.realm, event)
            .await?)
    }

    /// Records `join_organization` for each of `organizations`.
    pub(crate) async fn joined(
        &self,
        browser: Browser<'_>,
        client: &ClientIdentifier,
        user: UserId,
        session: Option<UserSessionId>,
        organizations: &[OrganizationId],
    ) -> LoginResult<Vec<Dispatch>> {
        let events = organizations.iter().map(|organization| {
            login_event(
                browser,
                client,
                EventKind::JoinOrganization,
                Some(user),
                session,
            )
            .with_detail(event_detail::ORGANIZATION, organization.to_string())
        });
        Ok(stream::iter(events)
            .then(|event| self.events.record_login(browser.tx, browser.realm, event))
            .try_collect()
            .await?)
    }

    /// A failed login event for `client`.
    pub(crate) async fn failed(
        &self,
        browser: Browser<'_>,
        client: &Client,
        user: Option<UserId>,
        error: &str,
    ) -> LoginResult<Dispatch> {
        self.event(
            browser,
            &client.client_id,
            EventKind::Login,
            user,
            None,
            Some(error),
        )
        .await
    }

    /// The parameters of the authorization request in `params`: pushed, from a request object,
    /// or as sent.
    async fn resolved(
        &self,
        browser: Browser<'_>,
        client: Option<&Client>,
        params: &Params,
    ) -> Result<Params, AuthorizeError> {
        let objects = RequestObjectContext {
            issuer: browser.issuer.url,
            jwks: self.client_keys.0.as_ref(),
            decryption: browser.issuer.keys.decryption(),
            now: browser.issuer.now,
        };
        resolve(browser.tx, browser.realm, client, params, &objects).await
    }

    /// Starts a login for the SAML authentication request `received` carries to the realm's
    /// SAML `endpoint`; an error page when it is refused.
    pub async fn authorize_saml(
        &self,
        browser: Browser<'_>,
        received: &Received,
        endpoint: &str,
    ) -> LoginResult<Login> {
        match saml::requested(browser, received, endpoint).await? {
            Ok((client, request)) => {
                Box::pin(self.begin(browser, client, request, None, None)).await
            }
            Err(message) => Ok(Login::error(message)),
        }
    }

    /// Starts an IdP-initiated login of the SAML provider whose such logins go by `name`, with
    /// `relay_state` for the provider; an error page without such a provider.
    pub async fn authorize_unsolicited(
        &self,
        browser: Browser<'_>,
        name: &Alias,
        relay_state: Option<String>,
    ) -> LoginResult<Login> {
        match saml::unsolicited_request(browser, name, relay_state).await? {
            Some((client, request)) => {
                Box::pin(self.begin(browser, client, request, None, None)).await
            }
            None => Ok(Login::error(Message::InvalidRequest)),
        }
    }

    /// Starts a login for the authorization request in `params`.
    pub async fn authorize(&self, browser: Browser<'_>, params: &Params) -> LoginResult<Login> {
        Box::pin(self.start(browser, params)).await
    }

    async fn start(&self, browser: Browser<'_>, params: &Params) -> LoginResult<Login> {
        let context = browser.realm.context();
        let client = match params
            .get(param::CLIENT_ID)
            .and_then(|id| ClientIdentifier::parse(id).ok())
        {
            Some(id) => browser.tx.clients().get_by_client_id(context, &id).await?,
            None => None,
        };
        let pushed = params.get(param::REQUEST_URI).is_some();
        let params = match self.resolved(browser, client.as_ref(), params).await {
            Ok(params) => params,
            Err(err) => return Ok(refused(browser, err)),
        };
        let realm_scopes = browser.tx.client_scopes().list(context).await?;
        let hint = client
            .as_ref()
            .and_then(|client| organization_hint(client, realm_scopes.clone(), &params));
        let request = match validate(client.as_ref(), realm_scopes, &params) {
            Ok(request) => request,
            Err(err) => return Ok(refused(browser, err)),
        };
        let Some(client) = client else {
            return Ok(Login::shown(Outcome::Error(Message::InvalidRequest)));
        };
        let request = match with_id_token_hint(request, &client, &params, &browser.issuer) {
            Ok(request) => request,
            Err(err) => return Ok(refused(browser, err)),
        };
        let event = PolicyEvent::Authorize {
            client: &client,
            request: &request,
            pushed,
        };
        if let Err(error) = enforce(browser.tx, browser.realm, event).await {
            return Ok(refused(browser, policy_refusal(&request, error)));
        }
        let restart = restart_cookie(
            &browser.issuer,
            &params,
            TimeDelta::from_std(browser.realm.tokens.login_timeout).unwrap_or_default(),
        )?;
        Box::pin(self.begin(browser, client, request, hint, Some(restart))).await
    }

    /// Starts a login answering `request` of `client`: silently for `prompt=none`, else
    /// through the flow; `restart` lets it start over once its session expires.
    async fn begin(
        &self,
        browser: Browser<'_>,
        client: Client,
        request: AuthorizationRequest,
        hint: Option<String>,
        restart: Option<(String, Timestamp)>,
    ) -> LoginResult<Login> {
        let context = browser.realm.context();
        let acr = request.acr.clone().or_defaults(client.default_acr_values());
        let requested_level = match acr.level(client.acr_levels(browser.realm)) {
            Ok(level) => level,
            Err(unknown) => {
                tracing::debug!(acr = %unknown, "essential acr value without a level");
                return Ok(Login::shown(refusal_of(
                    browser,
                    &client,
                    &request,
                    Reason::UnmetAuthenticationRequirements,
                )));
            }
        };
        let request = AuthorizationRequest { acr, ..request };
        let (binding, new_binding) = browser.binding_hash()?;
        let sso = sso_session(
            browser.tx,
            browser.realm,
            browser.issuer.now,
            browser.identity,
        )
        .await?;
        let now = browser.issuer.now;
        let silent = request.prompt.contains(&Prompt::None);
        let registering = request.prompt.contains(&Prompt::Create);
        let expires_at = if silent { now } else { browser.login_expiry() };
        let session = hinted(
            AuthenticationSession::new(
                AuthenticationSessionId::generate(),
                context,
                binding,
                client.id,
                request,
                now,
                expires_at,
            )
            .with_requested_level(requested_level),
            hint,
        );
        if silent {
            let login = Box::pin(self.silently(browser, &client, session, sso)).await?;
            return Ok(login.with_binding(new_binding));
        }
        if registering && !LoginFlow::Registration.allowed(browser.realm) {
            return Ok(Login::error(Message::RegistrationNotAllowed).with_binding(new_binding));
        }
        let session = browser
            .tx
            .authentication_sessions()
            .create(if registering {
                LoginFlow::Registration.restart(session)
            } else {
                session
            })
            .await?;
        let login = self.proceed(browser, &client, session, sso, None).await?;
        Ok(restart
            .into_iter()
            .fold(login.with_binding(new_binding), Login::with_restart))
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
        let (binding, new_binding) = browser.binding_hash()?;
        let verification = Url::parse(browser.issuer.url)
            .map_err(|_| LoginError::internal("the issuer is not a URL"))?;
        let expires_at = browser.login_expiry();
        let request = AuthorizationRequest::new(ProtocolRequest::OpenIdConnect(OidcRequest {
            scope: device.scope.clone(),
            ..OidcRequest::new(verification)
        }));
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
        let sso = sso_session(
            browser.tx,
            browser.realm,
            browser.issuer.now,
            browser.identity,
        )
        .await?;
        let login = self.proceed(browser, &client, session, sso, None).await?;
        Ok(login.with_binding(new_binding))
    }

    async fn approve_device(
        &self,
        browser: Browser<'_>,
        client: &Client,
        completion: &Completion<'_>,
        user_code: &str,
        secret: &SsoSecret,
    ) -> LoginResult<Login> {
        let Completion { session, user, .. } = *completion;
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
            .event(
                browser,
                &client.client_id,
                EventKind::Login,
                Some(user.id),
                Some(user_session.id),
                None,
            )
            .await?;
        Ok(Login {
            outcome: Outcome::DeviceApproved,
            cookies: Cookies {
                binding: None,
                identity: identity_of(browser, &user_session, secret),
                restart: None,
            },
            events: vec![event],
            mails: Vec::new(),
            cancellable: false,
            restartable: false,
            another_way: false,
            locales: Vec::new(),
            flow: None,
            organization: None,
            logged_out: LoggedOut::default(),
        })
    }

    /// Continues `session` with the answer to the page it shows. The browser proves itself by
    /// its binding secret alone, as over the headless API; page forms go through
    /// [`LoginService::answer_page`].
    pub async fn answer(
        &self,
        browser: Browser<'_>,
        session: AuthenticationSessionId,
        form: Form,
    ) -> LoginResult<Login> {
        let (session, client) = match self.resume(browser, session).await? {
            Ok(resumed) => resumed,
            Err(login) => return Ok(login),
        };
        self.answered(browser, &client, session, form).await
    }

    /// Continues `session` with a form `posted` from one of its pages. A form of an earlier
    /// page shows the current one instead; one whose token the session did not issue is
    /// refused. The form may start the login over (`restart`).
    pub async fn answer_page(
        &self,
        browser: Browser<'_>,
        session: AuthenticationSessionId,
        posted: &Posted,
        form: Form,
    ) -> LoginResult<Login> {
        let (session, client) = match self.resume(browser, session).await? {
            Ok(resumed) => resumed,
            Err(login) => return Ok(login),
        };
        match posted.freshness(&session) {
            Freshness::Forged => Ok(Login::error(Message::InvalidRequest)),
            Freshness::Stale => self.again(browser, &client, session).await,
            Freshness::Current if form.get(login_field::RESTART).is_some() => {
                Box::pin(self.restart(browser, &client, session)).await
            }
            Freshness::Current => {
                let form = form.without(login_field::FORM_TOKEN);
                self.answered(browser, &client, session, form).await
            }
        }
    }

    /// Shows the page `session` is at.
    pub async fn current(
        &self,
        browser: Browser<'_>,
        session: AuthenticationSessionId,
    ) -> LoginResult<Login> {
        match self.resume(browser, session).await? {
            Ok((session, client)) => self.again(browser, &client, session).await,
            Err(login) => Ok(login),
        }
    }

    /// The page `session` is at, shown again.
    async fn again(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: AuthenticationSession,
    ) -> LoginResult<Login> {
        let sso = sso_session(
            browser.tx,
            browser.realm,
            browser.issuer.now,
            browser.identity,
        )
        .await?;
        self.proceed(browser, client, session, sso, None).await
    }

    /// Starts the login of `session` over in the browser flow, forgetting the user it knew.
    async fn restart(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: AuthenticationSession,
    ) -> LoginResult<Login> {
        let user = session.user_id;
        let event = self
            .event(
                browser,
                &client.client_id,
                EventKind::RestartAuthentication,
                user,
                None,
                None,
            )
            .await?;
        let login = self
            .again(browser, client, LoginFlow::Browser.restart(session))
            .await?;
        Ok(login.with_event(Some(event)))
    }

    async fn answered(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: AuthenticationSession,
        form: Form,
    ) -> LoginResult<Login> {
        let sso = sso_session(
            browser.tx,
            browser.realm,
            browser.issuer.now,
            browser.identity,
        )
        .await?;
        let remember = matches!(browser.realm.sessions.remember_me, RememberMe::Enabled(_))
            && form.get(field::REMEMBER_ME) == Some(field::CHECKED);
        let session = if remember {
            with_note(session, note::REMEMBER_ME)
        } else {
            session
        };
        self.proceed(browser, client, session, sso, Some(form))
            .await
    }

    /// Shows the current page of `session` when it runs `flow`; otherwise starts `flow` over
    /// for it, when the realm lets users switch to it.
    pub async fn switch(
        &self,
        browser: Browser<'_>,
        session: AuthenticationSessionId,
        flow: LoginFlow,
    ) -> LoginResult<Login> {
        let (session, client) = match self.resume(browser, session).await? {
            Ok(resumed) => resumed,
            Err(login) => return Ok(login),
        };
        if !flow.allowed(browser.realm) {
            return Ok(Login::shown(Outcome::Error(Message::InvalidRequest)));
        }
        let session = if LoginFlow::of(&session) == flow {
            session
        } else {
            flow.restart(session)
        };
        let sso = sso_session(
            browser.tx,
            browser.realm,
            browser.issuer.now,
            browser.identity,
        )
        .await?;
        self.proceed(browser, &client, session, sso, None).await
    }

    /// The live session `id` of this browser and its enabled client; otherwise the login the
    /// browser goes on with: a fresh one from the restart cookie, or the expiry page.
    pub(crate) async fn resume(
        &self,
        browser: Browser<'_>,
        id: AuthenticationSessionId,
    ) -> LoginResult<Result<(AuthenticationSession, Client), Login>> {
        let context = browser.realm.context();
        let expired = || Ok(Err(Login::shown(Outcome::Error(Message::SessionExpired))));
        let Some(session) = browser
            .tx
            .authentication_sessions()
            .get(context, id, browser.issuer.now)
            .await?
        else {
            return match restart_params(&browser.issuer, browser.restart) {
                Some(params) => {
                    let login = Box::pin(self.authorize(browser, &params)).await?;
                    let event = self.restarted(browser, &params).await?;
                    Ok(Err(login.with_event(event)))
                }
                None => expired(),
            };
        };
        if !browser.owns(&session) {
            return expired();
        }
        match browser
            .tx
            .clients()
            .get(context, session.client_id)
            .await?
            .filter(|client| client.enabled)
        {
            Some(client) => Ok(Ok((session, client))),
            None => expired(),
        }
    }

    pub(crate) async fn proceed(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: AuthenticationSession,
        sso: Option<(UserSession, User)>,
        answer: Option<Form>,
    ) -> LoginResult<Login> {
        let request = login_request(browser, sso.as_ref().map(|(session, _)| session))?;
        let scopes = requested_scopes(
            browser.tx,
            browser.realm.context(),
            client,
            session.request.scope(),
        )
        .await?;
        let flow_context = FlowContext {
            tx: browser.tx,
            realm: browser.realm,
            client,
            request: &request,
            scopes: &scopes,
            validators: &self.validators,
            federation: &self.federations,
            verifiers: &self.verifiers,
            quotas: browser.quotas,
        };
        let Identified {
            session,
            user,
            answer,
            events: identified,
            logged_out,
        } = match Box::pin(self.identify(browser, flow_context, session, answer)).await? {
            Ok(identified) => identified,
            Err(login) => return Ok(login),
        };
        let ending = ending::of(&session);
        let (session, user, answer, recorded) = if ending.answering(&session) {
            (session, user, answer, Vec::new())
        } else {
            let standing = self.standing(browser, flow_context, &session).await?;
            let user_id = user.id;
            let ActionsRun { result, events } = self
                .actions
                .run(flow_context, &standing, session, user, answer)
                .await?;
            let recorded = self
                .record_events(browser, client, Some(user_id), events)
                .await?;
            let continued = match result {
                ActionsResult::Done { session, user } => Ok((session, user)),
                ActionsResult::Challenge {
                    session,
                    page,
                    notifications,
                } => Err(self
                    .show(browser, client, session, page, notifications)
                    .await?),
                ActionsResult::Failed { session, failure } => {
                    Err(self.fail(browser, client, session, failure).await?)
                }
                ActionsResult::Redirect {
                    session,
                    redirect: Redirect::IdentityProvider(alias),
                } => Err(
                    Box::pin(self.redirect_to_provider(browser, client, session, &alias)).await?,
                ),
                ActionsResult::Redirect { .. } => {
                    Err(Login::shown(Outcome::Error(Message::AuthenticationFailed)))
                }
                ActionsResult::Ended {
                    session,
                    user,
                    message,
                } => Err(self
                    .end_signed_out(browser, client, &session, &user, message)
                    .await?),
            };
            match continued {
                Ok((session, user)) => (session, user, None, recorded),
                Err(login) => {
                    return Ok(login
                        .with_events(identified)
                        .with_events(recorded)
                        .with_logged_out(logged_out));
                }
            }
        };
        let ready = Ready {
            browser,
            client,
            session,
            user,
            sso,
            answer,
        };
        let login = Box::pin(ending.end(self, ready)).await?;
        Ok(login
            .with_events(identified)
            .with_events(recorded)
            .with_logged_out(logged_out))
    }

    /// What the login proved: the level it reached in the client's browser flow, and the
    /// levels that flow checks credentials at.
    async fn standing(
        &self,
        browser: Browser<'_>,
        ctx: FlowContext<'_>,
        session: &AuthenticationSession,
    ) -> LoginResult<Standing> {
        let flow = self.flow(browser, ctx.client, LoginFlow::Browser).await?;
        let levels = self.levels(&flow)?;
        let credentials =
            CredentialLevels::of(&flow, self.engine.registry()).map_err(AuthError::from)?;
        Ok(Standing {
            reached: Achievement::of(&levels, ctx.request.sso.as_ref(), session, ctx.request.now)
                .level,
            credentials,
        })
    }

    /// Ends a login whose user is gone: drops the authentication session and the user's
    /// sessions, and tells the browser `message`, linking to the client's home page.
    async fn end_signed_out(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: &AuthenticationSession,
        user: &User,
        message: Message,
    ) -> LoginResult<Login> {
        let realm = browser.realm.context();
        browser
            .tx
            .authentication_sessions()
            .delete(realm, session.id)
            .await?;
        browser
            .tx
            .user_sessions()
            .delete_for_user(realm, user.id, None)
            .await?;
        Ok(Login::shown(Outcome::Info {
            message,
            link: client.root_url.clone(),
        }))
    }

    /// The user the session identified: in the required actions phase the one it names, else
    /// the one its flow identifies; otherwise the login the browser goes on with.
    async fn identify(
        &self,
        browser: Browser<'_>,
        ctx: FlowContext<'_>,
        session: AuthenticationSession,
        answer: Option<Form>,
    ) -> LoginResult<Result<Identified, Login>> {
        let context = browser.realm.context();
        if session.notes.contains_key(note::ACTIONS_PHASE) {
            let user = match session.user_id {
                Some(id) => browser.tx.users().get(context, id).await?,
                None => None,
            };
            return Ok(match user.filter(|user| user.enabled) {
                Some(user) => Ok(Identified {
                    session,
                    user,
                    answer,
                    events: Vec::new(),
                    logged_out: LoggedOut::default(),
                }),
                None => Err(Login::shown(Outcome::Error(Message::SessionExpired))),
            });
        }
        let login_flow = LoginFlow::of(&session);
        let brokering = Brokering::of(&session);
        let flow = match &brokering {
            Some(Brokering::FirstLogin(first)) => {
                self.first_broker_login_flow(browser, &first.identity.provider)
                    .await?
            }
            Some(Brokering::PostLogin(provider)) => {
                self.post_broker_login_flow(browser, provider).await?
            }
            None => self.flow(browser, ctx.client, login_flow).await?,
        };
        let Run {
            session,
            result,
            notifications,
            events,
            ending,
            another_way,
            rejected,
        } = match brokering {
            Some(Brokering::PostLogin(_)) => {
                self.engine.confirm(ctx, &flow, session, answer).await?
            }
            _ => self.engine.run(ctx, &flow, session, answer).await?,
        };
        let recorded = self
            .record_events(browser, ctx.client, session.user_id, events)
            .await?;
        let ended = end_sessions(browser, ending).await?;
        let identified = async {
            match (result, brokering) {
                (FlowResult::Authenticated(user), Some(brokering)) => {
                    Box::pin(self.brokered(browser, ctx, session, brokering, user)).await
                }
                (FlowResult::Authenticated(user), None) => {
                    self.authenticated(browser, ctx, &flow, session, user).await
                }
                (FlowResult::Challenge(page), _) => self
                    .show_rejecting(browser, ctx.client, session, page, notifications, rejected)
                    .await
                    .map(|login| login.offering_another_way(another_way))
                    .map(Err),
                (FlowResult::Redirect(Redirect::IdentityProvider(alias)), _) => {
                    Box::pin(self.redirect_to_provider(browser, ctx.client, session, &alias))
                        .await
                        .map(Err)
                }
                (FlowResult::Redirect(_), _) => Ok(Err(Login::shown(Outcome::Error(
                    Message::AuthenticationFailed,
                )))),
                (FlowResult::Failed(failure), _) => self
                    .fail(browser, ctx.client, session, failure)
                    .await
                    .map(Err),
            }
        }
        .await?;
        Ok(match identified {
            Ok(identified) => Ok(Identified {
                events: recorded.into_iter().chain(identified.events).collect(),
                logged_out: ended.and(identified.logged_out),
                ..identified
            }),
            Err(login) => Err(login.with_events(recorded).with_logged_out(ended)),
        })
    }

    /// The user the login's own flow authenticated, unless the login falls short of the level
    /// the client asked for; records the flow's event (e.g. a registration).
    async fn authenticated(
        &self,
        browser: Browser<'_>,
        ctx: FlowContext<'_>,
        flow: &AuthenticationFlow,
        session: AuthenticationSession,
        user: User,
    ) -> LoginResult<Result<Identified, Login>> {
        if !user.enabled {
            return self
                .fail(browser, ctx.client, session, Failure::UserDisabled)
                .await
                .map(Err);
        }
        let levels = self.levels(flow)?;
        let achieved =
            Achievement::of(&levels, ctx.request.sso.as_ref(), &session, ctx.request.now);
        if falls_short(&session, &achieved) {
            return self.unmet(browser, ctx.client, &session).await.map(Err);
        }
        let event = match LoginFlow::of(&session).event() {
            Some(kind) => Some(
                self.event(
                    browser,
                    &ctx.client.client_id,
                    kind,
                    Some(user.id),
                    None,
                    None,
                )
                .await?,
            ),
            None => None,
        };
        Ok(Ok(Identified {
            session: with_note(session, note::ACTIONS_PHASE),
            user,
            answer: None,
            events: event.into_iter().collect(),
            logged_out: LoggedOut::default(),
        }))
    }

    /// The user a brokering flow identified, once the flow's work is completed; a post broker
    /// login flow may follow the first broker login.
    async fn brokered(
        &self,
        browser: Browser<'_>,
        ctx: FlowContext<'_>,
        session: AuthenticationSession,
        brokering: Brokering,
        user: User,
    ) -> LoginResult<Result<Identified, Login>> {
        let completed = match brokering {
            Brokering::FirstLogin(started) => {
                let first = first_login(&session).unwrap_or(*started);
                self.complete_first_login(browser, ctx.client, session, &first, user)
                    .await?
            }
            Brokering::PostLogin(_) => {
                self.complete_post_login(browser, ctx.client, session, user)
                    .await?
            }
        };
        match completed {
            Ok((session, _, events)) if post_login(&session).is_some() => Ok(
                match Box::pin(self.identify(browser, ctx, session, None)).await? {
                    Ok(identified) => Ok(Identified {
                        events: events.into_iter().chain(identified.events).collect(),
                        ..identified
                    }),
                    Err(login) => Err(login.with_events(events)),
                },
            ),
            Ok((session, user, events)) => Ok(Ok(Identified {
                session,
                user,
                answer: None,
                events,
                logged_out: LoggedOut::default(),
            })),
            Err(login) => Ok(Err(login)),
        }
    }

    /// The realm flow `login_flow` runs for `client`.
    async fn flow(
        &self,
        browser: Browser<'_>,
        client: &Client,
        login_flow: LoginFlow,
    ) -> LoginResult<AuthenticationFlow> {
        match login_flow.flow_id(browser.realm, client) {
            Some(id) => {
                browser
                    .tx
                    .authentication_flows()
                    .get(browser.realm.context(), id)
                    .await?
            }
            None => None,
        }
        .ok_or_else(|| LoginError::internal("the realm lacks the session's flow"))
    }

    /// The levels of authentication `flow` guards.
    fn levels(&self, flow: &AuthenticationFlow) -> LoginResult<FlowLevels> {
        Ok(FlowLevels::of(flow, self.engine.registry()).map_err(AuthError::from)?)
    }

    /// Answers a request with `prompt=none` from the single sign-on session alone.
    async fn silently(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: AuthenticationSession,
        sso: Option<(UserSession, User)>,
    ) -> LoginResult<Login> {
        let request = session.request.clone();
        let refuse = |reason: Reason| Login::shown(refusal_of(browser, client, &request, reason));
        let Some((sso, user)) = sso else {
            return Ok(refuse(Reason::LoginRequired));
        };
        let flow = self.flow(browser, client, LoginFlow::Browser).await?;
        let levels = self.levels(&flow)?;
        let now = browser.issuer.now;
        match SsoDecision::of(
            &session.request,
            session.requested_level,
            &sso,
            &levels,
            now,
        ) {
            SsoDecision::Reauthenticate => return Ok(refuse(Reason::LoginRequired)),
            SsoDecision::StepUp { .. } => {
                return Ok(refuse(Reason::UnmetAuthenticationRequirements));
            }
            SsoDecision::Reuse => {}
        }
        let session = AuthenticationSession {
            user_id: Some(user.id),
            ..session
        };
        if falls_short(
            &session,
            &Achievement::of(&levels, Some(&sso), &session, now),
        ) {
            return Ok(refuse(Reason::UnmetAuthenticationRequirements));
        }
        if !consent::missing(browser, client, &session, &user)
            .await?
            .is_empty()
        {
            return Ok(refuse(Reason::ConsentRequired));
        }
        self.finish(browser, client, &session, &user, Some(&sso))
            .await
    }

    /// Ends a login that cannot reach the essential level the client asked for.
    async fn unmet(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: &AuthenticationSession,
    ) -> LoginResult<Login> {
        browser
            .tx
            .authentication_sessions()
            .delete(browser.realm.context(), session.id)
            .await?;
        let event = self
            .failed(
                browser,
                client,
                session.user_id,
                event_error::UNMET_AUTHENTICATION_REQUIREMENTS,
            )
            .await?;
        Ok(Login::shown(refusal_of(
            browser,
            client,
            &session.request,
            Reason::UnmetAuthenticationRequirements,
        ))
        .with_event(Some(event)))
    }

    /// Ends the login with `failure`, recorded as a failed login.
    pub(crate) async fn fail(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: AuthenticationSession,
        failure: Failure,
    ) -> LoginResult<Login> {
        let user = session.user_id;
        browser.tx.authentication_sessions().update(session).await?;
        let event = self
            .failed(browser, client, user, failure_code(&failure))
            .await?;
        Ok(Login::shown(Outcome::Failed(failure)).with_event(Some(event)))
    }

    /// Finishes the login once the questions before answering the client are settled.
    pub(crate) async fn conclude(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: AuthenticationSession,
        user: User,
        sso: Option<(UserSession, User)>,
    ) -> LoginResult<Login> {
        let session = browser.tx.authentication_sessions().update(session).await?;
        let sso = sso
            .filter(|(sso, _)| sso.user_id == user.id)
            .map(|(sso, _)| sso);
        self.finish(browser, client, &session, &user, sso.as_ref())
            .await
    }

    /// Shows `page` and sends the e-mails `notifications` ask for.
    pub(crate) async fn show(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: AuthenticationSession,
        page: Page,
        notifications: Vec<Notification>,
    ) -> LoginResult<Login> {
        self.show_rejecting(browser, client, session, page, notifications, None)
            .await
    }

    /// Like [`LoginService::show`]; a failed login's event names `rejected`, the user a
    /// rejected answer was given for, when the session has no user.
    async fn show_rejecting(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: AuthenticationSession,
        page: Page,
        notifications: Vec<Notification>,
        rejected: Option<UserId>,
    ) -> LoginResult<Login> {
        let session = match browser.locale {
            Some(locale) => with_value(session, authn_note::LOCALE, locale.as_str()),
            None => session,
        };
        let session = browser.tx.authentication_sessions().update(session).await?;
        let event = match rejection(&page) {
            Some(error) => {
                let user = session.user_id.or(rejected);
                Some(self.failed(browser, client, user, error).await?)
            }
            None => None,
        };
        let outgoing = self
            .outgoing(browser, client, &session, notifications)
            .await?;
        let step = Step::of(&session);
        Ok(Login {
            cancellable: requested_action_shown(&session),
            restartable: restartable(&session),
            another_way: false,
            locales: preferred_locales(browser, &session).await?,
            flow: Some(LoginFlow::of(&session)),
            organization: organization_of(&session),
            ..Login::shown(Outcome::Page {
                page,
                session: session.id,
                step,
                token: FormToken::of(&session, step),
            })
        }
        .with_event(event)
        .with_outgoing(outgoing))
    }

    async fn finish(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: &AuthenticationSession,
        user: &User,
        sso: Option<&UserSession>,
    ) -> LoginResult<Login> {
        let signing = self.signing(browser, client, session, sso).await?;
        let secret = SsoSecret::generate()?;
        let completion = signing.completion(browser, client, session, user, sso, secret.hash());
        if let Some(user_code) = session.notes.get(note::DEVICE_USER_CODE) {
            return self
                .approve_device(browser, client, &completion, user_code, &secret)
                .await;
        }
        let (user_session, outcome) = if let Some(request) = session.request.saml() {
            let named = saml::named(browser, client, request, user)?;
            let notes: StringMap = signing
                .notes
                .clone()
                .into_iter()
                .chain(named.as_ref().ok().into_iter().flat_map(saml::noted))
                .collect();
            let completion = Completion {
                notes: &notes,
                ..completion
            };
            let signed = sign_in(&completion, &request.consumer, None).await?;
            browser
                .tx
                .authentication_sessions()
                .delete(browser.realm.context(), session.id)
                .await?;
            let outcome = match named {
                Ok(name_id) => {
                    let signed_user = saml::SignedUser {
                        signed: &signed,
                        user,
                        acr: signing.acr.as_str(),
                        notes: &notes,
                        name_id: &name_id,
                    };
                    saml::answer(browser, client, request, signed_user).await?
                }
                Err(failure) => failure,
            };
            (signed.user_session, outcome)
        } else {
            let completed = complete(completion).await?;
            let action = session
                .request
                .action
                .as_ref()
                .zip(requested_action_status(session));
            let reported = action.map_or_else(Vec::new, |(action, status)| {
                vec![
                    (param::ACTION, action.alias.to_string()),
                    (param::ACTION_STATUS, status.as_str().to_owned()),
                ]
            });
            let outcome = responded(completed.target.success_with(
                &browser.responder(),
                completed.code.expose(),
                reported,
            ));
            (completed.user_session, outcome)
        };
        let identity = identity_of(browser, &user_session, &secret);
        let event = self
            .event(
                browser,
                &client.client_id,
                EventKind::Login,
                Some(user.id),
                Some(user_session.id),
                None,
            )
            .await?;
        Ok(Login {
            outcome,
            cookies: Cookies {
                binding: None,
                identity,
                restart: None,
            },
            events: vec![event],
            mails: Vec::new(),
            cancellable: false,
            restartable: false,
            another_way: false,
            locales: Vec::new(),
            flow: None,
            organization: None,
            logged_out: LoggedOut::default(),
        })
    }
}

/// What signing the browser in at the end of a login records: the levels the login reached,
/// the ACR they map to, and the identity provider session it came through.
struct Signing {
    achieved: Achievement,
    acr: AcrValue,
    broker: Option<BrokerSession>,
    /// The login's notes its client session keeps.
    notes: StringMap,
}

impl Signing {
    fn completion<'a>(
        &'a self,
        browser: Browser<'a>,
        client: &'a Client,
        session: &'a AuthenticationSession,
        user: &'a User,
        sso: Option<&'a UserSession>,
        cookie: &'a SecretHash,
    ) -> Completion<'a> {
        Completion {
            tx: browser.tx,
            realm: browser.realm,
            client,
            session,
            user,
            sso,
            ip_address: browser.ip_address,
            user_agent: browser.user_agent,
            remember_me: session.notes.contains_key(note::REMEMBER_ME),
            sign_in: &self.achieved.sign_in,
            acr: Some(self.acr.as_str()),
            broker: self.broker.as_ref(),
            notes: &self.notes,
            user_session_notes: &session.user_session_notes,
            browser: cookie,
            now: browser.issuer.now,
        }
    }
}

impl LoginService {
    async fn signing(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: &AuthenticationSession,
        sso: Option<&UserSession>,
    ) -> LoginResult<Signing> {
        let flow = self.flow(browser, client, LoginFlow::of(session)).await?;
        let achieved = Achievement::of(&self.levels(&flow)?, sso, session, browser.issuer.now);
        let acr = client
            .acr_levels(browser.realm)
            .acr_of(achieved.level, session.request.acr.values());
        Ok(Signing {
            achieved,
            acr,
            broker: broker_session(session),
            notes: session
                .notes
                .iter()
                .filter(|(key, _)| note::FOR_CLIENT_SESSION.contains(&key.as_str()))
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
        })
    }

    /// Signs the browser in as `user` without answering the client and ends the authentication
    /// session: the single sign-on session, refreshed or new, and the cookie naming it.
    pub(crate) async fn sign_in(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: &AuthenticationSession,
        user: &User,
        sso: Option<&UserSession>,
    ) -> LoginResult<(UserSession, Option<Identity>)> {
        let signing = self.signing(browser, client, session, sso).await?;
        let secret = SsoSecret::generate()?;
        let user_session = establish_session(&signing.completion(
            browser,
            client,
            session,
            user,
            sso,
            secret.hash(),
        ))
        .await?;
        browser
            .tx
            .authentication_sessions()
            .delete(browser.realm.context(), session.id)
            .await?;
        let identity = identity_of(browser, &user_session, &secret);
        Ok((user_session, identity))
    }
}

/// The alias of the one organization the request's organization scope names, which
/// identity-first login routes by.
fn organization_hint(
    client: &Client,
    realm_scopes: Vec<ClientScope>,
    params: &Params,
) -> Option<String> {
    let request = ScopeRequest::parse(params.get(param::SCOPE));
    let granted = GrantedScopes::grant(client, realm_scopes, &request).ok()?;
    OrganizationScope::of(&granted, &request)?
        .named()
        .map(str::to_owned)
}

fn hinted(session: AuthenticationSession, hint: Option<String>) -> AuthenticationSession {
    match hint {
        Some(alias) => with_value(session, authn_note::ORGANIZATION_HINT, &alias),
        None => session,
    }
}

/// The organization the login of `session` is for, by alias.
fn organization_of(session: &AuthenticationSession) -> Option<Alias> {
    [authn_note::ORGANIZATION, authn_note::ORGANIZATION_HINT]
        .into_iter()
        .find_map(|note| session.notes.get(note))
        .and_then(|alias| Alias::parse(alias).ok())
}

/// Whether the page of `session` offers to start the login over: the browser flow got past one
/// of its pages. Unknown users get as far as known ones, so the offer reveals nothing about
/// them.
fn restartable(session: &AuthenticationSession) -> bool {
    LoginFlow::of(session) == LoginFlow::Browser
        && session
            .progress
            .statuses
            .values()
            .any(|status| *status == StepStatus::Success)
}

/// The single sign-on cookie of the browser signed in with `user_session`: carrying `secret`
/// for a new session, else the browser's own.
fn identity_of(
    browser: Browser<'_>,
    user_session: &UserSession,
    secret: &SsoSecret,
) -> Option<Identity> {
    secret
        .cookie(user_session, browser.identity)
        .map(|cookie| Identity {
            value: cookie.value(),
            expires_at: user_session.expires_at,
            persistent: user_session.remember_me,
        })
}

/// A session whose user is known, the answer still to process, and the event of identifying
/// the user.
struct Identified {
    session: AuthenticationSession,
    user: User,
    answer: Option<Form>,
    events: Vec<Dispatch>,
    /// Sessions the flow ended.
    logged_out: LoggedOut,
}

/// An event of `kind` in the request's realm, for `client`, from the browser's address.
fn login_event(
    browser: Browser<'_>,
    client: &ClientIdentifier,
    kind: EventKind,
    user: Option<UserId>,
    session: Option<UserSessionId>,
) -> LoginEvent {
    let event = LoginEvent::new(
        EventId::generate(),
        browser.realm.context(),
        kind,
        browser.issuer.now,
    )
    .for_client(client.clone());
    let event = user.into_iter().fold(event, LoginEvent::for_user);
    let event = session.into_iter().fold(event, LoginEvent::in_session);
    browser
        .ip_address
        .into_iter()
        .fold(event, LoginEvent::from_ip)
}

/// The response to a refused authorization request.
fn refused(browser: Browser<'_>, err: AuthorizeError) -> Login {
    match err {
        AuthorizeError::Show(error) => {
            tracing::debug!(%error, "authorization request refused");
            Login::shown(Outcome::Error(Message::InvalidRequest))
        }
        AuthorizeError::Redirect { target, error } => {
            Login::shown(responded(target.error(&browser.responder(), &error)))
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
            ..
        }
        | Page::RecoveryCode {
            message: Some(Message::InvalidRecoveryCode),
        }
        | Page::Login {
            message: Some(Message::InvalidWebAuthn),
            ..
        }
        | Page::Username {
            message: Some(Message::InvalidWebAuthn),
            ..
        }
        | Page::SecurityKey {
            message: Some(Message::InvalidWebAuthn),
            ..
        }
        | Page::Passkey {
            message: Some(Message::InvalidWebAuthn),
            ..
        } => Some(event_error::INVALID_CREDENTIALS),
        Page::Login {
            message: Some(Message::AccountDisabled),
            ..
        }
        | Page::Username {
            message: Some(Message::AccountDisabled),
            ..
        }
        | Page::Passkey {
            message: Some(Message::AccountDisabled),
            ..
        } => Some(event_error::USER_DISABLED),
        _ => None,
    }
}

pub(crate) fn failure_code(failure: &Failure) -> &'static str {
    match failure {
        Failure::UnknownUser => event_error::UNKNOWN_USER,
        Failure::CredentialSetupRequired => event_error::CREDENTIAL_SETUP_REQUIRED,
        Failure::UserDisabled => event_error::USER_DISABLED,
        Failure::UserLocked => event_error::USER_LOCKED,
        Failure::AccessDenied(_) => event_error::ACCESS_DENIED,
        _ => event_error::NOT_AUTHENTICATED,
    }
}

/// The login reached less than the essential level its client asked for.
fn falls_short(session: &AuthenticationSession, achieved: &Achievement) -> bool {
    session
        .requested_level
        .is_some_and(|requested| requested.unmet_by(achieved.level))
}

pub(crate) fn with_value(
    session: AuthenticationSession,
    key: &str,
    value: &str,
) -> AuthenticationSession {
    AuthenticationSession {
        notes: session
            .notes
            .into_iter()
            .chain([(key.to_owned(), value.to_owned())])
            .collect(),
        ..session
    }
}

pub(crate) fn with_note(session: AuthenticationSession, key: &str) -> AuthenticationSession {
    with_value(session, key, note::SET)
}

/// Ends the sessions the flow's steps asked to end, e.g. to keep within a session limit.
async fn end_sessions(
    browser: Browser<'_>,
    sessions: Vec<UserSessionId>,
) -> LoginResult<LoggedOut> {
    let registry = MapperRegistry::default();
    let ctx = logout::endpoint(browser, &registry);
    let ctx = &ctx;
    Ok(stream::iter(sessions)
        .then(|session| log_out_session(ctx, session))
        .try_fold(LoggedOut::default(), |all, ended| async move {
            Ok(all.and(ended))
        })
        .await?)
}

/// The locales the pages of `session` prefer, most preferred first: the one the user picked
/// during the login, their profile's, then those the client asked for (`ui_locales`).
async fn preferred_locales(
    browser: Browser<'_>,
    session: &AuthenticationSession,
) -> LoginResult<Vec<Locale>> {
    let picked = session
        .notes
        .get(authn_note::LOCALE)
        .and_then(|tag| Locale::parse(tag).ok());
    let user = match session.user_id {
        Some(id) => browser.tx.users().get(browser.realm.context(), id).await?,
        None => None,
    };
    let profile = user
        .as_ref()
        .and_then(|user| user.attribute(attribute::LOCALE))
        .and_then(|tag| Locale::parse(tag).ok());
    Ok(picked
        .into_iter()
        .chain(profile)
        .chain(session.request.ui_locales.iter().cloned())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_the_identity_cookie() {
        const VALUE: &str = "identity-cookie-value";
        let identity = Identity {
            value: VALUE.to_owned(),
            expires_at: chrono::Utc::now(),
            persistent: false,
        };
        let shown = format!("{identity:?}");
        assert!(!shown.contains(VALUE), "{shown}");
    }
}
