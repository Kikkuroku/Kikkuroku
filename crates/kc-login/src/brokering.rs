use kc_authn::vocabulary::note as authn_note;
use kc_authn::{Failure, Message};
use kc_broker::vocabulary::note as broker_note;
use kc_broker::{
    Arrival, BrokerContext, BrokerError, BrokeredIdentity, FirstLogin, LoginState, Refusal,
    first_login, post_login, take_pending_login, with_broker_session, with_first_login,
    with_post_login, with_provider_authentication, without_first_login, without_post_login,
};
use kc_core::Dispatch;
use kc_model::vocabulary::required_action;
use kc_model::{
    Alias, Assurance, AuthenticationFlow, AuthenticationLevel, AuthenticationSession,
    AuthenticationSessionId, Client, EventKind, FlowProgress, IdentityProvider, Timestamp, User,
    UserId, UserSession,
};
use kc_oidc::Params;
use kc_oidc::authorize::AuthorizationResponse;

use crate::error::{LoginError, LoginResult};
use crate::identity::sso_session;
use crate::membership;
use crate::service::{Browser, Login, LoginService, Outcome, failure_code, with_note, with_value};
use crate::vocabulary::{event_error, note};

impl LoginService {
    /// Sends the browser to the identity provider the flow chose.
    pub(crate) async fn redirect_to_provider(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: AuthenticationSession,
        alias: &Alias,
    ) -> LoginResult<Login> {
        let Some(provider) = provider(browser, alias).await? else {
            return self.provider_failed(browser, client, &session).await;
        };
        match self
            .broker
            .start(context(browser), session.clone(), &provider)
            .await
        {
            Ok(started) => {
                browser
                    .tx
                    .authentication_sessions()
                    .update(started.session)
                    .await?;
                Ok(Login::shown(match started.to {
                    AuthorizationResponse::Redirect(location) => Outcome::Redirect(location),
                    posted @ AuthorizationResponse::FormPost { .. } => Outcome::Respond(posted),
                }))
            }
            Err(err) => self.broker_failed(browser, client, &session, err).await,
        }
    }

    /// Signs the browser's login `session` in through the provider `alias`, as the login page's
    /// button for it asks (`…/broker/{alias}/login`): only while nobody is identified yet, and
    /// only with a provider users may sign in with.
    pub async fn broker_login(
        &self,
        browser: Browser<'_>,
        session: AuthenticationSessionId,
        alias: &Alias,
    ) -> LoginResult<Login> {
        let (session, client) = match self.resume(browser, session).await? {
            Ok(resumed) => resumed,
            Err(login) => return Ok(login),
        };
        if session.user_id.is_some() {
            return Ok(Login::shown(Outcome::Error(Message::InvalidRequest)));
        }
        self.redirect_to_provider(browser, &client, session, alias)
            .await
    }

    /// Continues the login the identity provider's answer (`…/broker/{alias}/endpoint`) belongs
    /// to: the browser must be the one that started it. A linked account goes on to its
    /// required actions; an identity without one runs the first broker login flow.
    pub async fn broker_endpoint(
        &self,
        browser: Browser<'_>,
        alias: &Alias,
        params: &Params,
    ) -> LoginResult<Login> {
        let Some(state) = LoginState::of(params) else {
            return Ok(Login::shown(Outcome::Error(Message::InvalidRequest)));
        };
        let (session, client) = match self.resume(browser, state.session).await? {
            Ok(resumed) => resumed,
            Err(login) => return Ok(login),
        };
        let Ok((session, pending)) = take_pending_login(session, alias, &state) else {
            return Ok(Login::shown(Outcome::Error(Message::InvalidRequest)));
        };
        let session = browser.tx.authentication_sessions().update(session).await?;
        let Some(provider) = provider(browser, alias).await? else {
            return self.provider_failed(browser, &client, &session).await;
        };
        let identity = match self
            .broker
            .identity(context(browser), &provider, &pending, params)
            .await
        {
            Ok(identity) => identity,
            Err(err) => return self.broker_failed(browser, &client, &session, err).await,
        };
        let session = AuthenticationSession {
            user_session_notes: self
                .broker
                .session_notes(context(browser), &provider)
                .await?
                .into_iter()
                .chain(identity.session_notes.clone())
                .collect(),
            ..session
        };
        let sso = sso_session(
            browser.tx,
            browser.realm,
            browser.issuer.now,
            browser.identity,
        )
        .await?;
        if let Some(user) = linking(&session, alias) {
            return Box::pin(
                self.link_requested(browser, &client, session, &provider, &identity, user, sso),
            )
            .await;
        }
        match self
            .broker
            .sign_in(context(browser), &provider, &identity)
            .await?
        {
            Arrival::SignedIn(user) => {
                let joined = membership::join_through(browser, &provider, &user).await?;
                let events = self
                    .joined(browser, &client.client_id, user.id, None, &joined)
                    .await?;
                let session = arrived(session, &provider, &user, &identity, browser.issuer.now)?;
                Ok(Box::pin(self.proceed(browser, &client, session, sso, None))
                    .await?
                    .with_events(events))
            }
            Arrival::FirstLogin(first) => {
                let session = with_first_login(first_login_started(session), &first)?;
                Box::pin(self.proceed(browser, &client, session, sso, None)).await
            }
            Arrival::Refused(refusal) => self.refused(browser, &client, &session, refusal).await,
        }
    }

    /// Links `identity` to the account of `user`, who asked for it through their client
    /// (`kc_action=idp-link:alias`), and goes on with the login's actions, which end the request
    /// as the link did.
    #[expect(clippy::too_many_arguments, reason = "the parts of a brokered answer")]
    async fn link_requested(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: AuthenticationSession,
        provider: &IdentityProvider,
        identity: &BrokeredIdentity,
        user: UserId,
        sso: Option<(UserSession, User)>,
    ) -> LoginResult<Login> {
        let Some(user) = browser
            .tx
            .users()
            .get(browser.realm.context(), user)
            .await?
            .filter(|user| user.enabled)
        else {
            return Ok(Login::shown(Outcome::Error(Message::SessionExpired)));
        };
        let linked = self
            .broker
            .link_identity(context(browser), provider, identity, user)
            .await?;
        let (key, event) = match &linked {
            Ok(user) => (
                broker_note::LINKED,
                Some(
                    self.event(
                        browser,
                        &client.client_id,
                        EventKind::FederatedIdentityLink,
                        Some(user.id),
                        None,
                        None,
                    )
                    .await?,
                ),
            ),
            Err(_) => (broker_note::LINK_REFUSED, None),
        };
        let session = with_value(session, key, provider.alias.as_str());
        Ok(Box::pin(self.proceed(browser, client, session, sso, None))
            .await?
            .with_event(event))
    }

    /// The post broker login flow of the provider `alias`.
    pub(crate) async fn post_broker_login_flow(
        &self,
        browser: Browser<'_>,
        alias: &Alias,
    ) -> LoginResult<AuthenticationFlow> {
        let bound = provider(browser, alias)
            .await?
            .and_then(|provider| provider.post_broker_login_flow);
        match bound {
            Some(id) => {
                browser
                    .tx
                    .authentication_flows()
                    .get(browser.realm.context(), id)
                    .await?
            }
            None => None,
        }
        .ok_or_else(|| LoginError::internal("the provider lacks its post broker login flow"))
    }

    /// Ends the post broker login flow of `session`, which `user` passed; it must not have
    /// identified anybody else.
    pub(crate) async fn complete_post_login(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: AuthenticationSession,
        user: User,
    ) -> LoginResult<Result<(AuthenticationSession, User, Vec<Dispatch>), Login>> {
        if session.user_id != Some(user.id) {
            return self
                .fail(browser, client, session, Failure::NotAuthenticated)
                .await
                .map(Err);
        }
        let session = ready(without_post_login(session), browser.issuer.now);
        Ok(Ok((session, user, Vec::new())))
    }

    /// The first broker login flow for identities of the provider `alias`: the provider's,
    /// else the realm's, else the built-in one.
    pub(crate) async fn first_broker_login_flow(
        &self,
        browser: Browser<'_>,
        alias: &Alias,
    ) -> LoginResult<AuthenticationFlow> {
        let context = browser.realm.context();
        let bound = provider(browser, alias)
            .await?
            .and_then(|provider| provider.first_broker_login_flow)
            .or(browser.realm.flows.first_broker_login);
        let stored = match bound {
            Some(id) => browser.tx.authentication_flows().get(context, id).await?,
            None => None,
        };
        Ok(stored.unwrap_or_else(|| kc_core::first_broker_login_flow(context)))
    }

    /// Ends the first broker login of `first` as `user`, whom its flow identified; `Err` is the
    /// page to show instead of going on.
    pub(crate) async fn complete_first_login(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: AuthenticationSession,
        first: &FirstLogin,
        user: User,
    ) -> LoginResult<Result<(AuthenticationSession, User, Vec<Dispatch>), Login>> {
        let Some(provider) = provider(browser, &first.identity.provider).await? else {
            return self
                .provider_failed(browser, client, &session)
                .await
                .map(Err);
        };
        match self
            .broker
            .complete(context(browser), &provider, first, user)
            .await?
        {
            Ok(user) => {
                let joined = membership::join_through(browser, &provider, &user).await?;
                let events = self
                    .joined(browser, &client.client_id, user.id, None, &joined)
                    .await?;
                let session = arrived(
                    without_first_login(session),
                    &provider,
                    &user,
                    &first.identity,
                    browser.issuer.now,
                )?;
                Ok(Ok((session, user, events)))
            }
            Err(refusal) => self
                .refused(browser, client, &session, refusal)
                .await
                .map(Err),
        }
    }

    async fn refused(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: &AuthenticationSession,
        refusal: Refusal,
    ) -> LoginResult<Login> {
        let failure = match refusal {
            Refusal::UserDisabled => Failure::UserDisabled,
            _ => Failure::NotAuthenticated,
        };
        let event = self
            .failed(browser, client, session.user_id, failure_code(&failure))
            .await?;
        Ok(Login::shown(Outcome::Failed(failure)).with_event(Some(event)))
    }

    async fn provider_failed(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: &AuthenticationSession,
    ) -> LoginResult<Login> {
        let event = self
            .failed(
                browser,
                client,
                session.user_id,
                event_error::IDENTITY_PROVIDER_ERROR,
            )
            .await?;
        Ok(Login::shown(Outcome::Error(Message::IdentityProviderFailed)).with_event(Some(event)))
    }

    /// Server failures fail the request; anything the provider or the browser did is shown.
    async fn broker_failed(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: &AuthenticationSession,
        err: BrokerError,
    ) -> LoginResult<Login> {
        if err.is_infrastructure() {
            return Err(err.into());
        }
        tracing::warn!(kind = ?err.kind(), error = ?err.to_string(), "brokered login failed");
        self.provider_failed(browser, client, session).await
    }
}

/// The enabled provider called `alias` that users may sign in with.
async fn provider(browser: Browser<'_>, alias: &Alias) -> LoginResult<Option<IdentityProvider>> {
    Ok(browser
        .tx
        .identity_providers()
        .get_by_alias(browser.realm.context(), alias)
        .await?
        .filter(IdentityProvider::allows_login))
}

fn context(browser: Browser<'_>) -> BrokerContext<'_> {
    BrokerContext {
        tx: browser.tx,
        realm: browser.realm,
        issuer: browser.issuer,
    }
}

/// The user whose account the client asked to link to the identity `provider` vouches for
/// (`kc_action=idp-link:provider`), once they signed in and the login runs its actions.
fn linking(session: &AuthenticationSession, provider: &Alias) -> Option<UserId> {
    let requested = session.request.action.as_ref()?;
    let asked = requested.alias.as_str() == required_action::IDP_LINK
        && requested.parameter.as_deref() == Some(provider.as_str());
    session
        .user_id
        .filter(|_| asked && session.notes.contains_key(note::ACTIONS_PHASE))
}

/// The brokering flow a session runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Brokering {
    /// The first broker login flow, for an identity no account is linked to yet.
    FirstLogin(Box<FirstLogin>),
    /// The post broker login flow of the provider, for the user it signed in.
    PostLogin(Alias),
}

impl Brokering {
    pub(crate) fn of(session: &AuthenticationSession) -> Option<Self> {
        first_login(session)
            .map(|first| Self::FirstLogin(Box::new(first)))
            .or_else(|| post_login(session).map(Self::PostLogin))
    }
}

/// `session` authenticated as `user` through `provider` at `now`: on to the provider's post
/// broker login flow when it has one, else ready for required actions.
fn arrived(
    session: AuthenticationSession,
    provider: &IdentityProvider,
    user: &User,
    identity: &BrokeredIdentity,
    now: Timestamp,
) -> LoginResult<AuthenticationSession> {
    let session = with_provider_authentication(
        with_broker_session(
            AuthenticationSession {
                user_id: Some(user.id),
                ..session
            },
            &identity.broker_session(),
        )?,
        identity.authenticated_at(),
    )?;
    Ok(match provider.post_broker_login_flow {
        Some(_) => with_post_login(
            AuthenticationSession {
                progress: FlowProgress::default(),
                ..session
            },
            &provider.alias,
        )?,
        None => ready(session, now),
    })
}

/// `session` ready for required actions; the provider's authentication counts as the first
/// level.
fn ready(session: AuthenticationSession, now: Timestamp) -> AuthenticationSession {
    let session = with_note(session, note::ACTIONS_PHASE);
    AuthenticationSession {
        assurance: session
            .assurance
            .clone()
            .with_level(AuthenticationLevel::AUTHENTICATED, now),
        ..session
    }
}

/// `session` starting the first broker login flow: no progress, no user, nothing proved.
fn first_login_started(session: AuthenticationSession) -> AuthenticationSession {
    AuthenticationSession {
        user_id: None,
        progress: FlowProgress::default(),
        assurance: Assurance::default(),
        notes: session
            .notes
            .into_iter()
            .filter(|(key, _)| key != authn_note::ATTEMPTED_USERNAME)
            .collect(),
        ..session
    }
}
