mod endpoint;
mod failures;
mod flows;

use kc_authn::Message;
use kc_authn::vocabulary::note as authn_note;
use kc_broker::{
    BrokerContext, BrokeredIdentity, FirstLogin, first_login, post_login, with_broker_session,
    with_post_login, with_provider_authentication,
};
use kc_model::vocabulary::required_action;
use kc_model::{
    Alias, Assurance, AuthenticationLevel, AuthenticationSession, AuthenticationSessionId, Client,
    FlowProgress, IdentityProvider, Timestamp, User, UserId,
};
use kc_oidc::authorize::AuthorizationResponse;

use crate::error::LoginResult;
use crate::service::{Browser, Login, LoginService, Outcome, Transport, with_note};
use crate::vocabulary::note;

/// The enabled provider called `alias` that users may sign in with.
pub(super) async fn provider(
    browser: Browser<'_>,
    alias: &Alias,
) -> LoginResult<Option<IdentityProvider>> {
    Ok(browser
        .tx
        .identity_providers()
        .get_by_alias(browser.realm.context(), alias)
        .await?
        .filter(IdentityProvider::allows_login))
}

pub(super) fn context(browser: Browser<'_>) -> BrokerContext<'_> {
    BrokerContext {
        tx: browser.tx,
        realm: browser.realm,
        issuer: browser.issuer,
    }
}

/// The user whose account the client asked to link to the identity `provider` vouches for
/// (`kc_action=idp-link:provider`), once they signed in and the login runs its actions.
pub(super) fn linking(session: &AuthenticationSession, provider: &Alias) -> Option<UserId> {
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
pub(super) fn arrived(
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
pub(super) fn ready(session: AuthenticationSession, now: Timestamp) -> AuthenticationSession {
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
pub(super) fn first_login_started(session: AuthenticationSession) -> AuthenticationSession {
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
        let resumed = self.resume_over(browser, session, Transport::Pages).await?;
        let (session, client) = match resumed {
            Ok(resumed) => resumed,
            Err(login) => return Ok(login),
        };
        if session.user_id.is_some() {
            return Ok(Login::shown(Outcome::Error(Message::InvalidRequest)));
        }
        self.redirect_to_provider(browser, &client, session, alias)
            .await
    }
}
