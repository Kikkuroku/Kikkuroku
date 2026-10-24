use kc_authn::vocabulary::note as authn_note;
use kc_authn::{Failure, Message};
use kc_broker::{
    Arrival, BrokerContext, BrokerError, BrokeredIdentity, LoginState, Refusal, take_pending_login,
    with_broker_session, with_pending_link, without_pending_link,
};
use kc_model::{
    Alias, AuthenticationLevel, AuthenticationSession, AuthenticationSessionId, Client,
    FlowProgress, IdentityProvider, Timestamp, User,
};
use kc_oidc::Params;

use crate::error::LoginResult;
use crate::identity::sso_session;
use crate::membership;
use crate::service::{Browser, Login, LoginService, Outcome, failure_code, with_note};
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
                Ok(Login::shown(Outcome::Redirect(started.location)))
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
    /// to: the browser must be the one that started it. A linked or newly created account goes
    /// on to its required actions; an account that has to confirm the link signs in first.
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
        let sso = sso_session(browser.tx, browser.realm, &browser.issuer, browser.identity).await?;
        match self
            .broker
            .sign_in(context(browser), &provider, &identity)
            .await?
        {
            Arrival::SignedIn(user) => {
                membership::join_through(browser, &provider, &user).await?;
                let session = signed_in(session, &user, &identity, browser.issuer.now)?;
                Box::pin(self.proceed(browser, &client, session, sso, None)).await
            }
            Arrival::Reauthenticate(user) => {
                let session = with_pending_link(reauthenticating(session, &user), &identity)?;
                Box::pin(self.proceed(browser, &client, session, sso, None)).await
            }
            Arrival::Refused(refusal) => {
                let failure = match refusal {
                    Refusal::UserDisabled => Failure::UserDisabled,
                    _ => Failure::NotAuthenticated,
                };
                let event = self
                    .failed(browser, &client, session.user_id, failure_code(&failure))
                    .await?;
                Ok(Login::shown(Outcome::Failed(failure)).with_event(Some(event)))
            }
        }
    }

    /// Links `identity` to `user`, who just signed in to confirm it; `Err` is the page to show
    /// instead of going on.
    pub(crate) async fn link(
        &self,
        browser: Browser<'_>,
        session: AuthenticationSession,
        identity: &BrokeredIdentity,
        user: &User,
    ) -> LoginResult<Result<(AuthenticationSession, User), Login>> {
        let Some(provider) = provider(browser, &identity.provider).await? else {
            return Ok(Err(Login::shown(Outcome::Error(
                Message::IdentityProviderFailed,
            ))));
        };
        let user = self
            .broker
            .link(context(browser), &provider, identity, user.clone())
            .await?;
        membership::join_through(browser, &provider, &user).await?;
        let session = signed_in(
            without_pending_link(session),
            &user,
            identity,
            browser.issuer.now,
        )?;
        Ok(Ok((session, user)))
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
        tracing::warn!(kind = ?err.kind(), error = %err, "brokered login failed");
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

/// `session` authenticated as `user` through the identity's provider at `now`, ready for
/// required actions. The provider's authentication counts as the first level.
fn signed_in(
    session: AuthenticationSession,
    user: &User,
    identity: &BrokeredIdentity,
    now: Timestamp,
) -> LoginResult<AuthenticationSession> {
    let session = with_note(session, note::ACTIONS_PHASE);
    let session = AuthenticationSession {
        user_id: Some(user.id),
        assurance: session
            .assurance
            .clone()
            .with_level(AuthenticationLevel::AUTHENTICATED, now),
        ..session
    };
    Ok(with_broker_session(session, &identity.broker_session())?)
}

/// `session` starting over for `user`, who has to sign in to confirm a link.
fn reauthenticating(session: AuthenticationSession, user: &User) -> AuthenticationSession {
    AuthenticationSession {
        user_id: Some(user.id),
        progress: FlowProgress::default(),
        notes: session
            .notes
            .into_iter()
            .filter(|(key, _)| key != authn_note::ATTEMPTED_USERNAME)
            .collect(),
        ..session
    }
}
