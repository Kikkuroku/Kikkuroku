use kc_authn::Message;
use kc_broker::vocabulary::note as broker_note;
use kc_broker::{Arrival, BrokeredIdentity, LoginState, take_pending_login, with_first_login};
use kc_model::{
    Alias, AuthenticationSession, Client, EventKind, IdentityProvider, User, UserId, UserSession,
};
use kc_oidc::Params;

use crate::error::LoginResult;
use crate::identity::sso_session;
use crate::membership::{self, Account};
use crate::service::{Browser, Login, LoginService, Outcome, Transport, with_value};

use super::{arrived, context, first_login_started, linking, provider};

impl LoginService {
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
        let resumed = self
            .resume_over(browser, state.session, Transport::Pages)
            .await?;
        let (session, client) = match resumed {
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
                let joined =
                    membership::join_through(browser, &provider, &user, Account::Existing).await?;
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
}
