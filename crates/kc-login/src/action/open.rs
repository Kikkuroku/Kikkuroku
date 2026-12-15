use std::collections::BTreeSet;

use kc_authn::Message;
use kc_model::{
    Alias, AuthenticationSession, AuthenticationSessionId, AuthorizationRequest, SingleUseEntry,
    StringMap, User,
};
use kc_oidc::single_use;
use url::Url;

use super::kind::{Continuation, LinkContext};
use super::registry::VerifiedLink;
use super::token::LinkClaims;
use crate::error::LoginResult;
use crate::identity::sso_session;
use crate::service::{Browser, Login, LoginService, Outcome, Transport};
use crate::vocabulary::{action_token, note};

impl LoginService {
    /// Opens the link carrying the token `key`, an action link or an invitation; `confirmed`
    /// when the user confirmed opening it in this browser.
    pub async fn open_link(
        &self,
        browser: Browser<'_>,
        key: &str,
        confirmed: bool,
    ) -> LoginResult<Login> {
        match self.links.verify(key, browser.issuer.keys) {
            Some(link) => link.open(self, browser, key, confirmed).await,
            None => Ok(Login::shown(Outcome::Error(Message::ExpiredLink))),
        }
    }

    /// Opens a user link. A link whose login does not run in this browser is applied only once
    /// the user `confirmed` it, so that programs that follow links in e-mails cannot use it up;
    /// tokens work once, before they expire.
    pub(crate) async fn open_user_link(
        &self,
        browser: Browser<'_>,
        link: &dyn VerifiedLink,
        key: &str,
        confirmed: bool,
    ) -> LoginResult<Login> {
        let invalid = || Ok(Login::shown(Outcome::Error(Message::ExpiredLink)));
        if !link.claims().valid_for(&browser.issuer) {
            return invalid();
        }
        let claims = link.claims().clone();
        let context = browser.realm.context();
        let now = browser.issuer.now;
        let Some(user) = browser
            .tx
            .users()
            .get(context, claims.sub)
            .await?
            .filter(|user| user.enabled)
        else {
            return invalid();
        };
        let session = match claims.asid {
            Some(id) => browser
                .tx
                .authentication_sessions()
                .get(context, id, now)
                .await?
                .filter(|session| Transport::of(session) == Transport::Pages),
            None => None,
        };
        let bound = session
            .as_ref()
            .is_some_and(|session| browser.owns(session));
        if used(browser, &claims).await? {
            return invalid();
        }
        if link.needs_login() && session.is_none() {
            return Ok(Login::shown(Outcome::Error(Message::SessionExpired)));
        }
        if !bound && !confirmed {
            return Ok(Login::shown(Outcome::Confirm {
                key: key.to_owned(),
                username: user.username.clone(),
                address: link.address().cloned(),
            }));
        }
        if !use_up(browser, &claims).await? {
            return invalid();
        }
        let applied = link
            .apply(LinkContext {
                tx: browser.tx,
                realm: browser.realm,
                validators: self.validators(),
                federations: self.federations(),
                user: &user,
                now,
                resumable: bound,
            })
            .await?;
        let event = match applied.event {
            Some(kind) => Some(
                self.event(browser, &claims.azp, kind, Some(user.id), None, None)
                    .await?,
            ),
            None => None,
        };
        let login = match (applied.then, session) {
            (Continuation::Done(message), _) => Login::shown(Outcome::Info {
                message,
                link: None,
            }),
            (Continuation::Resume { notes }, Some(session)) => {
                Box::pin(self.resume_with(browser, session, notes)).await?
            }
            (Continuation::Resume { .. }, None) => {
                Login::shown(Outcome::Error(Message::SessionExpired))
            }
            (Continuation::RunActions { actions, back }, _) => {
                self.run_actions(browser, &claims, &user, actions, back)
                    .await?
            }
        };
        Ok(login.with_event(event))
    }

    /// Goes on with `session` in this browser, with `notes` added.
    async fn resume_with(
        &self,
        browser: Browser<'_>,
        session: AuthenticationSession,
        notes: StringMap,
    ) -> LoginResult<Login> {
        let (binding, new_binding) = if browser.owns(&session) {
            (session.browser.clone(), None)
        } else {
            browser.binding_hash()?
        };
        let session = AuthenticationSession {
            browser: binding,
            notes: session.notes.into_iter().chain(notes).collect(),
            ..session
        };
        let Some(client) = browser
            .tx
            .clients()
            .get(browser.realm.context(), session.client_id)
            .await?
            .filter(|client| client.enabled)
        else {
            return Ok(Login::shown(Outcome::Error(Message::SessionExpired)));
        };
        let sso = sso_session(
            browser.tx,
            browser.realm,
            browser.issuer.now,
            browser.identity,
        )
        .await?;
        Ok(self
            .proceed(browser, &client, session, sso, None)
            .await?
            .with_binding(new_binding))
    }

    /// Starts a session of `user` that only runs `actions` and then links `back`.
    async fn run_actions(
        &self,
        browser: Browser<'_>,
        claims: &LinkClaims,
        user: &User,
        actions: BTreeSet<Alias>,
        back: Url,
    ) -> LoginResult<Login> {
        let context = browser.realm.context();
        let Some(client) = browser
            .tx
            .clients()
            .get_by_client_id(context, &claims.azp)
            .await?
            .filter(|client| client.enabled)
        else {
            return Ok(Login::shown(Outcome::Error(Message::ExpiredLink)));
        };
        let (binding, new_binding) = browser.binding_hash()?;
        let now = browser.issuer.now;
        let session = AuthenticationSession {
            user_id: Some(user.id),
            required_actions: actions,
            notes: [note::ACTIONS_PHASE, note::END_AFTER_ACTIONS]
                .into_iter()
                .map(|key| (key.to_owned(), note::SET.to_owned()))
                .collect(),
            ..AuthenticationSession::new(
                AuthenticationSessionId::generate(),
                context,
                binding,
                client.id,
                AuthorizationRequest::openid_connect(back),
                now,
                browser.login_expiry(),
            )
        };
        let session = browser.tx.authentication_sessions().create(session).await?;
        Ok(self
            .proceed(browser, &client, session, None, None)
            .await?
            .with_binding(new_binding))
    }
}

fn used_key(claims: &LinkClaims) -> String {
    single_use::key(action_token::SINGLE_USE, &[&claims.jti])
}

/// Whether the token was used before.
async fn used(browser: Browser<'_>, claims: &LinkClaims) -> LoginResult<bool> {
    Ok(browser
        .tx
        .single_use()
        .get(
            browser.realm.context(),
            &used_key(claims),
            browser.issuer.now,
        )
        .await?
        .is_some())
}

/// Marks the token used; `false` when it was used before.
async fn use_up(browser: Browser<'_>, claims: &LinkClaims) -> LoginResult<bool> {
    let Some(expires_at) = claims.expires_at() else {
        return Ok(false);
    };
    let key = used_key(claims);
    Ok(browser
        .tx
        .single_use()
        .put_if_absent(
            SingleUseEntry::new(browser.realm.context(), key, expires_at),
            browser.issuer.now,
        )
        .await?)
}
