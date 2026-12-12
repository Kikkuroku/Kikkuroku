use kc_authn::vocabulary::field;
use kc_authn::{Form, Message};
use kc_core::security_log;
use kc_model::realm::RememberMe;
use kc_model::{AuthenticationSession, AuthenticationSessionId, Client};

use crate::error::LoginResult;
use crate::flows::LoginFlow;
use crate::identity::sso_session;
use crate::step::{Freshness, Posted};
use crate::vocabulary::{field as login_field, note};

use super::LoginService;
use super::browser::Browser;
use super::finish::with_note;
use super::login::{Login, Outcome};
use super::transport::Transport;

/// Whether `session` came from a link that only runs required actions for the user it names:
/// such a session has no login to start over or to switch away from.
fn only_runs_actions(session: &AuthenticationSession) -> bool {
    session.notes.contains_key(note::END_AFTER_ACTIONS)
}

impl LoginService {
    /// Continues `session`, started by [`LoginService::authorize_headless`], with the answer
    /// `posted` for one of its challenges. As for a page, an answer to an earlier challenge
    /// shows the current one instead, and one whose token the session did not issue is
    /// refused. Page forms go through [`LoginService::answer_page`], and neither path answers
    /// the other's sessions.
    pub async fn answer(
        &self,
        browser: Browser<'_>,
        session: AuthenticationSessionId,
        posted: &Posted,
        form: Form,
    ) -> LoginResult<Login> {
        let (session, client) = match self
            .resume_over(browser, session, Transport::Headless)
            .await?
        {
            Ok(resumed) => resumed,
            Err(login) => return Ok(login),
        };
        match posted.freshness(&session) {
            Freshness::Forged => {
                security_log::record(security_log::kind::FORGED_FORM);
                Ok(Login::error(Message::InvalidRequest))
            }
            Freshness::Stale => self.again(browser, &client, session).await,
            Freshness::Current => self.answered(browser, &client, session, form).await,
        }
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
        let (session, client) = match self.resume_over(browser, session, Transport::Pages).await? {
            Ok(resumed) => resumed,
            Err(login) => return Ok(login),
        };
        match posted.freshness(&session) {
            Freshness::Forged => {
                security_log::record(security_log::kind::FORGED_FORM);
                Ok(Login::error(Message::InvalidRequest))
            }
            Freshness::Stale => self.again(browser, &client, session).await,
            Freshness::Current if form.get(login_field::RESTART).is_some() => {
                if only_runs_actions(&session) {
                    return Ok(Login::error(Message::InvalidRequest));
                }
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
        match self.resume_over(browser, session, Transport::Pages).await? {
            Ok((session, client)) => self.again(browser, &client, session).await,
            Err(login) => Ok(login),
        }
    }

    /// The page `session` is at, shown again.
    pub(super) async fn again(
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
        let (session, client) = match self.resume_over(browser, session, Transport::Pages).await? {
            Ok(resumed) => resumed,
            Err(login) => return Ok(login),
        };
        if !flow.allowed(browser.realm) || only_runs_actions(&session) {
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
}
