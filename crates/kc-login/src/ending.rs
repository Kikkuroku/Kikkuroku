use async_trait::async_trait;
use kc_authn::{Form, Message};
use kc_model::{AuthenticationSession, Client, User, UserSession};

use crate::error::LoginResult;
use crate::invitation::Joining;
use crate::question::{self, Asked, Asking};
use crate::service::{Browser, Login, LoginService, Outcome};
use crate::vocabulary::note;

/// A login whose user is known and whose required actions are done.
pub(crate) struct Ready<'a> {
    pub(crate) browser: Browser<'a>,
    pub(crate) client: &'a Client,
    pub(crate) session: AuthenticationSession,
    pub(crate) user: User,
    /// The browser's single sign-on session with its user.
    pub(crate) sso: Option<(UserSession, User)>,
    /// The answer to the ending's own page, when the session shows it.
    pub(crate) answer: Option<Form>,
}

/// How a login ends once its user is known and their required actions are done.
#[async_trait]
pub(crate) trait Ending: Send + Sync {
    /// Whether `session` shows the ending's own page, so that its answer skips the required
    /// actions.
    fn answering(&self, session: &AuthenticationSession) -> bool;

    async fn end(&self, service: &LoginService, ready: Ready<'_>) -> LoginResult<Login>;
}

/// The ending `session` was started for.
pub(crate) fn of(session: &AuthenticationSession) -> &'static dyn Ending {
    let started_for = |key| session.notes.contains_key(key);
    if started_for(note::INVITATION) {
        &Joining
    } else if started_for(note::END_AFTER_ACTIONS) {
        &ActionsOnly
    } else {
        &Authorization
    }
}

/// Answers the client's authorization request once the questions before it are settled.
struct Authorization;

#[async_trait]
impl Ending for Authorization {
    fn answering(&self, session: &AuthenticationSession) -> bool {
        question::answering(session)
    }

    async fn end(&self, service: &LoginService, ready: Ready<'_>) -> LoginResult<Login> {
        let Ready {
            browser,
            client,
            session,
            user,
            sso,
            answer,
        } = ready;
        let asking = Asking {
            service,
            browser,
            client,
            user: &user,
        };
        match question::ask_all(asking, session, answer.as_ref()).await? {
            Asked::Settled { session, events } => Ok(service
                .conclude(browser, client, *session, user, sso)
                .await?
                .with_events(events)),
            Asked::Ended(login) => Ok(*login),
        }
    }
}

/// Tells the user that their account was updated and links back, without signing them in.
struct ActionsOnly;

#[async_trait]
impl Ending for ActionsOnly {
    fn answering(&self, _: &AuthenticationSession) -> bool {
        false
    }

    async fn end(&self, _: &LoginService, ready: Ready<'_>) -> LoginResult<Login> {
        let browser = ready.browser;
        browser
            .tx
            .authentication_sessions()
            .delete(browser.realm.context(), ready.session.id)
            .await?;
        Ok(Login::shown(Outcome::Info {
            message: Message::AccountUpdated,
            link: Some(ready.session.request.return_url().clone()),
        }))
    }
}
