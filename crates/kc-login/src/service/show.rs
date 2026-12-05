use kc_authn::vocabulary::note as authn_note;
use kc_authn::{Failure, Notification, Page, requested_action_shown};
use kc_model::vocabulary::attribute;
use kc_model::{
    Alias, AuthenticationSession, Client, Locale, StepStatus, User, UserId, UserSession,
};

use crate::error::LoginResult;
use crate::flows::LoginFlow;
use crate::step::{FormToken, Step};

use super::LoginService;
use super::browser::Browser;
use super::events::end_sessions;
use super::finish::with_value;
use super::login::{Login, Outcome};
use super::rejection::{failure_code, rejection};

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
pub(super) fn restartable(session: &AuthenticationSession) -> bool {
    LoginFlow::of(session) == LoginFlow::Browser
        && session
            .progress
            .statuses
            .values()
            .any(|status| *status == StepStatus::Success)
}

impl LoginService {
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

    /// Finishes the login once the questions before answering the client are settled. A
    /// single sign-on session of another user the browser came with ends, its clients are
    /// told, and the browser's cookie then names the session of `user`.
    pub(crate) async fn conclude(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: AuthenticationSession,
        user: User,
        sso: Option<(UserSession, User)>,
    ) -> LoginResult<Login> {
        let session = browser.tx.authentication_sessions().update(session).await?;
        let (own, replaced): (Vec<_>, Vec<_>) = sso
            .into_iter()
            .map(|(sso, _)| sso)
            .partition(|sso| sso.user_id == user.id);
        let ended = end_sessions(browser, replaced.iter().map(|sso| sso.id).collect()).await?;
        Ok(self
            .finish(browser, client, &session, &user, own.first())
            .await?
            .with_logged_out(ended))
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
    pub(super) async fn show_rejecting(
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
}
