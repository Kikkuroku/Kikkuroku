use kc_authn::Message;
use kc_core::security_log;
use kc_model::{AuthenticationSession, AuthenticationSessionId, Client, HeadlessLogin};
use kc_oidc::Params;

use crate::error::LoginResult;
use crate::step::{FormToken, Step};
use crate::vocabulary::note;

use super::LoginService;
use super::browser::Browser;
use super::finish::with_note;
use super::login::{Login, Outcome};

/// How the answers of a login reach the service: forms of its pages, which carry the page's
/// token, or the headless API, which proves itself by the binding secret alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Transport {
    Pages,
    Headless,
}

impl Transport {
    pub(crate) fn of(session: &AuthenticationSession) -> Self {
        if session.notes.contains_key(note::HEADLESS) {
            Self::Headless
        } else {
            Self::Pages
        }
    }

    /// Whether `client` lets its logins be answered over the transport.
    fn allowed_by(self, client: &Client) -> bool {
        match self {
            Self::Pages => true,
            Self::Headless => client
                .oidc()
                .is_some_and(|settings| settings.headless_login == HeadlessLogin::Enabled),
        }
    }
}

/// `login` with the step and token of the page `session` shows now: marking the session
/// changed it, and a token names the session as it was when its page was shown.
fn reissued(login: Login, session: &AuthenticationSession) -> Login {
    let step = Step::of(session);
    let outcome = match login.outcome {
        Outcome::Page {
            page, session: id, ..
        } => Outcome::Page {
            page,
            session: id,
            step,
            token: FormToken::of(session, step),
        },
        other => other,
    };
    Login { outcome, ..login }
}

impl LoginService {
    /// Starts a login for the authorization request in `params` whose challenges are answered
    /// over the headless API ([`LoginService::answer`]) and never as pages.
    pub async fn authorize_headless(
        &self,
        browser: Browser<'_>,
        params: &Params,
    ) -> LoginResult<Login> {
        let login = Box::pin(self.authorize(browser, params)).await?;
        let Outcome::Page { session, .. } = &login.outcome else {
            return Ok(login);
        };
        let sessions = browser.tx.authentication_sessions();
        let Some(stored) = sessions
            .get(browser.realm.context(), *session, browser.issuer.now)
            .await?
        else {
            return Ok(login);
        };
        let marked = sessions.update(with_note(stored, note::HEADLESS)).await?;
        Ok(reissued(login, &marked))
    }

    /// [`LoginService::resume`] for an answer that came over `transport`: a session started
    /// for the other transport, or whose client does not allow this one (any more), is refused
    /// and stays where it was.
    pub(crate) async fn resume_over(
        &self,
        browser: Browser<'_>,
        id: AuthenticationSessionId,
        transport: Transport,
    ) -> LoginResult<Result<(AuthenticationSession, Client), Login>> {
        Ok(match self.resume(browser, id).await? {
            Ok((session, client))
                if Transport::of(&session) == transport && transport.allowed_by(&client) =>
            {
                Ok((session, client))
            }
            Ok(_) => {
                security_log::record(security_log::kind::FOREIGN_BROWSER);
                Err(Login::error(Message::InvalidRequest))
            }
            Err(login) => Err(login),
        })
    }
}
