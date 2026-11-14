//! What a login asks before it answers the client's authorization request.

mod consenting;
mod delegation;
mod organization;

use async_trait::async_trait;
use futures::future::BoxFuture;
use kc_authn::Form;
use kc_core::Dispatch;
use kc_model::{AuthenticationSession, Client, Prompt, User};
use kc_oidc::Reason;

use crate::error::LoginResult;
use crate::service::{Browser, Login, LoginService, refusal_of};

use self::consenting::Consent;
use self::delegation::DelegationChoice;
use self::organization::OrganizationChoice;

/// The login a question is asked in.
#[derive(Clone, Copy)]
pub(crate) struct Asking<'a> {
    pub(crate) service: &'a LoginService,
    pub(crate) browser: Browser<'a>,
    pub(crate) client: &'a Client,
    pub(crate) user: &'a User,
}

/// How asking a question ended.
pub(crate) enum Asked {
    /// The login goes on with the session; `events` record what the answers did.
    Settled {
        session: Box<AuthenticationSession>,
        events: Vec<Dispatch>,
    },
    /// The login shows a page or ends.
    Ended(Box<Login>),
}

impl Asked {
    fn settled(session: AuthenticationSession) -> Self {
        Self::Settled {
            session: Box::new(session),
            events: Vec::new(),
        }
    }

    fn ended(login: Login) -> Self {
        Self::Ended(Box::new(login))
    }

    /// The same end, recording `recorded` too.
    fn with_events(self, recorded: Vec<Dispatch>) -> Self {
        match self {
            Self::Settled { session, events } => Self::Settled {
                session,
                events: recorded.into_iter().chain(events).collect(),
            },
            Self::Ended(login) => Self::Ended(Box::new(login.with_events(recorded))),
        }
    }
}

/// Something a login asks before it answers the client's authorization request.
#[async_trait]
pub(crate) trait Question: Send + Sync {
    /// The note set while the question's page is shown; the answer then belongs to it.
    fn phase(&self) -> &'static str;

    /// Settles the question for `session`: from `answer`, without asking, or by asking.
    async fn ask(
        &self,
        asking: Asking<'_>,
        session: AuthenticationSession,
        answer: Option<&Form>,
    ) -> LoginResult<Asked>;
}

/// The questions, in the order they are asked.
const QUESTIONS: [&dyn Question; 3] = [&OrganizationChoice, &DelegationChoice, &Consent];

/// Whether `session` shows the page of one of the questions.
pub(crate) fn answering(session: &AuthenticationSession) -> bool {
    QUESTIONS
        .iter()
        .any(|question| session.notes.contains_key(question.phase()))
}

/// Asks the questions in turn; `answer` goes to the one whose page the session shows.
pub(crate) async fn ask_all(
    asking: Asking<'_>,
    session: AuthenticationSession,
    answer: Option<&Form>,
) -> LoginResult<Asked> {
    ask_from(&QUESTIONS, asking, session, answer).await
}

fn ask_from<'a>(
    questions: &'a [&'a dyn Question],
    asking: Asking<'a>,
    session: AuthenticationSession,
    answer: Option<&'a Form>,
) -> BoxFuture<'a, LoginResult<Asked>> {
    Box::pin(async move {
        let Some((question, rest)) = questions.split_first() else {
            return Ok(Asked::settled(session));
        };
        let phase = question.phase();
        let answered = answer.filter(|_| session.notes.contains_key(phase));
        match question.ask(asking, session, answered).await? {
            Asked::Settled { session, events } => {
                let rest = ask_from(rest, asking, without_note(*session, phase), answer).await?;
                Ok(rest.with_events(events))
            }
            ended @ Asked::Ended(_) => Ok(ended),
        }
    })
}

fn without_note(session: AuthenticationSession, key: &str) -> AuthenticationSession {
    AuthenticationSession {
        notes: session
            .notes
            .into_iter()
            .filter(|(note, _)| note != key)
            .collect(),
        ..session
    }
}

/// The client's error response for `reason`.
pub(super) fn refusal(
    browser: Browser<'_>,
    client: &Client,
    session: &AuthenticationSession,
    reason: Reason,
) -> Login {
    Login::shown(refusal_of(browser, client, &session.request, reason))
}

/// Ends the login with the client's error response for `reason`.
pub(super) async fn refused(
    browser: Browser<'_>,
    client: &Client,
    session: &AuthenticationSession,
    reason: Reason,
) -> LoginResult<Asked> {
    browser
        .tx
        .authentication_sessions()
        .delete(browser.realm.context(), session.id)
        .await?;
    Ok(Asked::ended(refusal(browser, client, session, reason)))
}

pub(super) fn silent(session: &AuthenticationSession) -> bool {
    session.request.prompt.contains(&Prompt::None)
}
