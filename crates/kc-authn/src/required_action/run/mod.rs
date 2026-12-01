mod due;
mod next;
mod pending;

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

use kc_model::{ActionStatus, Alias, AuthenticationSession, RequiredAction, User, UserSessionId};

use super::ActionEvent;
use super::registry::RequiredActions;
use super::session::{with_notes, with_status};
use crate::engine::FlowContext;
use crate::error::AuthResult;
use crate::form::Form;
use crate::level::Standing;
use crate::notification::Notification;
use crate::outcome::{Failure, Message, Page, Redirect};
use crate::vocabulary::note;

pub(super) type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// How running the pending required actions ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionsResult {
    /// Nothing is pending any more.
    Done {
        session: AuthenticationSession,
        user: User,
    },
    Challenge {
        session: AuthenticationSession,
        page: Page,
        notifications: Vec<Notification>,
    },
    Failed {
        session: AuthenticationSession,
        failure: Failure,
    },
    /// Waiting for the browser to come back from where it was sent.
    Redirect {
        session: AuthenticationSession,
        redirect: Redirect,
    },
    /// The login ends on `message` without answering the client; `user`'s sessions end.
    Ended {
        session: AuthenticationSession,
        user: User,
        message: Message,
    },
}

/// How running the required actions ended, with the events the actions recorded and the user
/// sessions they end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionsRun {
    pub result: ActionsResult,
    pub events: Vec<ActionEvent>,
    pub ending: Vec<UserSessionId>,
}

/// What a run of the required actions works with.
pub(super) struct Running<'a> {
    ctx: FlowContext<'a>,
    standing: &'a Standing,
    defined: Vec<RequiredAction>,
}

/// What running the actions did so far.
#[derive(Default)]
pub(super) struct Progress {
    /// Actions that do not apply to this login, and those it completed: an action still
    /// triggered once completed is not asked again in the same run.
    settled: BTreeSet<Alias>,
    events: Vec<ActionEvent>,
    ending: Vec<UserSessionId>,
}

impl Progress {
    fn settling(self, alias: Alias) -> Self {
        Self {
            settled: self.settled.into_iter().chain([alias]).collect(),
            ..self
        }
    }

    fn recording(self, event: ActionEvent) -> Self {
        Self {
            events: self.events.into_iter().chain([event]).collect(),
            ..self
        }
    }

    fn ending(self, sessions: Vec<UserSessionId>) -> Self {
        Self {
            ending: self.ending.into_iter().chain(sessions).collect(),
            ..self
        }
    }

    fn ended(self, result: ActionsResult) -> ActionsRun {
        ActionsRun {
            result,
            events: self.events,
            ending: self.ending,
        }
    }
}

impl RequiredActions {
    /// Runs the actions pending for `user` (their own, those the flow added and those their
    /// providers trigger), enabled in the realm and known here; `answer` answers the page of the
    /// action the session shows. `standing` is what the login proved.
    pub async fn run(
        &self,
        ctx: FlowContext<'_>,
        standing: &Standing,
        session: AuthenticationSession,
        user: User,
        answer: Option<Form>,
    ) -> AuthResult<ActionsRun> {
        let defined = ctx.tx.required_actions().list(ctx.realm.context()).await?;
        let installed = self
            .with_installed(ctx.tx, ctx.realm.context(), &defined)
            .await?;
        let actions = installed.as_ref().unwrap_or(self);
        let session = actions.requested(&defined, session);
        let running = Running {
            ctx,
            standing,
            defined,
        };
        actions
            .next(&running, session, user, answer, Progress::default())
            .await
    }

    /// `session` with the action its client asked for pending, taken up once; an action that
    /// is unknown, disabled or not for clients to ask for ends as an error right away.
    fn requested(
        &self,
        defined: &[RequiredAction],
        session: AuthenticationSession,
    ) -> AuthenticationSession {
        let Some(requested) = session.request.action.clone() else {
            return session;
        };
        if session.notes.contains_key(note::ACTION_REQUESTED) {
            return session;
        }
        let runnable = defined
            .iter()
            .filter(|action| action.enabled && action.alias == requested.alias)
            .filter_map(|action| self.providers.get(&action.provider))
            .any(|provider| provider.initiated_by_applications());
        let session = with_notes(
            session,
            [(note::ACTION_REQUESTED, requested.alias.to_string())],
        );
        if runnable {
            AuthenticationSession {
                required_actions: session
                    .required_actions
                    .into_iter()
                    .chain([requested.alias])
                    .collect(),
                ..session
            }
        } else {
            with_status(session, ActionStatus::Error)
        }
    }
}
