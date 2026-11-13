use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{
    ActionStatus, Alias, AuthenticationSession, RequiredAction, SecretMap, StringMap, User,
    UserSessionId,
};

use super::registry::RequiredActions;
use super::session::{completed, showing, with_notes, with_status, without_action};
use super::{ActionContext, ActionEvent, ActionOutcome, RequiredActionProvider};
use crate::engine::FlowContext;
use crate::error::{AuthError, AuthResult};
use crate::form::Form;
use crate::level::Standing;
use crate::notification::Notification;
use crate::outcome::{Failure, Message, Page, Redirect};
use crate::vocabulary::{field, note};

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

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
struct Running<'a> {
    ctx: FlowContext<'a>,
    standing: &'a Standing,
    defined: Vec<RequiredAction>,
}

/// What running the actions did so far.
#[derive(Default)]
struct Progress {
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

    /// The enabled action that is due with the lowest priority: listed for the user or the
    /// login, or triggered, and not settled in this run.
    async fn pending<'a>(
        &'a self,
        run: &'a Running<'a>,
        session: &AuthenticationSession,
        user: &User,
        progress: &Progress,
    ) -> AuthResult<Option<(&'a RequiredAction, &'a Arc<dyn RequiredActionProvider>)>> {
        let candidates = run
            .defined
            .iter()
            .filter(|action| action.enabled && !progress.settled.contains(&action.alias))
            .filter_map(|action| {
                self.providers
                    .get(&action.provider)
                    .map(|provider| (action, provider))
            });
        let due: Vec<(&RequiredAction, &Arc<dyn RequiredActionProvider>)> =
            stream::iter(candidates)
                .map(Ok)
                .try_filter_map(|(action, provider)| async move {
                    let listed = user.required_actions.contains(&action.alias)
                        || session.required_actions.contains(&action.alias);
                    let due = listed
                        || provider
                            .triggered(&ActionContext {
                                flow: run.ctx,
                                standing: run.standing,
                                session,
                                user,
                                action,
                                requested: session
                                    .request
                                    .action
                                    .as_ref()
                                    .filter(|requested| requested.alias == action.alias),
                            })
                            .await?;
                    Ok::<_, AuthError>(due.then_some((action, provider)))
                })
                .try_collect()
                .await?;
        Ok(due.into_iter().min_by_key(|(action, _)| action.priority))
    }

    fn next<'a>(
        &'a self,
        run: &'a Running<'a>,
        session: AuthenticationSession,
        user: User,
        answer: Option<Form>,
        progress: Progress,
    ) -> BoxFuture<'a, AuthResult<ActionsRun>> {
        Box::pin(async move {
            let ctx = run.ctx;
            let pending = self.pending(run, &session, &user, &progress).await?;
            let Some((action, provider)) = pending else {
                return Ok(progress.ended(ActionsResult::Done { session, user }));
            };
            let requested = session
                .request
                .action
                .clone()
                .filter(|requested| requested.alias == action.alias);
            let shown = session.notes.get(note::REQUIRED_ACTION) == Some(&action.alias.to_string());
            let answer = answer.filter(|_| shown);
            if requested.is_some()
                && answer
                    .as_ref()
                    .is_some_and(|form| form.get(field::CANCEL_ACTION).is_some())
            {
                let session = with_status(
                    without_action(session, &action.alias),
                    ActionStatus::Cancelled,
                );
                return self.next(run, session, user, None, progress).await;
            }
            let action_ctx = ActionContext {
                flow: ctx,
                standing: run.standing,
                session: &session,
                user: &user,
                action,
                requested: requested.as_ref(),
            };
            let outcome = match answer.as_ref() {
                Some(form) => provider.process(&action_ctx, form).await?,
                None => provider.challenge(&action_ctx).await?,
            };
            let ended = |session: AuthenticationSession, status: ActionStatus| match &requested {
                Some(_) => with_status(session, status),
                None => session,
            };
            match outcome {
                ActionOutcome::Completed => {
                    let (session, user) = completed(ctx, session, user, &action.alias).await?;
                    let session = ended(session, ActionStatus::Success);
                    let progress = progress.settling(action.alias.clone());
                    self.next(run, session, user, None, progress).await
                }
                ActionOutcome::CompletedWith(event) => {
                    let (session, user) = completed(ctx, session, user, &action.alias).await?;
                    let session = ended(session, ActionStatus::Success);
                    let progress = progress.settling(action.alias.clone()).recording(event);
                    self.next(run, session, user, None, progress).await
                }
                ActionOutcome::CompletedEnding { event, sessions } => {
                    let (session, user) = completed(ctx, session, user, &action.alias).await?;
                    let session = ended(session, ActionStatus::Success);
                    let progress = progress
                        .settling(action.alias.clone())
                        .recording(event)
                        .ending(sessions);
                    self.next(run, session, user, None, progress).await
                }
                ActionOutcome::Skipped => {
                    let session = ended(session, ActionStatus::Error);
                    let progress = progress.settling(action.alias.clone());
                    self.next(run, session, user, None, progress).await
                }
                ActionOutcome::Challenge {
                    page,
                    notes,
                    secret_notes,
                    notifications,
                    events,
                } => Ok(events
                    .into_iter()
                    .fold(progress, Progress::recording)
                    .ended(ActionsResult::Challenge {
                        session: showing(session, &action.alias, notes, secret_notes),
                        page,
                        notifications,
                    })),
                ActionOutcome::Refused(failure) => {
                    Ok(progress.ended(ActionsResult::Failed { session, failure }))
                }
                ActionOutcome::Redirect(redirect) => Ok(progress.ended(ActionsResult::Redirect {
                    session: showing(session, &action.alias, StringMap::new(), SecretMap::new()),
                    redirect,
                })),
                ActionOutcome::Ended { message, event } => {
                    Ok(progress.recording(event).ended(ActionsResult::Ended {
                        session,
                        user,
                        message,
                    }))
                }
            }
        })
    }
}
