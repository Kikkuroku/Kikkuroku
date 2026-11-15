use kc_model::{ActionStatus, AuthenticationSession, SecretMap, StringMap, User};

use super::super::registry::RequiredActions;
use super::super::session::{completed, showing, with_status, without_action};
use super::super::{ActionContext, ActionOutcome};
use crate::error::AuthResult;
use crate::form::Form;
use crate::vocabulary::{field, note};

use super::{ActionsResult, ActionsRun, BoxFuture, Progress, Running};

impl RequiredActions {
    pub(super) fn next<'a>(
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
