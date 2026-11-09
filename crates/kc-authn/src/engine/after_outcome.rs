use kc_model::{FlowStep, StepStatus};

use crate::outcome::{Outcome, Page};
use crate::vocabulary::note;

use super::state::State;
use super::walk::{Next, Pause};

/// `state` after `step` ended with `outcome`, and how the flow goes on.
pub(super) fn after_outcome(state: State, step: &FlowStep, outcome: Outcome) -> (State, Next) {
    match outcome {
        Outcome::Success(user) => (
            state
                .with_user(user)
                .with_status(step, StepStatus::Success)
                .waiting_at(None),
            Next::Continue,
        ),
        Outcome::Verified { user, kind } => (
            state
                .with_user(user)
                .with_verified(kind)
                .with_status(step, StepStatus::Success)
                .waiting_at(None),
            Next::Continue,
        ),
        Outcome::Recognized(user) => (
            state
                .with_user(Some(user))
                .with_status(step, StepStatus::Attempted),
            Next::Continue,
        ),
        Outcome::Identified { username, user } => (
            state
                .with_user(user)
                .with_note(note::ATTEMPTED_USERNAME, username)
                .with_status(step, StepStatus::Success)
                .waiting_at(None),
            Next::Continue,
        ),
        Outcome::Challenge { page, notes } => challenged(state.with_notes(notes), step, page),
        Outcome::Notify { page, notification } => {
            challenged(state.with_notification(notification), step, page)
        }
        Outcome::Recording { event, then } => after_outcome(state.with_event(event), step, *then),
        Outcome::Ending { sessions, then } => after_outcome(state.ending(sessions), step, *then),
        Outcome::Rejected { user, then } => after_outcome(state.rejecting(user), step, *then),
        Outcome::Require(action) => (
            state
                .with_required_action(action)
                .with_status(step, StepStatus::Success)
                .waiting_at(None),
            Next::Continue,
        ),
        Outcome::Redirect(redirect) => (
            state
                .with_status(step, StepStatus::Challenged)
                .waiting_at(Some(step)),
            Next::Paused(Pause::Redirect(redirect)),
        ),
        Outcome::Failure(failure) => (
            state.with_status(step, StepStatus::Failed),
            Next::Failed(failure),
        ),
        Outcome::Attempted => (
            state.with_status(step, StepStatus::Attempted),
            Next::Continue,
        ),
        Outcome::Passed { notes } => (
            state
                .with_notes(notes)
                .with_status(step, StepStatus::Attempted),
            Next::Continue,
        ),
        Outcome::Recorded { notes } => (
            state
                .with_notes(notes)
                .with_status(step, StepStatus::Success)
                .waiting_at(None),
            Next::Continue,
        ),
        Outcome::Restart { notes } => (state.with_notes(notes), Next::Restart),
    }
}

/// `state` waiting for the answer to `page`, the page of `step`.
pub(super) fn challenged(state: State, step: &FlowStep, page: Page) -> (State, Next) {
    (
        state
            .with_status(step, StepStatus::Challenged)
            .waiting_at(Some(step)),
        Next::Paused(Pause::Page(page)),
    )
}
