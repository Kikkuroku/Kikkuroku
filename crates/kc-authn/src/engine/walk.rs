use kc_model::{AuthenticationFlow, FlowStep, StringMap};

use crate::outcome::{Failure, Page, Redirect};

use super::FlowContext;

/// Why a run waits for the browser.
pub(super) enum Pause {
    Page(Page),
    Redirect(Redirect),
}

/// How a level of a flow ended.
pub(super) enum Level {
    Succeeded,
    Unsuccessful,
    /// No step applied: every required one was skipped, and there are no alternatives.
    Skipped,
    Paused(Pause),
    Failed(Failure),
    /// A step started the flow over.
    Restart,
}

/// How a single step ended.
pub(super) enum Next {
    Continue,
    Paused(Pause),
    Failed(Failure),
    Restart,
}

/// Why a flow runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Purpose {
    /// To find out who the user is.
    Authenticate,
    /// To check more about a user who signed in already.
    Confirm,
}

/// What a run works with: the caller's context and the flow it runs.
#[derive(Clone, Copy)]
pub(super) struct Scope<'a> {
    pub(super) outer: FlowContext<'a>,
    pub(super) flow: &'a AuthenticationFlow,
}

#[derive(Clone, Copy)]
pub(super) struct Target<'a> {
    pub(super) step: &'a FlowStep,
    pub(super) siblings: &'a [FlowStep],
    pub(super) config: Option<&'a StringMap>,
}
