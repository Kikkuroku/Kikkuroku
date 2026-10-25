//! Other ways to authenticate ("try another way"): the alternatives a page's step belongs to,
//! which the user may choose instead of it.

use std::collections::BTreeSet;

use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{AuthenticationSession, FlowStep, FlowStepId, Requirement, StepAction};

use super::{FlowEngine, Scope, State, Target};
use crate::error::AuthResult;
use crate::outcome::AuthenticatorChoice;
use crate::provider::{Authenticator, Provider};
use crate::vocabulary::{field, note};

/// What the answer about other ways to authenticate leaves.
pub(super) enum Choice {
    /// The flow runs on with the state.
    Continue(State),
    /// The user sees `options` to choose from.
    Listed(State, Vec<AuthenticatorChoice>),
}

impl State {
    /// The user chose `step`: it runs first among its alternatives, from the start.
    fn choosing(self, step: &FlowStep) -> Self {
        let state = self.without_choosing();
        let progress = state
            .session
            .progress
            .clone()
            .choosing(step.id, &within(step));
        Self {
            session: AuthenticationSession {
                progress,
                ..state.session
            },
            ..state
        }
    }

    /// The user sees the alternatives of the page's step; no step takes the answer.
    fn listing(self) -> Self {
        let current = self
            .session
            .progress
            .current
            .map(|step| step.to_string())
            .unwrap_or_default();
        Self {
            answer: None,
            ..self.with_note(note::CHOOSING_ALTERNATIVE, current)
        }
    }

    /// Done with the list: the page's step shows again.
    fn without_choosing(self) -> Self {
        Self {
            session: AuthenticationSession {
                notes: self
                    .session
                    .notes
                    .into_iter()
                    .filter(|(key, _)| key != note::CHOOSING_ALTERNATIVE)
                    .collect(),
                ..self.session
            },
            answer: None,
            ..self
        }
    }
}

impl FlowEngine {
    /// Handles answers about other ways to authenticate: `try_another_way` lists the
    /// alternatives of the page's step, and the answer to that list makes the chosen one run
    /// first. Other answers pass through.
    pub(super) async fn another_way(&self, ctx: Scope<'_>, state: State) -> AuthResult<Choice> {
        let choosing = state.session.notes.contains_key(note::CHOOSING_ALTERNATIVE);
        let asked = state
            .answer
            .as_ref()
            .is_some_and(|form| form.get(field::TRY_ANOTHER_WAY).is_some());
        if !choosing && !asked {
            return Ok(Choice::Continue(state));
        }
        let options = self.options(ctx, &state).await?;
        let picked = state
            .answer
            .as_ref()
            .filter(|_| choosing)
            .and_then(|form| form.get(field::AUTHENTICATOR))
            .and_then(|step| step.parse::<FlowStepId>().ok())
            .filter(|step| options.iter().any(|option| option.step == *step))
            .and_then(|step| find(&ctx.flow.steps, step));
        Ok(match picked {
            Some(step) => Choice::Continue(state.choosing(step)),
            None if options.is_empty() => Choice::Continue(state.without_choosing()),
            None => Choice::Listed(state.listing(), options),
        })
    }

    /// The ways the user may authenticate instead of the page's step: the other alternatives
    /// beside the outermost alternative the step belongs to, offered by their first step that
    /// has a label, when the user can use it.
    pub(super) async fn options(
        &self,
        ctx: Scope<'_>,
        state: &State,
    ) -> AuthResult<Vec<AuthenticatorChoice>> {
        let Some((siblings, taken)) = state
            .session
            .progress
            .current
            .and_then(|current| self.alternative_level(&ctx.flow.steps, current))
        else {
            return Ok(Vec::new());
        };
        let candidates: Vec<_> = siblings
            .iter()
            .filter(|step| self.is_alternative(step) && step.id != taken.id)
            .filter_map(|step| {
                self.representative(step, siblings)
                    .map(|representative| (step.id, representative))
            })
            .collect();
        let offered: Vec<Option<AuthenticatorChoice>> = stream::iter(candidates)
            .then(|(step, (target, authenticator, label))| async move {
                let usable = match (authenticator.requires_user(), state.user.as_ref()) {
                    (false, _) => true,
                    (true, Some(user)) => {
                        authenticator
                            .configured_for(&self.context(ctx, target, state), user)
                            .await?
                    }
                    (true, None) => false,
                };
                Ok::<_, crate::error::AuthError>(
                    usable.then_some(AuthenticatorChoice { step, label }),
                )
            })
            .try_collect()
            .await?;
        Ok(offered.into_iter().flatten().collect())
    }

    /// The step that stands for `step` among the ways to authenticate, with its authenticator
    /// and label: `step` itself, or the first labelled step of its sub-flow.
    fn representative<'a>(
        &'a self,
        step: &'a FlowStep,
        siblings: &'a [FlowStep],
    ) -> Option<(Target<'a>, &'a dyn Authenticator, &'static str)> {
        match &step.action {
            StepAction::Authenticator { provider, config } => match self.registry.get(provider) {
                Some(Provider::Authenticator(authenticator)) => {
                    authenticator.label().map(|label| {
                        (
                            Target {
                                step,
                                siblings,
                                config: config.as_ref(),
                            },
                            authenticator.as_ref(),
                            label,
                        )
                    })
                }
                _ => None,
            },
            StepAction::SubFlow(sub_flow) if sub_flow.form.is_none() => sub_flow
                .steps
                .iter()
                .filter(|inner| {
                    inner.requirement != Requirement::Disabled && !self.is_condition(inner)
                })
                .find_map(|inner| self.representative(inner, &sub_flow.steps)),
            StepAction::SubFlow(_) => None,
        }
    }

    /// The steps of the level of the outermost alternative on the way to `step`, and that
    /// alternative.
    fn alternative_level<'a>(
        &self,
        steps: &'a [FlowStep],
        step: FlowStepId,
    ) -> Option<(&'a [FlowStep], &'a FlowStep)> {
        let on_the_way = steps.iter().find(|candidate| contains(candidate, step))?;
        if self.is_alternative(on_the_way) {
            Some((steps, on_the_way))
        } else {
            match &on_the_way.action {
                StepAction::SubFlow(sub_flow) => self.alternative_level(&sub_flow.steps, step),
                StepAction::Authenticator { .. } => None,
            }
        }
    }

    /// `alternatives` with the one the user chose (or the one containing it) first.
    pub(super) fn chosen_first<'a>(
        alternatives: impl Iterator<Item = &'a FlowStep>,
        chosen: Option<FlowStepId>,
    ) -> Vec<&'a FlowStep> {
        let (first, rest): (Vec<_>, Vec<_>) =
            alternatives.partition(|step| chosen.is_some_and(|chosen| contains(step, chosen)));
        first.into_iter().chain(rest).collect()
    }
}

/// Whether `step` is the step `id` or has it in its sub-flow.
fn contains(step: &FlowStep, id: FlowStepId) -> bool {
    step.id == id
        || matches!(&step.action, StepAction::SubFlow(sub_flow)
            if sub_flow.steps.iter().any(|inner| contains(inner, id)))
}

/// `step` and the steps of its sub-flow.
fn within(step: &FlowStep) -> BTreeSet<FlowStepId> {
    let inner = match &step.action {
        StepAction::SubFlow(sub_flow) => sub_flow.steps.iter().flat_map(within).collect(),
        StepAction::Authenticator { .. } => BTreeSet::new(),
    };
    inner.into_iter().chain([step.id]).collect()
}

/// The step `id` among `steps` and their sub-flows.
fn find(steps: &[FlowStep], id: FlowStepId) -> Option<&FlowStep> {
    steps.iter().find_map(|step| {
        if step.id == id {
            Some(step)
        } else {
            match &step.action {
                StepAction::SubFlow(sub_flow) => find(&sub_flow.steps, id),
                StepAction::Authenticator { .. } => None,
            }
        }
    })
}
