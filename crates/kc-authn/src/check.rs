//! Flows checked against the providers a registry offers, before they are stored.

use kc_model::{FlowStep, ProviderId, Requirement, StepAction, StringMap, SubFlow};

use crate::config::ConfigError;

use crate::provider::{Provider, Registry};

/// What is wrong with one step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepProblem {
    /// The step's configuration is not one it can run with.
    InvalidConfig(ConfigError),
    /// No provider is registered under the step's id; a disabled step may name one that is not
    /// available (yet).
    UnknownProvider,
    /// The provider renders a form; it belongs in a sub-flow's `form`.
    FormAsStep,
    /// Conditions decide whether a conditional sub-flow runs; they belong in one.
    ConditionOutsideConditional,
    /// Form actions are steps of a sub-flow rendered by a form.
    FormActionOutsideForm,
    /// Only form actions belong in a sub-flow rendered by a form.
    NotAFormAction,
    /// A sub-flow's `form` must name a form provider.
    NotAForm,
}

/// Where a step is: its index on each level from the top of the flow.
pub type StepPath = Vec<usize>;

/// A problem with the step at `path`; [`StepProblem::NotAForm`] is about the sub-flow's form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowProblem {
    pub path: StepPath,
    pub problem: StepProblem,
}

/// The sub-flow a level of steps belongs to, as far as it matters for its steps.
#[derive(Debug, Clone, Copy, Default)]
struct Parent {
    conditional: bool,
    form: bool,
}

impl Registry {
    /// Every problem of the flow whose top-level steps are `steps`.
    pub fn check(&self, steps: &[FlowStep]) -> Vec<FlowProblem> {
        self.check_level(steps, Parent::default(), &[])
    }

    fn check_level(&self, steps: &[FlowStep], parent: Parent, path: &[usize]) -> Vec<FlowProblem> {
        steps
            .iter()
            .enumerate()
            .flat_map(|(index, step)| {
                let at: StepPath = path.iter().copied().chain([index]).collect();
                match &step.action {
                    StepAction::Authenticator { provider, config } => self
                        .step_problem(provider, config.as_ref(), step.requirement, parent)
                        .map(|problem| FlowProblem { path: at, problem })
                        .into_iter()
                        .collect::<Vec<_>>(),
                    StepAction::SubFlow(sub_flow) => {
                        self.sub_flow_problems(sub_flow, step.requirement, &at)
                    }
                }
            })
            .collect()
    }

    fn sub_flow_problems(
        &self,
        sub_flow: &SubFlow,
        requirement: Requirement,
        at: &[usize],
    ) -> Vec<FlowProblem> {
        let form = sub_flow
            .form
            .as_ref()
            .filter(|form| !matches!(self.get(form), Some(Provider::Form(_))))
            .map(|_| FlowProblem {
                path: at.to_vec(),
                problem: StepProblem::NotAForm,
            });
        let parent = Parent {
            conditional: requirement == Requirement::Conditional,
            form: sub_flow.form.is_some(),
        };
        form.into_iter()
            .chain(self.check_level(&sub_flow.steps, parent, at))
            .collect()
    }

    fn step_problem(
        &self,
        provider: &ProviderId,
        config: Option<&StringMap>,
        requirement: Requirement,
        parent: Parent,
    ) -> Option<StepProblem> {
        match (self.get(provider), parent.form) {
            (None, _) => {
                (requirement != Requirement::Disabled).then_some(StepProblem::UnknownProvider)
            }
            (Some(Provider::Form(_)), _) => Some(StepProblem::FormAsStep),
            (Some(Provider::FormAction(_)), false) => Some(StepProblem::FormActionOutsideForm),
            (Some(Provider::Authenticator(_) | Provider::Condition(_)), true) => {
                Some(StepProblem::NotAFormAction)
            }
            (Some(Provider::Condition(_)), false) if !parent.conditional => {
                Some(StepProblem::ConditionOutsideConditional)
            }
            (Some(Provider::FormAction(action)), true) => action
                .check_config(config)
                .err()
                .filter(|_| requirement != Requirement::Disabled)
                .map(StepProblem::InvalidConfig),
            (Some(Provider::Authenticator(authenticator)), false) => authenticator
                .check_config(config)
                .err()
                .filter(|_| requirement != Requirement::Disabled)
                .map(StepProblem::InvalidConfig),
            (Some(Provider::Condition(condition)), false) => condition
                .check_config(config)
                .err()
                .filter(|_| requirement != Requirement::Disabled)
                .map(StepProblem::InvalidConfig),
        }
    }
}

#[cfg(test)]
mod tests {
    use kc_core::RealmBlueprint;
    use kc_model::vocabulary::authenticator::{
        CONDITIONAL_CREDENTIAL, CONDITIONAL_USER_CONFIGURED, DENY_ACCESS, HUMAN_CHECK, OTP_FORM,
        REGISTRATION_HUMAN_CHECK, REGISTRATION_PAGE_FORM, REGISTRATION_PASSWORD, config,
    };
    use kc_model::vocabulary::flow;
    use kc_model::{
        FlowKind, FlowStepId, Realm, RealmId, Requirement, SubFlow, TenantContext, TenantId,
    };

    use super::*;
    use crate::builtin;
    use crate::human::HumanChecks;

    fn step(provider: &str) -> FlowStep {
        FlowStep::authenticator(
            FlowStepId::generate(),
            Requirement::Required,
            provider.parse().unwrap(),
        )
    }

    fn sub(requirement: Requirement, form: Option<&str>, steps: Vec<FlowStep>) -> FlowStep {
        let sub_flow = SubFlow::new("sub", steps);
        let sub_flow = match form {
            Some(form) => sub_flow.rendered_by(form.parse().unwrap()),
            None => sub_flow,
        };
        FlowStep::sub_flow(FlowStepId::generate(), requirement, sub_flow)
    }

    #[test]
    fn the_built_in_user_flows_pass() {
        let realm = Realm::new(
            RealmId::generate(),
            TenantContext::new(TenantId::generate()),
            "shop".parse().unwrap(),
        );
        let registry = builtin::built_in();
        for flow in RealmBlueprint::new(realm)
            .flows
            .iter()
            .filter(|flow| flow.kind == FlowKind::User)
            .filter(|flow| flow.alias.as_str() != flow::FIRST_BROKER_LOGIN)
        {
            assert_eq!(registry.check(&flow.steps), [], "{}", flow.alias);
        }
    }

    #[test]
    fn misplaced_and_unknown_providers_are_found() {
        let registry = builtin::built_in();
        let steps = [
            step("no-such-provider"),
            step(CONDITIONAL_USER_CONFIGURED),
            step(REGISTRATION_PASSWORD),
            step(REGISTRATION_PAGE_FORM),
            sub(
                Requirement::Conditional,
                None,
                vec![step(CONDITIONAL_USER_CONFIGURED), step(OTP_FORM)],
            ),
            sub(Requirement::Required, Some(OTP_FORM), vec![step(OTP_FORM)]),
        ];
        let problems: Vec<(StepPath, StepProblem)> = registry
            .check(&steps)
            .into_iter()
            .map(|found| (found.path, found.problem))
            .collect();
        assert_eq!(
            problems,
            [
                (vec![0], StepProblem::UnknownProvider),
                (vec![1], StepProblem::ConditionOutsideConditional),
                (vec![2], StepProblem::FormActionOutsideForm),
                (vec![3], StepProblem::FormAsStep),
                (vec![5], StepProblem::NotAForm),
                (vec![5, 0], StepProblem::NotAFormAction),
            ]
        );
    }

    const NOT_A_MESSAGE_KEY: &str = "not a message key";

    fn configured(provider: &str, requirement: Requirement, entries: &[(&str, &str)]) -> FlowStep {
        FlowStep::new(
            FlowStepId::generate(),
            requirement,
            StepAction::Authenticator {
                provider: provider.parse().unwrap(),
                config: Some(
                    entries
                        .iter()
                        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                        .collect(),
                ),
            },
        )
    }

    #[test]
    fn configurations_steps_cannot_run_with_are_found() {
        let registry = builtin::built_in();
        let unreadable = [(config::ERROR_MESSAGE, NOT_A_MESSAGE_KEY)];
        let steps = [
            configured(DENY_ACCESS, Requirement::Required, &unreadable),
            configured(DENY_ACCESS, Requirement::Disabled, &unreadable),
            sub(
                Requirement::Conditional,
                None,
                vec![configured(
                    CONDITIONAL_CREDENTIAL,
                    Requirement::Required,
                    &[],
                )],
            ),
            configured(DENY_ACCESS, Requirement::Required, &[]),
        ];
        let problems: Vec<(StepPath, StepProblem)> = registry
            .check(&steps)
            .into_iter()
            .map(|found| (found.path, found.problem))
            .collect();
        assert_eq!(
            problems,
            [
                (
                    vec![0],
                    StepProblem::InvalidConfig(ConfigError::invalid(config::ERROR_MESSAGE))
                ),
                (
                    vec![2, 0],
                    StepProblem::InvalidConfig(ConfigError::missing(config::CREDENTIALS))
                ),
            ],
            "disabled steps and optional entries pass"
        );
    }

    const UNKNOWN_CHECK: &str = "captcha";

    #[test]
    fn human_check_steps_need_a_registered_check() {
        let registry = builtin::with_human_checks(builtin::built_in(), HumanChecks::default());
        let unknown = [(config::HUMAN_CHECK, UNKNOWN_CHECK)];
        let steps = [
            configured(HUMAN_CHECK, Requirement::Required, &unknown),
            configured(HUMAN_CHECK, Requirement::Required, &[]),
            configured(HUMAN_CHECK, Requirement::Disabled, &unknown),
            sub(
                Requirement::Required,
                Some(REGISTRATION_PAGE_FORM),
                vec![configured(
                    REGISTRATION_HUMAN_CHECK,
                    Requirement::Required,
                    &unknown,
                )],
            ),
        ];
        let problems: Vec<(StepPath, StepProblem)> = registry
            .check(&steps)
            .into_iter()
            .map(|found| (found.path, found.problem))
            .collect();
        let unknown = StepProblem::InvalidConfig(ConfigError::invalid(config::HUMAN_CHECK));
        assert_eq!(
            problems,
            [
                (vec![0], unknown.clone()),
                (
                    vec![1],
                    StepProblem::InvalidConfig(ConfigError::missing(config::HUMAN_CHECK))
                ),
                (vec![3, 0], unknown),
            ]
        );
    }
}
