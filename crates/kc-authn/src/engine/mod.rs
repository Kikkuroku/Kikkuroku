use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use futures::{StreamExt, stream};
use kc_core::user_profile::ValidatorRegistry;
use kc_crypto::HashVerifiers;
use kc_federation::Federations;
use kc_model::{
    Alias, Assurance, AuthenticationFlow, AuthenticationLevel, AuthenticationSession, Client,
    CredentialKind, FlowProgress, FlowStep, ProviderId, Quotas, Realm, Requirement, ScopeName,
    StepAction, StepStatus, StringMap, SubFlow, Timestamp, User, UserId, UserSessionId,
};
use kc_storage::TenantTransaction;

use crate::component::{RealmSteps, with_realm_steps};
use crate::error::{AuthError, AuthErrorKind, AuthResult};
use crate::form::Form;
use crate::notification::Notification;
use crate::outcome::{Failure, FormError, Outcome, Page, Redirect};
use crate::provider::{Authenticator, FormPage, LoginRequest, Provider, Registry, StepContext};
use crate::required_action::ActionEvent;
use crate::vocabulary::note;

mod another_way;

use another_way::Choice;

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What a flow runs against.
#[derive(Clone, Copy)]
pub struct FlowContext<'a> {
    pub tx: &'a dyn TenantTransaction,
    pub realm: &'a Realm,
    pub client: &'a Client,
    pub request: &'a LoginRequest,
    /// The client scopes the login requests (`kc_core::requested_scopes`).
    pub scopes: &'a BTreeSet<ScopeName>,
    /// The user profile's validators, custom ones included.
    pub validators: &'a ValidatorRegistry,
    /// The kinds of user federation provider, which users may come from.
    pub federation: &'a Federations,
    /// What stored passwords are checked with.
    pub verifiers: &'a HashVerifiers,
    /// How many users the tenant may hold, among others.
    pub quotas: Quotas,
}

impl fmt::Debug for FlowContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FlowContext")
            .field("realm", &self.realm.name)
            .field("client", &self.client.client_id)
            .finish_non_exhaustive()
    }
}

/// How a run of a flow ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowResult {
    Authenticated(User),
    /// Waiting for the user's answer to the page.
    Challenge(Page),
    /// Waiting for the browser to come back from where it was sent.
    Redirect(Redirect),
    Failed(Failure),
}

/// The session as the run left it, how the run ended, and the e-mails its steps asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub session: AuthenticationSession,
    pub result: FlowResult,
    pub notifications: Vec<Notification>,
    /// What the steps recorded, e.g. lockouts.
    pub events: Vec<ActionEvent>,
    /// The sessions the steps end, e.g. to keep within a session limit; the login ends them
    /// and tells their clients.
    pub ending: Vec<UserSessionId>,
    /// The page shows one of several ways to authenticate; answering with `try_another_way`
    /// lists the others.
    pub another_way: bool,
    /// The user a rejected answer was given for, e.g. a wrong password, when the flow has
    /// not identified them.
    pub rejected: Option<UserId>,
}

/// Interprets flows the way Keycloak does: required and conditional steps all have to succeed;
/// alternatives count only on a level without required steps, and the first that succeeds is
/// enough. Conditional sub-flows run when all their conditions match; when one succeeds, the
/// levels its matched conditions guard count as reached. A required step the user is not set
/// up for adds the step's setup action instead of failing. Succeeded steps add their
/// authentication method to the session's assurance.
#[derive(Clone, Default)]
pub struct FlowEngine {
    registry: Arc<Registry>,
    /// Where steps the registry lacks are looked up, among the realm's installations.
    realms: Option<Arc<dyn RealmSteps>>,
}

#[derive(Debug, Clone)]
struct State {
    session: AuthenticationSession,
    user: Option<User>,
    /// The answer to the page of the step the session waits at, until that step takes it.
    answer: Option<Form>,
    notifications: Vec<Notification>,
    events: Vec<ActionEvent>,
    ending: Vec<UserSessionId>,
    rejected: Option<UserId>,
}

impl State {
    fn status(&self, step: &FlowStep) -> Option<StepStatus> {
        self.session.progress.status(step.id)
    }

    fn satisfied(&self, step: &FlowStep) -> bool {
        self.status(step).is_some_and(StepStatus::is_satisfied)
    }

    fn with_status(self, step: &FlowStep, status: StepStatus) -> Self {
        Self {
            session: AuthenticationSession {
                progress: self.session.progress.with_status(step.id, status),
                ..self.session
            },
            ..self
        }
    }

    fn waiting_at(self, step: Option<&FlowStep>) -> Self {
        Self {
            session: AuthenticationSession {
                progress: self.session.progress.waiting_at(step.map(|step| step.id)),
                ..self.session
            },
            ..self
        }
    }

    fn with_user(self, user: Option<User>) -> Self {
        match user {
            Some(user) => Self {
                session: AuthenticationSession {
                    user_id: Some(user.id),
                    ..self.session
                },
                user: Some(user),
                ..self
            },
            None => self,
        }
    }

    /// Starting the flow over: no progress, no user, nothing proved, no answer.
    fn restarted(self) -> Self {
        Self {
            session: AuthenticationSession {
                progress: FlowProgress::default(),
                assurance: Assurance::default(),
                user_id: None,
                ..self.session
            },
            user: None,
            answer: None,
            ..self
        }
    }

    fn with_note(self, key: &str, value: String) -> Self {
        self.with_notes(StringMap::from([(key.to_owned(), value)]))
    }

    fn with_notes(self, notes: StringMap) -> Self {
        Self {
            session: AuthenticationSession {
                notes: self.session.notes.into_iter().chain(notes).collect(),
                ..self.session
            },
            ..self
        }
    }

    /// Records the kind of credential verified and its authentication method.
    fn with_verified(self, kind: CredentialKind) -> Self {
        Self {
            session: AuthenticationSession {
                progress: self.session.progress.with_verified(kind),
                assurance: kind
                    .method()
                    .map_or(self.session.assurance.clone(), |method| {
                        self.session.assurance.clone().with_method(method)
                    }),
                ..self.session
            },
            ..self
        }
    }

    fn with_level(self, level: AuthenticationLevel, at: Timestamp) -> Self {
        Self {
            session: AuthenticationSession {
                assurance: self.session.assurance.with_level(level, at),
                ..self.session
            },
            ..self
        }
    }

    fn with_required_action(self, action: Alias) -> Self {
        Self {
            session: AuthenticationSession {
                required_actions: self
                    .session
                    .required_actions
                    .into_iter()
                    .chain([action])
                    .collect(),
                ..self.session
            },
            ..self
        }
    }

    fn ending(self, sessions: Vec<UserSessionId>) -> Self {
        Self {
            ending: self.ending.into_iter().chain(sessions).collect(),
            ..self
        }
    }

    fn rejecting(self, user: UserId) -> Self {
        Self {
            rejected: Some(user),
            ..self
        }
    }

    fn with_event(self, event: ActionEvent) -> Self {
        Self {
            events: self.events.into_iter().chain([event]).collect(),
            ..self
        }
    }

    fn with_notification(self, notification: Notification) -> Self {
        Self {
            notifications: self
                .notifications
                .into_iter()
                .chain([notification])
                .collect(),
            ..self
        }
    }

    /// The answer, when the session waits at `step`.
    fn take_answer(self, step: &FlowStep) -> (Self, Option<Form>) {
        if self.session.progress.current == Some(step.id) {
            let answer = self.answer.clone();
            (
                Self {
                    answer: None,
                    ..self
                },
                answer,
            )
        } else {
            (self, None)
        }
    }
}

/// Why a run waits for the browser.
enum Pause {
    Page(Page),
    Redirect(Redirect),
}

/// How a level of a flow ended.
enum Level {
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
enum Next {
    Continue,
    Paused(Pause),
    Failed(Failure),
    Restart,
}

impl FlowEngine {
    pub fn new(registry: Registry) -> Self {
        Self {
            registry: Arc::new(registry),
            realms: None,
        }
    }

    /// The engine also running the steps `realms` installed, under the names flows give them;
    /// they never replace the registry's.
    #[must_use]
    pub fn with_realm_steps(self, realms: Arc<dyn RealmSteps>) -> Self {
        Self {
            realms: Some(realms),
            ..self
        }
    }

    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Runs `flow` for `session`; `answer` is the form submitted for the page the session
    /// waits at.
    pub async fn run(
        &self,
        ctx: FlowContext<'_>,
        flow: &AuthenticationFlow,
        session: AuthenticationSession,
        answer: Option<Form>,
    ) -> AuthResult<Run> {
        self.execute(ctx, flow, session, answer, Purpose::Authenticate)
            .await
    }

    /// Runs `flow` for the user `session` names, who signed in already (e.g. through an
    /// identity provider), as [`FlowEngine::run`] does; a flow none of whose steps applied lets
    /// the user through.
    pub async fn confirm(
        &self,
        ctx: FlowContext<'_>,
        flow: &AuthenticationFlow,
        session: AuthenticationSession,
        answer: Option<Form>,
    ) -> AuthResult<Run> {
        self.execute(ctx, flow, session, answer, Purpose::Confirm)
            .await
    }

    async fn execute(
        &self,
        ctx: FlowContext<'_>,
        flow: &AuthenticationFlow,
        session: AuthenticationSession,
        answer: Option<Form>,
        purpose: Purpose,
    ) -> AuthResult<Run> {
        let Some(realms) = &self.realms else {
            return Box::pin(self.steps(ctx, flow, session, answer, purpose)).await;
        };
        let registry = with_realm_steps(
            &self.registry,
            realms.as_ref(),
            ctx.tx,
            ctx.realm.context(),
            &flow.steps,
        )
        .await?;
        let engine = Self {
            registry,
            realms: None,
        };
        Box::pin(engine.steps(ctx, flow, session, answer, purpose)).await
    }

    /// Runs `flow` with the registry's steps.
    async fn steps(
        &self,
        ctx: FlowContext<'_>,
        flow: &AuthenticationFlow,
        session: AuthenticationSession,
        answer: Option<Form>,
        purpose: Purpose,
    ) -> AuthResult<Run> {
        let user = match session.user_id {
            Some(id) => ctx.tx.users().get(ctx.realm.context(), id).await?,
            None => None,
        };
        let state = State {
            session,
            user,
            answer,
            notifications: Vec::new(),
            events: Vec::new(),
            ending: Vec::new(),
            rejected: None,
        };
        let scope = Scope { outer: ctx, flow };
        let state = match self.another_way(scope, state).await? {
            Choice::Continue(state) => state,
            Choice::Listed(state, options) => {
                return Ok(Run {
                    session: state.session,
                    result: FlowResult::Challenge(Page::SelectAuthenticator { options }),
                    notifications: state.notifications,
                    events: state.events,
                    ending: state.ending,
                    another_way: false,
                    rejected: state.rejected,
                });
            }
        };
        let (state, level) = match self.level(scope, &flow.steps, state).await? {
            (state, Level::Restart) => self.level(scope, &flow.steps, state.restarted()).await?,
            ran => ran,
        };
        let result = match (level, purpose) {
            (Level::Succeeded, _) | (Level::Skipped, Purpose::Confirm) => {
                state.user.clone().map_or(
                    FlowResult::Failed(Failure::UnknownUser),
                    FlowResult::Authenticated,
                )
            }
            (Level::Unsuccessful | Level::Skipped, _) => {
                FlowResult::Failed(Failure::NotAuthenticated)
            }
            (Level::Paused(Pause::Page(page)), _) => FlowResult::Challenge(page),
            (Level::Paused(Pause::Redirect(redirect)), _) => FlowResult::Redirect(redirect),
            (Level::Failed(failure), _) => FlowResult::Failed(failure),
            (Level::Restart, _) => {
                return Err(AuthError::new(AuthErrorKind::Internal, RESTARTED_TWICE));
            }
        };
        let another_way = matches!(result, FlowResult::Challenge(_))
            && !self.options(scope, &state).await?.is_empty();
        Ok(Run {
            session: state.session,
            result,
            notifications: state.notifications,
            events: state.events,
            ending: state.ending,
            another_way,
            rejected: state.rejected,
        })
    }

    fn level<'a>(
        &'a self,
        ctx: Scope<'a>,
        steps: &'a [FlowStep],
        state: State,
    ) -> BoxFuture<'a, AuthResult<(State, Level)>> {
        Box::pin(async move {
            if steps.iter().any(|step| self.is_required(step)) {
                self.required(ctx, steps, steps, state, false).await
            } else if steps
                .iter()
                .any(|step| self.is_alternative(step) && state.satisfied(step))
            {
                Ok((state, Level::Succeeded))
            } else if !steps.iter().any(|step| self.is_alternative(step)) {
                Ok((state, Level::Skipped))
            } else {
                let alternatives = Self::chosen_first(
                    steps.iter().filter(|step| self.is_alternative(step)),
                    state.session.progress.chosen,
                );
                self.alternatives(ctx, steps, alternatives, state).await
            }
        })
    }

    /// A level whose required steps were all skipped is skipped as a whole.
    fn required<'a>(
        &'a self,
        ctx: Scope<'a>,
        siblings: &'a [FlowStep],
        remaining: &'a [FlowStep],
        state: State,
        ran_any: bool,
    ) -> BoxFuture<'a, AuthResult<(State, Level)>> {
        Box::pin(async move {
            let Some((step, rest)) = remaining
                .iter()
                .position(|step| self.is_required(step))
                .and_then(|index| remaining.get(index..))
                .and_then(<[_]>::split_first)
            else {
                let level = if ran_any {
                    Level::Succeeded
                } else {
                    Level::Skipped
                };
                return Ok((state, level));
            };
            let unprocessed = state
                .status(step)
                .is_none_or(|status| !status.is_processed());
            let (state, skipped) = if step.requirement == Requirement::Conditional && unprocessed {
                self.conditions_unmet(ctx, step, state).await?
            } else {
                (state, false)
            };
            if skipped {
                return self.required(ctx, siblings, rest, state, ran_any).await;
            }
            match self.step(ctx, siblings, step, state).await? {
                (state, Next::Paused(pause)) => Ok((state, Level::Paused(pause))),
                (state, Next::Failed(failure)) => Ok((state, Level::Failed(failure))),
                (state, Next::Restart) => Ok((state, Level::Restart)),
                (state, Next::Continue) if !state.satisfied(step) => {
                    Ok((state, Level::Unsuccessful))
                }
                (state, Next::Continue) => self.required(ctx, siblings, rest, state, true).await,
            }
        })
    }

    /// Tries `remaining`, alternatives among `siblings`, in turn until one succeeds or shows a
    /// page.
    fn alternatives<'a>(
        &'a self,
        ctx: Scope<'a>,
        siblings: &'a [FlowStep],
        remaining: Vec<&'a FlowStep>,
        state: State,
    ) -> BoxFuture<'a, AuthResult<(State, Level)>> {
        Box::pin(async move {
            let Some((step, rest)) = remaining.split_first() else {
                return Ok((state, Level::Unsuccessful));
            };
            let (step, rest) = (*step, rest.to_vec());
            match self.step(ctx, siblings, step, state).await? {
                (state, Next::Paused(pause)) => Ok((state, Level::Paused(pause))),
                (state, Next::Restart) => Ok((state, Level::Restart)),
                (state, Next::Continue) if state.satisfied(step) => Ok((state, Level::Succeeded)),
                (state, Next::Failed(_)) => {
                    let state = state.with_status(step, StepStatus::Attempted);
                    self.alternatives(ctx, siblings, rest, state).await
                }
                (state, Next::Continue) => self.alternatives(ctx, siblings, rest, state).await,
            }
        })
    }

    async fn step(
        &self,
        ctx: Scope<'_>,
        siblings: &[FlowStep],
        step: &FlowStep,
        state: State,
    ) -> AuthResult<(State, Next)> {
        if state.status(step).is_some_and(StepStatus::is_processed) {
            return Ok((state, Next::Continue));
        }
        match &step.action {
            StepAction::SubFlow(SubFlow {
                form: Some(form),
                steps,
                ..
            }) => match self.registry.get(form) {
                Some(Provider::Form(page)) => {
                    let target = Target {
                        step,
                        siblings,
                        config: None,
                    };
                    self.form(ctx, target, steps, page.as_ref(), state).await
                }
                _ => Err(unknown(form)),
            },
            StepAction::SubFlow(sub_flow) => {
                let (state, level) = self.level(ctx, &sub_flow.steps, state).await?;
                Ok(match level {
                    Level::Succeeded => (
                        self.with_reached_levels(sub_flow, state, ctx.outer.request.now)?
                            .with_status(step, StepStatus::Success),
                        Next::Continue,
                    ),
                    Level::Unsuccessful | Level::Skipped => {
                        (state.with_status(step, StepStatus::Failed), Next::Continue)
                    }
                    Level::Paused(pause) => (
                        state.with_status(step, StepStatus::Challenged),
                        Next::Paused(pause),
                    ),
                    Level::Failed(failure) => (
                        state.with_status(step, StepStatus::Failed),
                        Next::Failed(failure),
                    ),
                    Level::Restart => (state, Next::Restart),
                })
            }
            StepAction::Authenticator { provider, config } => match self.registry.get(provider) {
                Some(Provider::Authenticator(authenticator)) => {
                    let target = Target {
                        step,
                        siblings,
                        config: config.as_ref(),
                    };
                    self.authenticator(ctx, target, authenticator.as_ref(), state)
                        .await
                }
                Some(Provider::Condition(_)) => Ok((state, Next::Continue)),
                Some(Provider::Form(_) | Provider::FormAction(_)) | None => Err(unknown(provider)),
            },
        }
    }

    /// Shows the form; once every required action accepts the answer, they act on it in step
    /// order, else the form shows again with what is wrong.
    async fn form(
        &self,
        ctx: Scope<'_>,
        target: Target<'_>,
        steps: &[FlowStep],
        page: &dyn FormPage,
        state: State,
    ) -> AuthResult<(State, Next)> {
        let actions = steps
            .iter()
            .filter(|step| step.requirement == Requirement::Required)
            .map(|step| match &step.action {
                StepAction::Authenticator { provider, config } => {
                    match self.registry.get(provider) {
                        Some(Provider::FormAction(action)) => Ok((
                            Target {
                                step,
                                siblings: steps,
                                config: config.as_ref(),
                            },
                            action.as_ref(),
                        )),
                        _ => Err(unknown(provider)),
                    }
                }
                StepAction::SubFlow(sub_flow) => Err(AuthError::new(
                    AuthErrorKind::UnknownProvider,
                    sub_flow.name.clone(),
                )),
            })
            .collect::<AuthResult<Vec<_>>>()?;
        let step = target.step;
        let (state, answer) = state.take_answer(step);
        let Some(form) = answer else {
            let shown = page.page(&self.context(ctx, target, &state), None, Vec::new());
            return Ok(challenged(state, step, shown));
        };
        let form = &form;
        let state_ref = &state;
        let errors = stream::iter(&actions)
            .fold(
                Ok(Vec::new()),
                |found, (action_target, action)| async move {
                    let found: Vec<FormError> = found?;
                    let more = action
                        .validate(&self.context(ctx, *action_target, state_ref), form)
                        .await?;
                    Ok::<_, AuthError>(found.into_iter().chain(more).collect())
                },
            )
            .await?;
        if !errors.is_empty() {
            let shown = page.page(&self.context(ctx, target, &state), Some(form), errors);
            return Ok(challenged(state, step, shown));
        }
        let state = stream::iter(actions)
            .fold(Ok(state), |state, (action_target, action)| async move {
                let state = state?;
                let user = action
                    .success(&self.context(ctx, action_target, &state), form)
                    .await?;
                Ok::<_, AuthError>(state.with_user(user))
            })
            .await?;
        Ok((
            state
                .with_status(step, StepStatus::Success)
                .waiting_at(None),
            Next::Continue,
        ))
    }

    async fn authenticator(
        &self,
        ctx: Scope<'_>,
        target: Target<'_>,
        authenticator: &dyn Authenticator,
        state: State,
    ) -> AuthResult<(State, Next)> {
        let step = target.step;
        if authenticator.requires_user() {
            let Some(user) = state.user.as_ref() else {
                return Ok((
                    state.with_status(step, StepStatus::Failed),
                    Next::Failed(Failure::UnknownUser),
                ));
            };
            let configured = authenticator
                .configured_for(&self.context(ctx, target, &state), user)
                .await?;
            if !configured {
                let setup = authenticator
                    .setup_action()
                    .filter(|_| step.requirement == Requirement::Required)
                    .and_then(|action| Alias::parse(action).ok());
                return Ok(match setup {
                    Some(action) => (
                        state
                            .with_status(step, StepStatus::SetupRequired)
                            .with_required_action(action),
                        Next::Continue,
                    ),
                    None => (
                        state.with_status(step, StepStatus::Failed),
                        Next::Failed(Failure::CredentialSetupRequired),
                    ),
                });
            }
        }
        let (state, answer) = state.take_answer(step);
        let outcome = match &answer {
            Some(form) => {
                authenticator
                    .action(&self.context(ctx, target, &state), form)
                    .await?
            }
            None => {
                authenticator
                    .authenticate(&self.context(ctx, target, &state))
                    .await?
            }
        };
        Ok(after_outcome(state, step, outcome))
    }

    /// Whether a conditional sub-flow is off: it has no enabled condition or one does not
    /// match. Records each condition's result.
    async fn conditions_unmet(
        &self,
        ctx: Scope<'_>,
        step: &FlowStep,
        state: State,
    ) -> AuthResult<(State, bool)> {
        let StepAction::SubFlow(sub_flow) = &step.action else {
            return Ok((state, false));
        };
        let conditions: Vec<_> = sub_flow
            .steps
            .iter()
            .filter(|step| step.requirement != Requirement::Disabled)
            .filter_map(|step| match &step.action {
                StepAction::Authenticator { provider, config } => match self.registry.get(provider)
                {
                    Some(Provider::Condition(condition)) => Some((step, config, condition)),
                    _ => None,
                },
                StepAction::SubFlow(_) => None,
            })
            .collect();
        if conditions.is_empty() {
            return Ok((state, true));
        }
        stream::iter(conditions)
            .fold(
                Ok((state, false)),
                |acc, (condition_step, config, condition)| async move {
                    let (state, unmet) = acc?;
                    let target = Target {
                        step: condition_step,
                        siblings: &sub_flow.steps,
                        config: config.as_ref(),
                    };
                    let matches = condition
                        .matches(&self.context(ctx, target, &state))
                        .await?;
                    let status = if matches {
                        StepStatus::ConditionTrue
                    } else {
                        StepStatus::ConditionFalse
                    };
                    Ok((state.with_status(condition_step, status), unmet || !matches))
                },
            )
            .await
    }

    /// Records the levels guarded by the conditions of a succeeded sub-flow that matched.
    fn with_reached_levels(
        &self,
        sub_flow: &SubFlow,
        state: State,
        now: Timestamp,
    ) -> AuthResult<State> {
        let guards = sub_flow
            .steps
            .iter()
            .filter(|step| state.status(step) == Some(StepStatus::ConditionTrue))
            .filter_map(|step| match &step.action {
                StepAction::Authenticator { provider, config } => match self.registry.get(provider)
                {
                    Some(Provider::Condition(condition)) => Some(condition.level(config.as_ref())),
                    _ => None,
                },
                StepAction::SubFlow(_) => None,
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(guards
            .into_iter()
            .flatten()
            .fold(state, |state, guard| state.with_level(guard.level, now)))
    }

    fn context<'a>(
        &'a self,
        ctx: Scope<'a>,
        target: Target<'a>,
        state: &'a State,
    ) -> StepContext<'a> {
        StepContext {
            tx: ctx.outer.tx,
            realm: ctx.outer.realm,
            client: ctx.outer.client,
            request: ctx.outer.request,
            scopes: ctx.outer.scopes,
            validators: ctx.outer.validators,
            federation: ctx.outer.federation,
            verifiers: ctx.outer.verifiers,
            quotas: ctx.outer.quotas,
            flow: ctx.flow,
            session: &state.session,
            user: state.user.as_ref(),
            step: target.step,
            siblings: target.siblings,
            config: target.config,
            registry: &self.registry,
        }
    }

    fn is_condition(&self, step: &FlowStep) -> bool {
        match &step.action {
            StepAction::Authenticator { provider, .. } => self.registry.is_condition(provider),
            StepAction::SubFlow(_) => false,
        }
    }

    fn is_required(&self, step: &FlowStep) -> bool {
        matches!(
            step.requirement,
            Requirement::Required | Requirement::Conditional
        ) && !self.is_condition(step)
    }

    fn is_alternative(&self, step: &FlowStep) -> bool {
        step.requirement == Requirement::Alternative && !self.is_condition(step)
    }
}

const RESTARTED_TWICE: &str = "the flow started over twice in one run";

fn unknown(provider: &ProviderId) -> AuthError {
    AuthError::new(AuthErrorKind::UnknownProvider, provider.to_string())
}

/// `state` after `step` ended with `outcome`, and how the flow goes on.
fn after_outcome(state: State, step: &FlowStep, outcome: Outcome) -> (State, Next) {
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
fn challenged(state: State, step: &FlowStep, page: Page) -> (State, Next) {
    (
        state
            .with_status(step, StepStatus::Challenged)
            .waiting_at(Some(step)),
        Next::Paused(Pause::Page(page)),
    )
}

/// Why a flow runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Purpose {
    /// To find out who the user is.
    Authenticate,
    /// To check more about a user who signed in already.
    Confirm,
}

/// What a run works with: the caller's context and the flow it runs.
#[derive(Clone, Copy)]
struct Scope<'a> {
    outer: FlowContext<'a>,
    flow: &'a AuthenticationFlow,
}

#[derive(Clone, Copy)]
struct Target<'a> {
    step: &'a FlowStep,
    siblings: &'a [FlowStep],
    config: Option<&'a StringMap>,
}

impl fmt::Debug for FlowEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FlowEngine")
            .field("registry", &self.registry)
            .field("realms", &self.realms.is_some())
            .finish()
    }
}
