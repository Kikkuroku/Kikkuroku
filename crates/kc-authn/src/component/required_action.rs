use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use kc_model::{Locale, SecretMap, StringMap};

use super::call::locales;
use super::state::{self, StateKey};
use super::{ActionCall, ActionComponent, ActionDecision, ComponentError, failed};
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{Failure, Page};
use crate::required_action::{ActionContext, ActionOutcome, RequiredActionProvider};

/// The required action a component performs. A component that fails fails the login with a
/// server error; it never completes the action.
pub struct ComponentRequiredAction {
    component: Arc<dyn ActionComponent>,
}

impl ComponentRequiredAction {
    pub fn new(component: Arc<dyn ActionComponent>) -> Self {
        Self { component }
    }
}

/// What a call reads besides the context: the locales and what the action kept.
struct Inputs {
    locales: Vec<Locale>,
    kept: StringMap,
}

impl Inputs {
    fn of(ctx: &ActionContext<'_>) -> Self {
        Self {
            locales: locales(Some(ctx.user), ctx.session, ctx.flow.realm),
            kept: state::kept(&ctx.session.notes, &StateKey::action(&ctx.action.alias)),
        }
    }

    fn call<'a>(&'a self, ctx: &'a ActionContext<'_>) -> ActionCall<'a> {
        ActionCall {
            realm: ctx.flow.realm.context(),
            settings: &ctx.action.config,
            client: &ctx.flow.client.client_id,
            user: ctx.user,
            locales: &self.locales,
            state: &self.kept,
            parameter: ctx.parameter(),
        }
    }
}

#[async_trait]
impl RequiredActionProvider for ComponentRequiredAction {
    async fn triggered(&self, ctx: &ActionContext<'_>) -> AuthResult<bool> {
        let inputs = Inputs::of(ctx);
        self.component
            .triggered(inputs.call(ctx))
            .await
            .map_err(failed)
    }

    fn initiated_by_applications(&self) -> bool {
        self.component.initiated_by_applications()
    }

    async fn challenge(&self, ctx: &ActionContext<'_>) -> AuthResult<ActionOutcome> {
        let inputs = Inputs::of(ctx);
        let decision = self
            .component
            .challenge(inputs.call(ctx))
            .await
            .map_err(failed)?;
        decided(ctx, decision)
    }

    async fn process(&self, ctx: &ActionContext<'_>, form: &Form) -> AuthResult<ActionOutcome> {
        let inputs = Inputs::of(ctx);
        let fields: Vec<(String, String)> = form
            .entries()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect();
        let decision = self
            .component
            .process(inputs.call(ctx), &fields)
            .await
            .map_err(failed)?;
        decided(ctx, decision)
    }
}

impl fmt::Debug for ComponentRequiredAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ComponentRequiredAction")
            .finish_non_exhaustive()
    }
}

fn decided(ctx: &ActionContext<'_>, decision: ActionDecision) -> AuthResult<ActionOutcome> {
    Ok(match decision {
        ActionDecision::Completed => ActionOutcome::Completed,
        ActionDecision::Challenge { page, state } => {
            let page = page
                .checked()
                .map_err(|reason| failed(ComponentError::new(reason)))?;
            let key = StateKey::action(&ctx.action.alias);
            ActionOutcome::Challenge {
                page: Page::Component(page),
                notes: state::notes(&key, &state).map_err(failed)?,
                secret_notes: SecretMap::new(),
                notifications: Vec::new(),
                events: Vec::new(),
            }
        }
        ActionDecision::Skipped => ActionOutcome::Skipped,
        ActionDecision::Refused => ActionOutcome::Refused(Failure::AccessDenied(None)),
    })
}
