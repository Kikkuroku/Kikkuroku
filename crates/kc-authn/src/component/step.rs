use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use kc_core::Factor;
use kc_model::StringMap;

use super::call::{call, inputs};
use super::state::{self, StateKey};
use super::{ComponentError, ComponentPage, StepComponent, StepDecision, failed};
use crate::builtin::{attempts, find_user, locked, out_of_codes, record, succeeded, wrong_code};
use crate::config::ConfigError;
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{Failure, Outcome, Page};
use crate::provider::{Authenticator, StepContext};

/// The flow step a step component decides. A component that fails to decide fails the login
/// with a server error; it never lets the user through.
pub struct ComponentAuthenticator {
    component: Arc<dyn StepComponent>,
}

impl ComponentAuthenticator {
    pub fn new(component: Arc<dyn StepComponent>) -> Self {
        Self { component }
    }

    async fn decided(
        &self,
        ctx: &StepContext<'_>,
        decision: StepDecision,
        answered: bool,
    ) -> AuthResult<Outcome> {
        match decision {
            StepDecision::Success => {
                if let Some(user) = ctx.user.filter(|_| answered) {
                    let failures = ctx.tx.login_failures().get(ctx.realm.context(), user.id);
                    succeeded(&ctx.outer(), user, failures.await?, Factor::Second).await?;
                }
                Ok(Outcome::Success(None))
            }
            StepDecision::Identified(username) => Ok(Outcome::Identified {
                user: find_user(ctx, &username).await?,
                username,
            }),
            StepDecision::Challenge { page, state } => challenge(ctx, page, &state),
            StepDecision::Attempted => Ok(Outcome::Attempted),
            StepDecision::Failed { page, state } => {
                let shown = challenge(ctx, page, &state)?;
                let Some(user) = ctx.user else {
                    return Ok(shown);
                };
                wrong_code(ctx.tx, ctx.realm, user.id, ctx.request.now).await?;
                let failures = ctx.tx.login_failures().get(ctx.realm.context(), user.id);
                let lockout = record(&ctx.outer(), user, failures.await?, Factor::Second).await?;
                Ok(shown.recording(lockout))
            }
            StepDecision::Denied => Ok(Outcome::Failure(Failure::AccessDenied(None))),
        }
    }
}

#[async_trait]
impl Authenticator for ComponentAuthenticator {
    fn requires_user(&self) -> bool {
        self.component.requires_user()
    }

    fn check_config(&self, settings: Option<&StringMap>) -> Result<(), ConfigError> {
        self.component
            .check_settings(settings)
            .map_err(|error| ConfigError::refused(error.to_string()))
    }

    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome> {
        let (settings, locales, kept) = inputs(ctx);
        let decision = self
            .component
            .authenticate(call(ctx, &settings, &locales, &kept))
            .await
            .map_err(failed)?;
        self.decided(ctx, decision, false).await
    }

    /// The answers of a user who is locked out, or who gave as many wrong answers to code
    /// steps as the window allows, do not reach the component: without a page of its own to
    /// show again, the step ends the login, as a failed authentication that does not tell
    /// why.
    async fn action(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Outcome> {
        if let Some(user) = ctx.user {
            let failures = attempts(ctx.tx, ctx.realm, user.id).await?;
            if locked(failures.as_ref(), ctx.request.now)
                || out_of_codes(ctx.tx, ctx.realm, user.id, ctx.request.now).await?
            {
                return Ok(Outcome::Failure(Failure::NotAuthenticated));
            }
        }
        let (settings, locales, kept) = inputs(ctx);
        let fields: Vec<(String, String)> = form
            .entries()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect();
        let decision = self
            .component
            .action(call(ctx, &settings, &locales, &kept), &fields)
            .await
            .map_err(failed)?;
        self.decided(ctx, decision, true).await
    }
}

impl fmt::Debug for ComponentAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ComponentAuthenticator")
            .finish_non_exhaustive()
    }
}

/// Shows `page`, keeping `state` for the answer.
fn challenge(ctx: &StepContext<'_>, page: ComponentPage, kept: &StringMap) -> AuthResult<Outcome> {
    let page = page
        .checked()
        .map_err(|reason| failed(ComponentError::new(reason)))?;
    let notes = state::notes(&StateKey::step(ctx.step.id), kept).map_err(failed)?;
    Ok(Outcome::Challenge {
        page: Page::Component(page),
        notes,
    })
}
