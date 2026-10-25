use async_trait::async_trait;

use super::{ActionContext, ActionOutcome, RequiredActionProvider};
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{Failure, Page};
use crate::vocabulary::field;

/// The user accepts the realm's terms; declining ends the login.
#[derive(Debug, Clone, Copy, Default)]
pub struct TermsAndConditions;

#[async_trait]
impl RequiredActionProvider for TermsAndConditions {
    fn initiated_by_applications(&self) -> bool {
        true
    }

    async fn challenge(&self, _: &ActionContext<'_>) -> AuthResult<ActionOutcome> {
        Ok(ActionOutcome::page(Page::Terms))
    }

    async fn process(&self, _: &ActionContext<'_>, form: &Form) -> AuthResult<ActionOutcome> {
        Ok(if form.get(field::TERMS) == Some(field::TERMS_ACCEPT) {
            ActionOutcome::Completed
        } else {
            ActionOutcome::Refused(Failure::AccessDenied(None))
        })
    }
}
