use async_trait::async_trait;

use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::Outcome;
use crate::provider::{Authenticator, StepContext};

/// Stands in for a provider this server does not implement yet: every run continues without
/// it.
#[derive(Debug, Clone, Copy, Default)]
pub struct Unavailable;

#[async_trait]
impl Authenticator for Unavailable {
    fn requires_user(&self) -> bool {
        false
    }

    async fn authenticate(&self, _: &StepContext<'_>) -> AuthResult<Outcome> {
        Ok(Outcome::Attempted)
    }

    async fn action(&self, _: &StepContext<'_>, _: &Form) -> AuthResult<Outcome> {
        Ok(Outcome::Attempted)
    }
}
