use std::fmt;

use async_trait::async_trait;
use kc_model::vocabulary::required_action;
use kc_model::{CredentialKind, User};

use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{Failure, Message, Outcome, Page};
use crate::provider::{Authenticator, StepContext};
use crate::vocabulary::label;
use crate::webauthn::{Role, Verifier};

use super::{request, verify_assertion};

/// A security key of the user an earlier step identified: WebAuthn as a second factor.
#[derive(Clone)]
pub struct SecurityKeyForm {
    verifier: Verifier,
}

impl SecurityKeyForm {
    pub fn new(verifier: Verifier) -> Self {
        Self { verifier }
    }
}

#[async_trait]
impl Authenticator for SecurityKeyForm {
    fn requires_user(&self) -> bool {
        true
    }

    async fn configured_for(&self, ctx: &StepContext<'_>, user: &User) -> AuthResult<bool> {
        Ok(!Role::SecondFactor
            .credentials(ctx.tx, ctx.realm, user.id)
            .await?
            .is_empty())
    }

    fn setup_action(&self) -> Option<&'static str> {
        Some(required_action::WEBAUTHN_REGISTER)
    }

    fn credential_kind(&self) -> Option<CredentialKind> {
        Some(CredentialKind::WebAuthn)
    }

    fn label(&self) -> Option<&'static str> {
        Some(label::SECURITY_KEY)
    }

    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome> {
        security_key_page(ctx, None).await
    }

    async fn action(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Outcome> {
        let Some(user) = ctx.user else {
            return Ok(Outcome::Failure(Failure::UnknownUser));
        };
        match verify_assertion(
            ctx,
            self.verifier.as_ref(),
            Role::SecondFactor,
            Some(user),
            form,
        )
        .await?
        {
            Ok(_) => Ok(Outcome::Verified {
                user: None,
                kind: CredentialKind::WebAuthn,
            }),
            Err(refusal) => {
                let page = security_key_page(ctx, Some(refusal.message)).await?;
                Ok(refusal.then(page))
            }
        }
    }
}

async fn security_key_page(ctx: &StepContext<'_>, message: Option<Message>) -> AuthResult<Outcome> {
    let (options, notes) = request(ctx, Role::SecondFactor, ctx.user).await?;
    Ok(Outcome::Challenge {
        page: Page::SecurityKey {
            options: Box::new(options),
            message,
        },
        notes,
    })
}

impl fmt::Debug for SecurityKeyForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurityKeyForm").finish_non_exhaustive()
    }
}
