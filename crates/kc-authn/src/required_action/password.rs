use async_trait::async_trait;
use kc_core::{
    ChosenBy, PasswordChange, PasswordChangeError, PolicyViolation, change_password,
    password_violations,
};
use kc_crypto::PasswordHashing;
use kc_federation::{FederationErrorKind, PasswordHandling};
use kc_model::vocabulary::required_action::UPDATE_PASSWORD;
use kc_model::{CredentialKind, EventKind, SecretMap, StringMap, User};

use super::current_password::{self, Refused};
use super::elsewhere::signed_out_elsewhere;
use super::new_password::{PasswordProblem, confirmed_password};
use super::{ActionContext, ActionEvent, ActionOutcome, CredentialAction, RequiredActionProvider};
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{CurrentPassword, Message, Page};
use crate::vocabulary::{event_detail, field};

/// Sets a new password that satisfies the realm's password policy.
#[derive(Debug, Clone, Copy, Default)]
pub struct UpdatePassword;

/// The page asking for a new password, with the current one when `current` says so.
fn page(
    current: CurrentPassword,
    message: Option<Message>,
    violations: Vec<PolicyViolation>,
) -> ActionOutcome {
    ActionOutcome::page(Page::UpdatePassword {
        current,
        message,
        violations,
    })
}

/// The page again, after a current password that was not taken.
fn refused(Refused { message, events }: Refused) -> ActionOutcome {
    ActionOutcome::Challenge {
        page: Page::UpdatePassword {
            current: CurrentPassword::Asked,
            message: Some(message),
            violations: Vec::new(),
        },
        notes: StringMap::new(),
        secret_notes: SecretMap::new(),
        notifications: Vec::new(),
        events,
    }
}

#[async_trait]
impl RequiredActionProvider for UpdatePassword {
    fn initiated_by_applications(&self) -> bool {
        true
    }

    fn credential_action(&self) -> Option<CredentialAction> {
        Some(CredentialAction::SetsUp(CredentialKind::Password))
    }

    async fn challenge(&self, ctx: &ActionContext<'_>) -> AuthResult<ActionOutcome> {
        let handling = ctx.locked().await?.password;
        let message = (handling == PasswordHandling::Locked).then_some(Message::PasswordReadOnly);
        let current = current_password::asked(ctx, handling).await?;
        Ok(page(current, message, Vec::new()))
    }

    /// A password a read-only federation provider owns is not changed, and the action stays
    /// pending; a writable provider takes the new password once the realm's policy accepts it.
    async fn process(&self, ctx: &ActionContext<'_>, form: &Form) -> AuthResult<ActionOutcome> {
        let handling = ctx.locked().await?.password;
        let current = current_password::asked(ctx, handling).await?;
        let again = |message, violations| page(current, Some(message), violations);
        if handling == PasswordHandling::Locked {
            return Ok(again(Message::PasswordReadOnly, Vec::new()));
        }
        let password = match confirmed_password(form, field::PASSWORD_NEW) {
            Ok(password) => password,
            Err(PasswordProblem::Missing) => {
                return Ok(again(Message::MissingPassword, Vec::new()));
            }
            Err(PasswordProblem::Mismatch) => {
                return Ok(again(Message::PasswordMismatch, Vec::new()));
            }
            Err(PasswordProblem::Policy(violations)) => {
                return Ok(again(Message::PasswordPolicy, violations));
            }
        };
        if current == CurrentPassword::Asked
            && let Some(refusal) = current_password::refusal(ctx, form).await?
        {
            return Ok(refused(refusal));
        }
        if handling == PasswordHandling::Provider {
            return provider_password(ctx, form, password, current).await;
        }
        let change = PasswordChange {
            policy: &ctx.flow.realm.credentials.password,
            chosen_by: ChosenBy::User,
            hashing: PasswordHashing::default(),
            verifiers: ctx.flow.verifiers,
            breaches: ctx.flow.breaches,
            now: ctx.flow.request.now,
        };
        match change_password(ctx.flow.tx, ctx.user, password, change).await {
            Ok(Ok(())) => signed_out_elsewhere(ctx, form, updated()).await,
            Ok(Err(violations)) => Ok(again(Message::PasswordPolicy, violations)),
            Err(PasswordChangeError::Storage(err)) => Err(err.into()),
            Err(PasswordChangeError::Hashing(err)) => Err(err.into()),
        }
    }
}

fn updated() -> ActionEvent {
    ActionEvent::new(EventKind::UpdatePassword).with_detail(
        event_detail::CREDENTIAL_TYPE,
        CredentialKind::Password.as_str(),
    )
}

/// Writes `password` to the user's writable provider once the realm's policy accepts it; a
/// password the directory refuses, e.g. by its own policy, is shown as against the policy.
async fn provider_password(
    ctx: &ActionContext<'_>,
    form: &Form,
    password: &str,
    current: CurrentPassword,
) -> AuthResult<ActionOutcome> {
    let violations = password_violations(&ctx.flow.realm.credentials.password, password, ctx.user);
    if !violations.is_empty() {
        return Ok(page(current, Some(Message::PasswordPolicy), violations));
    }
    match ctx
        .flow
        .federation
        .write_password(ctx.flow.tx, ctx.flow.realm, &changed(ctx.user), password)
        .await
    {
        Ok(()) => signed_out_elsewhere(ctx, form, updated()).await,
        Err(err) if err.kind() == FederationErrorKind::Refused => {
            Ok(page(current, Some(Message::PasswordPolicy), Vec::new()))
        }
        Err(err) => Err(err.into()),
    }
}

/// `user` once their new password answers a pending change.
fn changed(user: &User) -> User {
    User {
        required_actions: user
            .required_actions
            .iter()
            .filter(|action| action.as_str() != UPDATE_PASSWORD)
            .cloned()
            .collect(),
        ..user.clone()
    }
}
