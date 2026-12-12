use async_trait::async_trait;
use kc_core::Factor;
use kc_crypto::verify_recovery_code;
use kc_model::vocabulary::required_action;
use kc_model::{Alias, Credential, CredentialData, CredentialKind, SecretHash, User};

use super::code_attempts::{out_of_codes, wrong_code};
use super::failures::{attempts, locked, record, succeeded};
use crate::error::{AuthError, AuthErrorKind, AuthResult};
use crate::form::Form;
use crate::outcome::{Message, Outcome, Page};
use crate::provider::{Authenticator, StepContext};
use crate::vocabulary::{field, label};

/// One of the user's unused recovery codes; each code works once. Using the last one removes
/// the credential and asks the user to set up new codes.
#[derive(Debug, Clone, Copy, Default)]
pub struct RecoveryCodeForm;

#[async_trait]
impl Authenticator for RecoveryCodeForm {
    fn requires_user(&self) -> bool {
        true
    }

    async fn configured_for(&self, ctx: &StepContext<'_>, user: &User) -> AuthResult<bool> {
        Ok(recovery_codes(ctx, user)
            .await?
            .is_some_and(|(_, codes)| !codes.is_empty()))
    }

    fn setup_action(&self) -> Option<&'static str> {
        Some(required_action::CONFIGURE_RECOVERY_CODES)
    }

    fn credential_kind(&self) -> Option<CredentialKind> {
        Some(CredentialKind::RecoveryCodes)
    }

    fn label(&self) -> Option<&'static str> {
        Some(label::RECOVERY_CODE)
    }

    async fn authenticate(&self, _: &StepContext<'_>) -> AuthResult<Outcome> {
        Ok(Outcome::page(Page::RecoveryCode { message: None }))
    }

    async fn action(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Outcome> {
        let invalid = Outcome::page(Page::RecoveryCode {
            message: Some(Message::InvalidRecoveryCode),
        });
        let (Some(user), Some(input)) = (ctx.user, form.get(field::RECOVERY_CODE)) else {
            return Ok(invalid);
        };
        let failures = attempts(ctx.tx, ctx.realm, user.id).await?;
        if locked(failures.as_ref(), ctx.request.now)
            || out_of_codes(ctx.tx, ctx.realm, user.id, ctx.request.now).await?
        {
            return Ok(invalid);
        }
        let matched = recovery_codes(ctx, user)
            .await?
            .and_then(|(credential, codes)| {
                let matched_at = codes
                    .iter()
                    .position(|code| verify_recovery_code(code, input))?;
                let remaining: Vec<_> = codes
                    .into_iter()
                    .enumerate()
                    .filter(|&(index, _)| index != matched_at)
                    .map(|(_, code)| code)
                    .collect();
                Some((credential, remaining))
            });
        let Some((credential, remaining)) = matched else {
            wrong_code(ctx.tx, ctx.realm, user.id, ctx.request.now).await?;
            let lockout = record(&ctx.outer(), user, failures, Factor::Second).await?;
            return Ok(invalid.recording(lockout));
        };
        succeeded(&ctx.outer(), user, failures, Factor::Second).await?;
        let user = if remaining.is_empty() {
            ctx.tx
                .credentials()
                .delete(ctx.realm.context(), credential.id)
                .await?;
            let action = Alias::parse(required_action::CONFIGURE_RECOVERY_CODES)
                .map_err(|err| AuthError::new(AuthErrorKind::Internal, err))?;
            Some(
                ctx.tx
                    .users()
                    .update(user.clone().with_required_action(action))
                    .await?,
            )
        } else {
            ctx.tx
                .credentials()
                .update(Credential {
                    data: CredentialData::RecoveryCodes(remaining),
                    ..credential
                })
                .await?;
            None
        };
        Ok(Outcome::Verified {
            user,
            kind: CredentialKind::RecoveryCodes,
        })
    }
}

/// The user's recovery codes credential and its unused codes.
async fn recovery_codes(
    ctx: &StepContext<'_>,
    user: &User,
) -> AuthResult<Option<(Credential, Vec<SecretHash>)>> {
    Ok(ctx
        .tx
        .credentials()
        .list_for_user(ctx.realm.context(), user.id)
        .await?
        .into_iter()
        .find_map(|credential| match &credential.data {
            CredentialData::RecoveryCodes(codes) => {
                let codes = codes.clone();
                Some((credential, codes))
            }
            _ => None,
        }))
}
