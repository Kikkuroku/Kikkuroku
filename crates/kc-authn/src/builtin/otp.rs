use async_trait::async_trait;
use kc_core::Factor;
use kc_crypto::otp;
use kc_model::realm::OtpKind;
use kc_model::vocabulary::required_action;
use kc_model::{Credential, CredentialData, CredentialKind, User};

use super::password::{record, succeeded};
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{Message, Outcome, Page};
use crate::provider::{Authenticator, StepContext};
use crate::vocabulary::field;

/// A one-time code from one of the user's OTP credentials.
#[derive(Debug, Clone, Copy, Default)]
pub struct OtpForm;

#[async_trait]
impl Authenticator for OtpForm {
    fn requires_user(&self) -> bool {
        true
    }

    async fn configured_for(&self, ctx: &StepContext<'_>, user: &User) -> AuthResult<bool> {
        Ok(!otp_credentials(ctx, user).await?.is_empty())
    }

    fn setup_action(&self) -> Option<&'static str> {
        Some(required_action::CONFIGURE_TOTP)
    }

    fn credential_kind(&self) -> Option<CredentialKind> {
        Some(CredentialKind::Otp)
    }

    async fn authenticate(&self, _: &StepContext<'_>) -> AuthResult<Outcome> {
        Ok(Outcome::page(Page::Otp { message: None }))
    }

    async fn action(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Outcome> {
        let invalid = Outcome::page(Page::Otp {
            message: Some(Message::InvalidOtp),
        });
        let (Some(user), Some(code)) = (ctx.user, form.get(field::OTP)) else {
            return Ok(invalid);
        };
        let policy = &ctx.realm.credentials.otp;
        let reusable = matches!(
            policy.kind,
            OtpKind::Totp {
                code_reusable: true,
                ..
            }
        );
        let accepted = otp_credentials(ctx, user)
            .await?
            .into_iter()
            .find_map(|credential| {
                let CredentialData::Otp(data) = &credential.data else {
                    return None;
                };
                otp::verify(
                    data,
                    code,
                    ctx.request.now,
                    policy.look_ahead_window,
                    reusable,
                )
                .ok()
                .flatten()
                .map(|updated| Credential {
                    data: CredentialData::Otp(updated),
                    ..credential
                })
            });
        let failures = ctx
            .tx
            .login_failures()
            .get(ctx.realm.context(), user.id)
            .await?;
        if let Some(credential) = accepted {
            ctx.tx.credentials().update(credential).await?;
            succeeded(ctx, user, failures, Factor::Second).await?;
            Ok(Outcome::Verified {
                user: None,
                kind: CredentialKind::Otp,
            })
        } else {
            let lockout = record(ctx, user, failures, Factor::Second).await?;
            Ok(invalid.recording(lockout))
        }
    }
}

async fn otp_credentials(ctx: &StepContext<'_>, user: &User) -> AuthResult<Vec<Credential>> {
    Ok(ctx
        .tx
        .credentials()
        .list_for_user(ctx.realm.context(), user.id)
        .await?
        .into_iter()
        .filter(|credential| matches!(credential.data, CredentialData::Otp(_)))
        .collect())
}
