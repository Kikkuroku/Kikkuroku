use async_trait::async_trait;
use kc_core::Factor;
use kc_crypto::otp;
use kc_model::realm::OtpKind;
use kc_model::vocabulary::required_action;
use kc_model::{Credential, CredentialData, CredentialKind, User};

use super::code_attempts::{out_of_codes, wrong_code};
use super::failures::{attempts, locked, record, succeeded};
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{CredentialChoice, Message, Outcome, Page};
use crate::provider::{Authenticator, StepContext};
use crate::vocabulary::{field, label};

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

    fn label(&self) -> Option<&'static str> {
        Some(label::OTP)
    }

    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome> {
        let credentials = match ctx.user {
            Some(user) => otp_credentials(ctx, user).await?,
            None => Vec::new(),
        };
        Ok(Outcome::page(otp_page(&credentials, None, None)))
    }

    async fn action(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Outcome> {
        let Some(user) = ctx.user else {
            return Ok(Outcome::page(otp_page(
                &[],
                None,
                Some(Message::InvalidOtp),
            )));
        };
        let credentials = otp_credentials(ctx, user).await?;
        let selected = chosen(&credentials, form.get(field::SELECTED_CREDENTIAL));
        let invalid = Outcome::page(otp_page(&credentials, selected, Some(Message::InvalidOtp)));
        let Some(code) = form.get(field::OTP) else {
            return Ok(invalid);
        };
        let failures = attempts(ctx.tx, ctx.realm, user.id).await?;
        if locked(failures.as_ref(), ctx.request.now)
            || out_of_codes(ctx.tx, ctx.realm, user.id, ctx.request.now).await?
        {
            return Ok(invalid);
        }
        let policy = &ctx.realm.credentials.otp;
        let reusable = matches!(
            policy.kind,
            OtpKind::Totp {
                code_reusable: true,
                ..
            }
        );
        let accepted = selected.and_then(|credential| {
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
                ..credential.clone()
            })
        });
        if let Some(credential) = accepted {
            ctx.tx.credentials().update(credential).await?;
            succeeded(&ctx.outer(), user, failures, Factor::Second).await?;
            Ok(Outcome::Verified {
                user: None,
                kind: CredentialKind::Otp,
            })
        } else {
            wrong_code(ctx.tx, ctx.realm, user.id, ctx.request.now).await?;
            let lockout = record(&ctx.outer(), user, failures, Factor::Second).await?;
            Ok(invalid.recording(lockout))
        }
    }
}

/// The credential the form names, else the user's first; none when the form names one the user
/// does not have.
fn chosen<'a>(credentials: &'a [Credential], id: Option<&str>) -> Option<&'a Credential> {
    match id.filter(|id| !id.is_empty()) {
        Some(id) => credentials
            .iter()
            .find(|credential| credential.id.to_string() == id),
        None => credentials.first(),
    }
}

/// The page asking for a code of `selected` (else of the first of `credentials`), offering the
/// others when there are several.
fn otp_page(
    credentials: &[Credential],
    selected: Option<&Credential>,
    message: Option<Message>,
) -> Page {
    let choices = if credentials.len() > 1 {
        credentials
            .iter()
            .map(|credential| CredentialChoice {
                id: credential.id,
                label: credential.label.clone(),
            })
            .collect()
    } else {
        Vec::new()
    };
    Page::Otp {
        credentials: choices,
        selected: selected
            .or(credentials.first())
            .map(|credential| credential.id),
        message,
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
