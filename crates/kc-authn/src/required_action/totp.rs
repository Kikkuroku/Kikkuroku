use async_trait::async_trait;
use kc_crypto::otp;
use kc_model::realm::OtpKind;
use kc_model::{
    Credential, CredentialData, CredentialId, CredentialKind, EventKind, OtpCredential, OtpMode,
    Secret, SecretMap, StringMap,
};

use super::elsewhere::signed_out_elsewhere;
use super::{ActionContext, ActionEvent, ActionOutcome, CredentialAction, RequiredActionProvider};
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{Message, Page};
use crate::vocabulary::{field, note};

/// Registers a code generator: shows a fresh secret and stores it once a code from it verifies.
#[derive(Debug, Clone, Copy, Default)]
pub struct ConfigureTotp;

#[async_trait]
impl RequiredActionProvider for ConfigureTotp {
    fn initiated_by_applications(&self) -> bool {
        true
    }

    fn credential_action(&self) -> Option<CredentialAction> {
        Some(CredentialAction::SetsUp(CredentialKind::Otp))
    }

    async fn challenge(&self, ctx: &ActionContext<'_>) -> AuthResult<ActionOutcome> {
        let secret = match ctx.session.secret_notes.get(note::TOTP_SECRET) {
            Some(secret) => secret.clone(),
            None => otp::generate_secret()?,
        };
        offer(ctx, &secret, None)
    }

    async fn process(&self, ctx: &ActionContext<'_>, form: &Form) -> AuthResult<ActionOutcome> {
        let Some(secret) = ctx.session.secret_notes.get(note::TOTP_SECRET).cloned() else {
            return self.challenge(ctx).await;
        };
        let draft = credential(ctx, secret.clone());
        let verified = form.get(field::OTP).and_then(|code| {
            otp::verify(
                &draft,
                code,
                ctx.flow.request.now,
                ctx.flow.realm.credentials.otp.look_ahead_window,
                false,
            )
            .ok()
            .flatten()
        });
        let Some(verified) = verified else {
            return offer(ctx, &secret, Some(Message::InvalidOtp));
        };
        let stored = ctx
            .flow
            .tx
            .credentials()
            .create(Credential::new(
                CredentialId::generate(),
                ctx.flow.realm.context(),
                ctx.user.id,
                CredentialData::Otp(verified),
                ctx.flow.request.now,
            ))
            .await?;
        signed_out_elsewhere(
            ctx,
            form,
            ActionEvent::about_credential(EventKind::UpdateCredential, &stored),
        )
        .await
    }
}

/// The credential the realm's OTP policy prescribes for `secret`.
fn credential(ctx: &ActionContext<'_>, secret: Secret) -> OtpCredential {
    let policy = &ctx.flow.realm.credentials.otp;
    OtpCredential {
        secret,
        algorithm: policy.algorithm,
        digits: policy.digits,
        mode: match policy.kind {
            OtpKind::Totp { period, .. } => OtpMode::Totp {
                period,
                last_used_step: None,
            },
            OtpKind::Hotp { initial_counter } => OtpMode::Hotp {
                counter: initial_counter,
            },
        },
    }
}

fn offer(
    ctx: &ActionContext<'_>,
    secret: &Secret,
    message: Option<Message>,
) -> AuthResult<ActionOutcome> {
    let issuer = ctx
        .flow
        .realm
        .display_name
        .clone()
        .unwrap_or_else(|| ctx.flow.realm.name.to_string());
    let draft = credential(ctx, secret.clone());
    let provisioning_uri = otp::provisioning_uri(&draft, &issuer, ctx.user.username.as_str())?;
    Ok(ActionOutcome::Challenge {
        page: Page::ConfigureTotp {
            secret: secret.clone(),
            provisioning_uri,
            message,
        },
        notes: StringMap::new(),
        secret_notes: SecretMap::from([(note::TOTP_SECRET.to_owned(), secret.clone())]),
        notifications: Vec::new(),
        events: Vec::new(),
    })
}
