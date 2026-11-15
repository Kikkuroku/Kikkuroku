use std::fmt;

use async_trait::async_trait;
use kc_crypto::webauthn::RequestOptions;
use kc_model::vocabulary::required_action;
use kc_model::{CredentialKind, StringMap, User};

use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{Message, Outcome, Page};
use crate::provider::{Authenticator, StepContext};
use crate::vocabulary::{label, note};
use crate::webauthn::{Role, Verifier};

use super::{request, verify_assertion};

/// A passkey: a discoverable credential that tells who the user is. After an earlier step
/// identified the user it must be theirs; after a name nobody has, no passkey is accepted. The
/// page never lists credentials, so it looks the same for every name.
#[derive(Clone)]
pub struct PasskeyForm {
    verifier: Verifier,
}

impl PasskeyForm {
    pub fn new(verifier: Verifier) -> Self {
        Self { verifier }
    }
}

#[async_trait]
impl Authenticator for PasskeyForm {
    fn requires_user(&self) -> bool {
        false
    }

    async fn configured_for(&self, ctx: &StepContext<'_>, user: &User) -> AuthResult<bool> {
        Ok(!Role::Passkey
            .credentials(ctx.tx, ctx.realm, user.id)
            .await?
            .is_empty())
    }

    fn setup_action(&self) -> Option<&'static str> {
        Some(required_action::WEBAUTHN_REGISTER_PASSWORDLESS)
    }

    fn credential_kind(&self) -> Option<CredentialKind> {
        Some(CredentialKind::Passkey)
    }

    fn label(&self) -> Option<&'static str> {
        Some(label::PASSKEY)
    }

    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome> {
        passkey_page(ctx, None).await
    }

    async fn action(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Outcome> {
        let named_nobody =
            ctx.user.is_none() && ctx.session.notes.contains_key(note::ATTEMPTED_USERNAME);
        if named_nobody {
            return passkey_page(ctx, Some(Message::InvalidWebAuthn)).await;
        }
        match verify_assertion(ctx, self.verifier.as_ref(), Role::Passkey, ctx.user, form).await? {
            Ok(user) => Ok(passkey_verified(user)),
            Err(refusal) => {
                let page = passkey_page(ctx, Some(refusal.message)).await?;
                Ok(refusal.then(page))
            }
        }
    }
}

async fn passkey_page(ctx: &StepContext<'_>, message: Option<Message>) -> AuthResult<Outcome> {
    let (options, notes) = request(ctx, Role::Passkey, None).await?;
    Ok(Outcome::Challenge {
        page: Page::Passkey {
            options: Box::new(options),
            message,
        },
        notes,
    })
}

pub(in crate::builtin) fn passkey_verified(user: User) -> Outcome {
    Outcome::Verified {
        user: Some(user),
        kind: CredentialKind::Passkey,
    }
}

/// An earlier step of the flow signed the user in with a passkey.
pub(in crate::builtin) fn signed_in_with_passkey(ctx: &StepContext<'_>) -> bool {
    ctx.user.is_some()
        && ctx
            .session
            .progress
            .verified
            .contains(&CredentialKind::Passkey)
}

/// Passkey options for a username form, when the realm offers passkeys there.
pub(in crate::builtin) async fn conditional_passkey(
    ctx: &StepContext<'_>,
) -> AuthResult<(Option<Box<RequestOptions>>, StringMap)> {
    if ctx.realm.credentials.passkeys_enabled && ctx.user.is_none() {
        let (options, notes) = request(ctx, Role::Passkey, None).await?;
        Ok((Some(Box::new(options)), notes))
    } else {
        Ok((None, StringMap::new()))
    }
}

impl fmt::Debug for PasskeyForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyForm").finish_non_exhaustive()
    }
}
