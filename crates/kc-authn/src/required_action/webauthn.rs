use std::fmt;

use async_trait::async_trait;
use kc_crypto::webauthn::{
    Ceremony, CreationOptions, CredentialDescriptor, UserEntity, WebAuthnErrorKind, user_handle,
};
use kc_model::{
    Credential, CredentialData, CredentialId, CredentialKind, EventKind, SecretMap, User,
    WebAuthnCredential,
};

use super::elsewhere::signed_out_elsewhere;
use super::{ActionContext, ActionEvent, ActionOutcome, CredentialAction, RequiredActionProvider};
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{Message, Page};
use crate::vocabulary::field;
use crate::webauthn::{Answer, Role, Verifier, attestation, new_challenge, stored_challenge};

/// Registers a security key (`webauthn-register`) or a passkey
/// (`webauthn-register-passwordless`) under the realm's policy for it.
#[derive(Clone)]
pub struct RegisterWebAuthn {
    role: Role,
    verifier: Verifier,
}

impl RegisterWebAuthn {
    pub fn security_key(verifier: Verifier) -> Self {
        Self {
            role: Role::SecondFactor,
            verifier,
        }
    }

    pub fn passkey(verifier: Verifier) -> Self {
        Self {
            role: Role::Passkey,
            verifier,
        }
    }

    async fn page(
        &self,
        ctx: &ActionContext<'_>,
        message: Option<Message>,
    ) -> AuthResult<ActionOutcome> {
        let flow = ctx.flow;
        let policy = self.role.policy(flow.realm);
        let relying_party = self.role.relying_party(flow.realm, &flow.request.issuer)?;
        let exclude = if policy.avoid_same_authenticator {
            registered(ctx)
                .await?
                .iter()
                .map(CredentialDescriptor::of)
                .collect()
        } else {
            Vec::new()
        };
        let (challenge, notes) = new_challenge()?;
        let options = CreationOptions::new(
            policy,
            &relying_party,
            user_entity(ctx.user),
            &challenge,
            exclude,
        );
        let page = match self.role {
            Role::SecondFactor => Page::RegisterSecurityKey {
                options: Box::new(options),
                message,
            },
            Role::Passkey => Page::RegisterPasskey {
                options: Box::new(options),
                message,
            },
        };
        Ok(ActionOutcome::Challenge {
            page,
            notes,
            secret_notes: SecretMap::new(),
            notifications: Vec::new(),
            events: Vec::new(),
        })
    }
}

#[async_trait]
impl RequiredActionProvider for RegisterWebAuthn {
    fn initiated_by_applications(&self) -> bool {
        true
    }

    fn credential_action(&self) -> Option<CredentialAction> {
        Some(CredentialAction::SetsUp(match self.role {
            Role::SecondFactor => CredentialKind::WebAuthn,
            Role::Passkey => CredentialKind::Passkey,
        }))
    }

    async fn challenge(&self, ctx: &ActionContext<'_>) -> AuthResult<ActionOutcome> {
        self.page(ctx, None).await
    }

    async fn process(&self, ctx: &ActionContext<'_>, form: &Form) -> AuthResult<ActionOutcome> {
        let flow = ctx.flow;
        let Some(challenge) = stored_challenge(ctx.session) else {
            return self.page(ctx, None).await;
        };
        let response = match attestation(form) {
            Answer::Response(response) => response,
            Answer::Unavailable => return self.page(ctx, Some(Message::WebAuthnUnavailable)).await,
            Answer::Malformed => {
                return self
                    .page(ctx, Some(Message::WebAuthnRegistrationFailed))
                    .await;
            }
        };
        let relying_party = self.role.relying_party(flow.realm, &flow.request.issuer)?;
        let registered_credential = self.verifier.register(
            Ceremony {
                policy: self.role.policy(flow.realm),
                relying_party: &relying_party,
                challenge: &challenge,
                now: flow.request.now,
            },
            &response,
        );
        let credential = match registered_credential {
            Ok(credential) => credential,
            Err(err) if err.kind() == WebAuthnErrorKind::AuthenticatorNotAllowed => {
                let policy = self.role.policy(flow.realm);
                if !policy.acceptable_aaguids.is_empty() && policy.attestation_roots.is_empty() {
                    tracing::warn!(
                        realm = %flow.realm.name,
                        "the WebAuthn policy names acceptable authenticators but no attestation \
                         roots: nothing can be registered until roots are configured"
                    );
                }
                return self.page(ctx, Some(Message::AuthenticatorNotAllowed)).await;
            }
            Err(err) => {
                tracing::debug!(error = %err, "WebAuthn registration rejected");
                return self
                    .page(ctx, Some(Message::WebAuthnRegistrationFailed))
                    .await;
            }
        };
        let taken = flow
            .tx
            .credentials()
            .find_webauthn(flow.realm.context(), &credential.credential_id)
            .await?
            .is_some();
        if taken {
            return self
                .page(ctx, Some(Message::WebAuthnAlreadyRegistered))
                .await;
        }
        let stored = Credential::new(
            CredentialId::generate(),
            flow.realm.context(),
            ctx.user.id,
            CredentialData::WebAuthn(WebAuthnCredential {
                passkey: self.role.is_passkey(),
                ..credential
            }),
            flow.request.now,
        );
        let stored = match form.get(field::AUTHENTICATOR_LABEL) {
            Some(label) => stored.with_label(label),
            None => stored,
        };
        let stored = flow.tx.credentials().create(stored).await?;
        signed_out_elsewhere(
            ctx,
            form,
            ActionEvent::about_credential(EventKind::UpdateCredential, &stored),
        )
        .await
    }
}

/// All of the user's WebAuthn credentials, security keys and passkeys.
async fn registered(ctx: &ActionContext<'_>) -> AuthResult<Vec<WebAuthnCredential>> {
    Ok(ctx
        .flow
        .tx
        .credentials()
        .list_for_user(ctx.flow.realm.context(), ctx.user.id)
        .await?
        .into_iter()
        .filter_map(|credential| match credential.data {
            CredentialData::WebAuthn(webauthn) => Some(webauthn),
            _ => None,
        })
        .collect())
}

/// The user as authenticators show them: the username, and the full name when known.
fn user_entity(user: &User) -> UserEntity {
    let username = user.username.to_string();
    let display_name = match (&user.first_name, &user.last_name) {
        (Some(first), Some(last)) => [first.as_str(), last.as_str()].join(DISPLAY_NAME_SEPARATOR),
        (Some(name), None) | (None, Some(name)) => name.clone(),
        (None, None) => username.clone(),
    };
    UserEntity::new(&user_handle(user.id), username, display_name)
}

/// Between first and last name.
const DISPLAY_NAME_SEPARATOR: &str = " ";

impl fmt::Debug for RegisterWebAuthn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisterWebAuthn")
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}
