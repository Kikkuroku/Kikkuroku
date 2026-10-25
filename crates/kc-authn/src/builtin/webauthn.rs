use std::fmt;

use async_trait::async_trait;
use kc_core::Factor;
use kc_crypto::base64url;
use kc_crypto::webauthn::{
    Asserted, Ceremony, CeremonyVerifier, Counter, CredentialDescriptor, RequestOptions, user_of,
};
use kc_model::realm::{SignCountRegression, WebAuthnPolicy};
use kc_model::vocabulary::required_action;
use kc_model::{Credential, CredentialData, CredentialKind, StringMap, User};

use super::password::{Refusal, record, succeeded};
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{Failure, Message, Outcome, Page};
use crate::provider::{Authenticator, StepContext};
use crate::vocabulary::{label, note};
use crate::webauthn::{Answer, Role, Verifier, assertion, new_challenge, stored_challenge};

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

pub(super) fn passkey_verified(user: User) -> Outcome {
    Outcome::Verified {
        user: Some(user),
        kind: CredentialKind::Passkey,
    }
}

/// An earlier step of the flow signed the user in with a passkey.
pub(super) fn signed_in_with_passkey(ctx: &StepContext<'_>) -> bool {
    ctx.user.is_some()
        && ctx
            .session
            .progress
            .verified
            .contains(&CredentialKind::Passkey)
}

/// Passkey options for a username form, when the realm offers passkeys there.
pub(super) async fn conditional_passkey(
    ctx: &StepContext<'_>,
) -> AuthResult<(Option<Box<RequestOptions>>, StringMap)> {
    if ctx.realm.credentials.passkeys_enabled && ctx.user.is_none() {
        let (options, notes) = request(ctx, Role::Passkey, None).await?;
        Ok((Some(Box::new(options)), notes))
    } else {
        Ok((None, StringMap::new()))
    }
}

/// Request options for `role` and the notes that keep their challenge; `user` limits them to
/// the user's credentials, else any discoverable credential may answer.
async fn request(
    ctx: &StepContext<'_>,
    role: Role,
    user: Option<&User>,
) -> AuthResult<(RequestOptions, StringMap)> {
    let relying_party = role.relying_party(ctx.realm, &ctx.request.issuer)?;
    let allow = match user {
        Some(user) => role
            .credentials(ctx.tx, ctx.realm, user.id)
            .await?
            .iter()
            .map(|(_, credential)| CredentialDescriptor::of(credential))
            .collect(),
        None => Vec::new(),
    };
    let (challenge, notes) = new_challenge()?;
    let options = RequestOptions::new(role.policy(ctx.realm), &relying_party, &challenge, allow);
    Ok((options, notes))
}

/// The user whose credential of `role` signed the assertion in `form`: `user`, or without
/// one the user the credential's user handle names. Unknown credentials, locked-out users and
/// failed checks all get the same message; failures count towards brute-force protection.
/// Disabled users are told so only after their credential verified.
pub(super) async fn verify_assertion(
    ctx: &StepContext<'_>,
    verifier: &dyn CeremonyVerifier,
    role: Role,
    user: Option<&User>,
    form: &Form,
) -> AuthResult<Result<User, Refusal>> {
    let invalid = Ok(Err(Message::InvalidWebAuthn.into()));
    let response = match assertion(form) {
        Answer::Response(response) => response,
        Answer::Unavailable => return Ok(Err(Message::WebAuthnUnavailable.into())),
        Answer::Malformed => return invalid,
    };
    let Some(challenge) = stored_challenge(ctx.session) else {
        return invalid;
    };
    let named = response.user_handle.as_deref().map(user_of);
    let user = match (user, named) {
        (Some(user), None) => user.clone(),
        (Some(user), Some(Some(id))) if id == user.id => user.clone(),
        (None, Some(Some(id))) => match ctx.tx.users().get(ctx.realm.context(), id).await? {
            Some(user) => user,
            None => return invalid,
        },
        _ => return invalid,
    };
    let realm = ctx.realm.context();
    let failures = ctx.tx.login_failures().get(realm, user.id).await?;
    if failures
        .as_ref()
        .is_some_and(|failures| failures.is_locked(ctx.request.now))
    {
        return invalid;
    }
    let presented = base64url(&response.credential_id);
    let factor = if role.is_passkey() {
        Factor::First
    } else {
        Factor::Second
    };
    let found = role
        .credentials(ctx.tx, ctx.realm, user.id)
        .await?
        .into_iter()
        .find(|(_, webauthn)| webauthn.credential_id == presented);
    let policy = role.policy(ctx.realm);
    let relying_party = role.relying_party(ctx.realm, &ctx.request.issuer)?;
    let accepted = found.and_then(|(credential, webauthn)| {
        verifier
            .authenticate(
                Ceremony {
                    policy,
                    relying_party: &relying_party,
                    challenge: &challenge,
                },
                &webauthn,
                &response,
            )
            .ok()
            .filter(|asserted| counter_accepted(policy, asserted))
            .map(|asserted| (credential, asserted))
    });
    let Some((credential, asserted)) = accepted else {
        let lockout = record(ctx, &user, failures, factor).await?;
        return Ok(Err(Refusal {
            message: Message::InvalidWebAuthn,
            lockout,
            user: Some(user.id),
        }));
    };
    if !user.enabled {
        return Ok(Err(Message::AccountDisabled.into()));
    }
    ctx.tx
        .credentials()
        .update(Credential {
            data: CredentialData::WebAuthn(asserted.credential),
            ..credential
        })
        .await?;
    succeeded(ctx, &user, failures, factor).await?;
    Ok(Ok(user))
}

fn counter_accepted(policy: &WebAuthnPolicy, asserted: &Asserted) -> bool {
    match (asserted.counter, policy.sign_count_regression) {
        (Counter::Regressed { stored, received }, regression) => {
            let accepted = regression == SignCountRegression::Accept;
            tracing::warn!(
                stored,
                received,
                accepted,
                "WebAuthn signature counter regressed"
            );
            accepted
        }
        (Counter::Unsupported | Counter::Advanced, _) => true,
    }
}

impl fmt::Debug for SecurityKeyForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurityKeyForm").finish_non_exhaustive()
    }
}

impl fmt::Debug for PasskeyForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyForm").finish_non_exhaustive()
    }
}
