mod passkey;
mod security_key;

use kc_core::Factor;
use kc_crypto::base64url;
use kc_crypto::webauthn::{
    Asserted, Ceremony, CeremonyVerifier, Counter, CredentialDescriptor, RequestOptions, user_of,
};
use kc_model::realm::{SignCountRegression, WebAuthnPolicy};
use kc_model::{Credential, CredentialData, StringMap, User};

use super::failures::{attempts, locked, record, succeeded};
use super::refusal::Refusal;
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::Message;
use crate::provider::StepContext;
use crate::webauthn::{Answer, Role, assertion, new_challenge, stored_challenge};

pub use self::passkey::PasskeyForm;
pub(super) use self::passkey::{conditional_passkey, passkey_verified, signed_in_with_passkey};
pub use self::security_key::SecurityKeyForm;

/// Request options for `role` and the notes that keep their challenge; `user` limits them to
/// the user's credentials, else any discoverable credential may answer.
pub(super) async fn request(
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
    let failures = attempts(ctx.tx, ctx.realm, user.id).await?;
    if locked(failures.as_ref(), ctx.request.now) {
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
                    now: ctx.request.now,
                },
                &webauthn,
                &response,
            )
            .ok()
            .filter(|asserted| counter_accepted(policy, asserted))
            .map(|asserted| (credential, asserted))
    });
    let Some((credential, asserted)) = accepted else {
        let lockout = record(&ctx.outer(), &user, failures, factor).await?;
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
    succeeded(&ctx.outer(), &user, failures, factor).await?;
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
