use kc_core::{Factor, password_expired};
use kc_federation::PasswordCheck;
use kc_model::{Credential, LoginFailures, User};

use super::failures::{locked, record, succeeded};
use super::lookup::passes_over;
use super::refusal::Refusal;
use super::stored_password::{
    decoy, outdated, password_credential, password_of, rehash, require_new_password, verify,
};
use crate::engine::FlowContext;
use crate::error::AuthResult;
use crate::outcome::Message;

/// A password found to be the user's.
#[derive(Debug)]
pub(crate) struct Proof {
    pub(crate) user: User,
    expired: bool,
    /// The realm's credential it matched; a federation provider's passwords have none.
    stored: Option<Credential>,
}

/// `user` when `password` is theirs, else the message to show. `None` stands for a name
/// nobody has; it takes the same work to reject. An expired password signs the user in to
/// change it, and a hash made with outdated parameters is replaced.
pub(crate) async fn check_password(
    ctx: &FlowContext<'_>,
    user: Option<User>,
    password: &str,
) -> AuthResult<Result<User, Refusal>> {
    let Some(user) = user else {
        verify(ctx.verifiers, decoy()?, password.to_owned()).await?;
        return Ok(Err(Message::InvalidCredentials.into()));
    };
    let proof = match verify_password(ctx, user, password).await? {
        Ok(proof) => proof,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let user = if proof.expired {
        require_new_password(ctx, proof.user).await?
    } else {
        proof.user
    };
    if let Some(credential) = proof.stored.filter(outdated) {
        rehash(ctx, credential, password).await?;
    }
    Ok(Ok(user))
}

/// Proof that `password` is `user`'s, else the message to show. Users who are locked out are
/// rejected like wrong passwords, disabled users only once the password is right; failed
/// attempts count towards the realm's brute-force protection.
pub(crate) async fn verify_password(
    ctx: &FlowContext<'_>,
    user: User,
    password: &str,
) -> AuthResult<Result<Proof, Refusal>> {
    let failures = ctx
        .tx
        .login_failures()
        .get(ctx.realm.context(), user.id)
        .await?;
    if locked(failures.as_ref(), ctx.request.now) {
        verify(ctx.verifiers, decoy()?, password.to_owned()).await?;
        return Ok(Err(
            Refusal::from(Message::InvalidCredentials).for_user(&user)
        ));
    }
    let credential = password_credential(ctx, &user).await?;
    let federated = match ctx
        .federation
        .authenticate(ctx.tx, ctx.realm, &user, (password, credential.is_some()))
        .await
    {
        Ok(federated) => federated,
        Err(err) if passes_over(&err) => {
            return Ok(Err(
                Refusal::from(Message::InvalidCredentials).for_user(&user)
            ));
        }
        Err(err) => return Err(err.into()),
    };
    if let Some(check) = federated {
        return federated_password(ctx, user, failures, check).await;
    }
    let hash = match credential.as_ref().and_then(password_of) {
        Some(hash) => hash.clone(),
        None => decoy()?,
    };
    if !(verify(ctx.verifiers, hash, password.to_owned()).await? && credential.is_some()) {
        return refused(ctx, user, failures).await;
    }
    if !user.enabled {
        return Ok(Err(Message::AccountDisabled.into()));
    }
    succeeded(ctx, &user, failures, Factor::First).await?;
    let expired = credential.as_ref().is_some_and(|credential| {
        password_expired(&ctx.realm.credentials.password, credential, ctx.request.now)
    });
    Ok(Ok(Proof {
        user,
        expired,
        stored: credential,
    }))
}

/// The answer to a password the federation provider of `user` found valid or not: failures
/// count towards brute-force protection as for local passwords; expiry is the provider's.
async fn federated_password(
    ctx: &FlowContext<'_>,
    user: User,
    failures: Option<LoginFailures>,
    check: PasswordCheck,
) -> AuthResult<Result<Proof, Refusal>> {
    match check {
        PasswordCheck::Invalid => refused(ctx, user, failures).await,
        PasswordCheck::Disabled => Ok(Err(Message::AccountDisabled.into())),
        PasswordCheck::Valid | PasswordCheck::Expired if !user.enabled => {
            Ok(Err(Message::AccountDisabled.into()))
        }
        PasswordCheck::Valid | PasswordCheck::Expired => {
            succeeded(ctx, &user, failures, Factor::First).await?;
            Ok(Ok(Proof {
                user,
                expired: check == PasswordCheck::Expired,
                stored: None,
            }))
        }
    }
}

/// A wrong password, counted towards the realm's brute-force protection.
async fn refused(
    ctx: &FlowContext<'_>,
    user: User,
    failures: Option<LoginFailures>,
) -> AuthResult<Result<Proof, Refusal>> {
    let lockout = record(ctx, &user, failures, Factor::First).await?;
    Ok(Err(Refusal {
        message: Message::InvalidCredentials,
        lockout,
        user: Some(user.id),
    }))
}
