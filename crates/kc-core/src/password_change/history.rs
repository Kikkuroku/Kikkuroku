use std::num::NonZeroU32;

use kc_crypto::{CryptoError, HashVerifiers, PasswordHashing};
use kc_model::realm::PasswordPolicy;
use kc_model::{Credential, CredentialData, SaturatingTime, SecretHash, Timestamp};

use crate::password_policy::PolicyViolation;
use crate::password_work::{bulk_password_work, password_work};

use super::storing::StoredPasswords;
use super::{ChosenBy, PasswordChange};

/// The most previous passwords a policy can forbid: one change verifies the new password against
/// each of them.
pub const MAX_PASSWORD_HISTORY: NonZeroU32 = match NonZeroU32::new(24) {
    Some(most) => most,
    None => NonZeroU32::MIN,
};

/// Whether the password `credential` was set more than `policy.expire_after` before `now`.
pub fn password_expired(policy: &PasswordPolicy, credential: &Credential, now: Timestamp) -> bool {
    policy
        .expire_after
        .and_then(|lifetime| chrono::TimeDelta::from_std(lifetime).ok())
        .is_some_and(|lifetime| credential.created_at.saturating_add(lifetime) <= now)
}

pub(super) fn password_hash(credential: &Credential) -> Option<SecretHash> {
    match &credential.data {
        CredentialData::Password(hash) => Some(hash.clone()),
        _ => None,
    }
}

pub(super) fn history_hashes(credential: &Credential) -> Vec<SecretHash> {
    match &credential.data {
        CredentialData::PasswordHistory(hashes) => hashes.clone(),
        _ => Vec::new(),
    }
}

/// The violation of `password` repeating a password `change` may not repeat: one of the
/// policy's history, else, for a user, the current one.
pub(super) async fn reuse(
    change: &PasswordChange<'_>,
    stored: &StoredPasswords,
    password: &str,
) -> Result<Option<PolicyViolation>, CryptoError> {
    let (limit, violation) = match (change.policy.history, change.chosen_by) {
        (Some(limit), _) => (
            limit,
            PolicyViolation::Reused {
                history: limit.get(),
            },
        ),
        (None, ChosenBy::User) => (NonZeroU32::MIN, PolicyViolation::Current),
        (None, ChosenBy::Administrator | ChosenBy::Import) => return Ok(None),
    };
    let previous = stored.recent(limit.min(MAX_PASSWORD_HISTORY));
    if previous.is_empty() {
        return Ok(None);
    }
    Ok(
        reused(change.verifiers.clone(), previous, password.to_owned())
            .await?
            .then_some(violation),
    )
}

async fn reused(
    verifiers: HashVerifiers,
    previous: Vec<SecretHash>,
    password: String,
) -> Result<bool, CryptoError> {
    password_work(move || {
        previous
            .iter()
            .any(|hash| verifiers.verify(hash, &password))
    })
    .await
}

/// Hashes `password` on the blocking thread pool ([`password_work`]).
///
/// # Errors
///
/// When hashing fails.
pub async fn hash_password(
    hashing: PasswordHashing,
    password: String,
) -> Result<SecretHash, CryptoError> {
    password_work(move || hashing.hash(&password)).await?
}

/// Hashes `password` as bulk work ([`bulk_password_work`]): for callers hashing many
/// passwords in one request.
///
/// # Errors
///
/// When hashing fails or finds no turn in time.
pub async fn hash_password_in_bulk(
    hashing: PasswordHashing,
    password: String,
) -> Result<SecretHash, CryptoError> {
    bulk_password_work(move || hashing.hash(&password)).await?
}
