mod history;
mod storing;

use std::fmt;

use kc_crypto::{CryptoError, HashVerifiers, PasswordHashing};
use kc_model::realm::PasswordPolicy;
use kc_model::{SecretHash, Timestamp, User};
use kc_storage::{StorageError, TenantTransaction};

use crate::breached_passwords::{BreachedPasswords, breach_violation};
use crate::password_policy::{PolicyViolation, password_violations};

use self::history::reuse;
pub use self::history::{
    MAX_PASSWORD_HISTORY, hash_password, hash_password_in_bulk, password_expired,
};
use self::storing::StoredPasswords;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChosenBy {
    /// The user, who may not keep the current password.
    User,
    /// An administrator.
    Administrator,
    /// An import, which sets many passwords in one request: checked like an administrator's,
    /// hashed as bulk work.
    Import,
}

/// How a new password is checked and hashed.
#[derive(Clone, Copy)]
pub struct PasswordChange<'a> {
    pub policy: &'a PasswordPolicy,
    pub chosen_by: ChosenBy,
    pub hashing: PasswordHashing,
    /// What the current and previous hashes are checked with.
    pub verifiers: &'a HashVerifiers,
    /// Whom breached passwords are asked of, when the policy refuses them.
    pub breaches: &'a dyn BreachedPasswords,
    pub now: Timestamp,
}

impl fmt::Debug for PasswordChange<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordChange")
            .field("policy", self.policy)
            .field("chosen_by", &self.chosen_by)
            .field("hashing", &self.hashing)
            .field("now", &self.now)
            .finish_non_exhaustive()
    }
}

/// Makes `password` the password of `user` when the realm's policy accepts it, including its
/// history (the new password may not be the current one or one of the previous `history - 1`)
/// and, when it asks, breaches. A user may not keep the current password even without a
/// history. The password credential's `created_at` becomes `now`, which is what
/// `expire_after` counts from, and the replaced hash joins the history. Argon2 runs on the
/// blocking thread pool.
///
/// # Errors
/// Storage and hashing failures; a refused password is `Ok(Err(violations))`.
pub async fn change_password(
    tx: &dyn TenantTransaction,
    user: &User,
    password: &str,
    change: PasswordChange<'_>,
) -> Result<Result<(), Vec<PolicyViolation>>, PasswordChangeError> {
    let violations = password_violations(change.policy, password, user);
    if !violations.is_empty() {
        return Ok(Err(violations));
    }
    let stored = StoredPasswords::load(tx, user).await?;
    if let Some(reuse) = reuse(&change, &stored, password).await? {
        return Ok(Err(vec![reuse]));
    }
    if let Some(breached) = breach_violation(change.policy, change.breaches, password).await {
        return Ok(Err(vec![breached]));
    }
    let hash = match change.chosen_by {
        ChosenBy::Import => hash_password_in_bulk(change.hashing, password.to_owned()).await?,
        ChosenBy::User | ChosenBy::Administrator => {
            hash_password(change.hashing, password.to_owned()).await?
        }
    };
    stored
        .replace(tx, user, hash, change.policy, change.now)
        .await?;
    Ok(Ok(()))
}

/// Makes the already hashed `hash` the password of `user`, e.g. one imported from another
/// system. A hash hides the password from the policy, so only the history is kept up: the
/// replaced hash joins it and `created_at` becomes `now`.
///
/// # Errors
/// Storage failures.
pub async fn import_password_hash(
    tx: &dyn TenantTransaction,
    user: &User,
    hash: SecretHash,
    policy: &PasswordPolicy,
    now: Timestamp,
) -> Result<(), StorageError> {
    StoredPasswords::load(tx, user)
        .await?
        .replace(tx, user, hash, policy, now)
        .await
}

pub(super) fn to_usize(count: u32) -> usize {
    usize::try_from(count).unwrap_or(usize::MAX)
}

/// Storing a password failed; a password the policy refuses is not an error.
#[derive(Debug)]
pub enum PasswordChangeError {
    Storage(StorageError),
    Hashing(CryptoError),
}

impl fmt::Display for PasswordChangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(err) => err.fmt(f),
            Self::Hashing(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for PasswordChangeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Storage(err) => Some(err),
            Self::Hashing(err) => Some(err),
        }
    }
}

impl From<StorageError> for PasswordChangeError {
    fn from(err: StorageError) -> Self {
        Self::Storage(err)
    }
}

impl From<CryptoError> for PasswordChangeError {
    fn from(err: CryptoError) -> Self {
        Self::Hashing(err)
    }
}
