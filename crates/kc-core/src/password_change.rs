use std::fmt;

use kc_crypto::{CryptoError, PasswordHashing, verify_password};
use kc_model::realm::PasswordPolicy;
use kc_model::{
    Credential, CredentialData, CredentialId, RealmScoped, SecretHash, Timestamp, User,
};
use kc_storage::{StorageError, TenantTransaction};

use crate::password_policy::{PolicyViolation, password_violations};

/// How a new password is checked and hashed.
#[derive(Debug, Clone, Copy)]
pub struct PasswordChange<'a> {
    pub policy: &'a PasswordPolicy,
    pub hashing: PasswordHashing,
    pub now: Timestamp,
}

/// Makes `password` the password of `user` when the realm's policy accepts it, including its
/// history: the new password may not be the current one or one of the previous
/// `history - 1`. The password credential's `created_at` becomes `now`, which is what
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
    let realm = user.realm_context();
    let credentials = tx.credentials().list_for_user(realm, user.id).await?;
    let current = credentials
        .iter()
        .find(|credential| matches!(credential.data, CredentialData::Password(_)));
    let history = credentials
        .iter()
        .find(|credential| matches!(credential.data, CredentialData::PasswordHistory(_)));
    let previous: Vec<SecretHash> = current
        .and_then(password_hash)
        .into_iter()
        .chain(history.map(history_hashes).unwrap_or_default())
        .collect();
    if let Some(limit) = change.policy.history {
        let recent: Vec<SecretHash> = previous
            .iter()
            .take(to_usize(limit.get()))
            .cloned()
            .collect();
        if reused(recent, password.to_owned()).await {
            return Ok(Err(vec![PolicyViolation::Reused {
                history: limit.get(),
            }]));
        }
    }
    let hash = hash(change.hashing, password.to_owned()).await?;
    let credentials_repo = tx.credentials();
    match current {
        Some(credential) => {
            credentials_repo
                .update(Credential {
                    data: CredentialData::Password(hash),
                    created_at: change.now,
                    ..credential.clone()
                })
                .await?
        }
        None => {
            credentials_repo
                .create(Credential::new(
                    CredentialId::generate(),
                    realm,
                    user.id,
                    CredentialData::Password(hash),
                    change.now,
                ))
                .await?
        }
    };
    let kept = change
        .policy
        .history
        .map_or(0, |limit| to_usize(limit.get()).saturating_sub(1));
    let remembered: Vec<SecretHash> = previous.into_iter().take(kept).collect();
    match (history, remembered.is_empty()) {
        (Some(credential), false) => {
            credentials_repo
                .update(Credential {
                    data: CredentialData::PasswordHistory(remembered),
                    ..credential.clone()
                })
                .await?;
        }
        (Some(credential), true) => {
            credentials_repo.delete(realm, credential.id).await?;
        }
        (None, false) => {
            credentials_repo
                .create(Credential::new(
                    CredentialId::generate(),
                    realm,
                    user.id,
                    CredentialData::PasswordHistory(remembered),
                    change.now,
                ))
                .await?;
        }
        (None, true) => {}
    }
    Ok(Ok(()))
}

/// Whether the password `credential` was set more than `policy.expire_after` before `now`.
pub fn password_expired(policy: &PasswordPolicy, credential: &Credential, now: Timestamp) -> bool {
    policy
        .expire_after
        .and_then(|lifetime| chrono::TimeDelta::from_std(lifetime).ok())
        .is_some_and(|lifetime| credential.created_at + lifetime <= now)
}

fn password_hash(credential: &Credential) -> Option<SecretHash> {
    match &credential.data {
        CredentialData::Password(hash) => Some(hash.clone()),
        _ => None,
    }
}

fn history_hashes(credential: &Credential) -> Vec<SecretHash> {
    match &credential.data {
        CredentialData::PasswordHistory(hashes) => hashes.clone(),
        _ => Vec::new(),
    }
}

fn to_usize(count: u32) -> usize {
    usize::try_from(count).unwrap_or(usize::MAX)
}

async fn reused(previous: Vec<SecretHash>, password: String) -> bool {
    tokio::task::spawn_blocking(move || {
        previous.iter().any(|hash| verify_password(hash, &password))
    })
    .await
    .unwrap_or_else(|panic| std::panic::resume_unwind(panic.into_panic()))
}

async fn hash(hashing: PasswordHashing, password: String) -> Result<SecretHash, CryptoError> {
    tokio::task::spawn_blocking(move || hashing.hash(&password))
        .await
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic.into_panic()))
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
