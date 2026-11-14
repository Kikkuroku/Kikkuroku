use std::fmt;
use std::num::NonZeroU32;

use kc_crypto::{CryptoError, HashVerifiers, PasswordHashing};
use kc_model::realm::PasswordPolicy;
use kc_model::{
    Credential, CredentialData, CredentialId, CredentialKind, RealmScoped, SaturatingTime,
    SecretHash, Timestamp, User,
};
use kc_storage::{StorageError, TenantTransaction};

use crate::breached_passwords::{BreachedPasswords, breach_violation};
use crate::password_policy::{PolicyViolation, password_violations};
use crate::password_work::password_work;

/// Who chooses a new password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChosenBy {
    /// The user, who may not keep the current password, so that one an administrator set
    /// does not stay.
    User,
    /// An administrator, or an import.
    Administrator,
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
    let hash = hash_password(change.hashing, password.to_owned()).await?;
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

/// The password and password history credentials of a user.
struct StoredPasswords {
    current: Option<Credential>,
    history: Option<Credential>,
}

impl StoredPasswords {
    async fn load(tx: &dyn TenantTransaction, user: &User) -> Result<Self, StorageError> {
        let credentials = tx
            .credentials()
            .list_for_user(user.realm_context(), user.id)
            .await?;
        let of_kind = |kind: CredentialKind| {
            credentials
                .iter()
                .find(|credential| credential.kind() == kind)
                .cloned()
        };
        Ok(Self {
            current: of_kind(CredentialKind::Password),
            history: of_kind(CredentialKind::PasswordHistory),
        })
    }

    /// The current hash, then the remembered ones, newest first.
    fn previous(&self) -> Vec<SecretHash> {
        self.current
            .as_ref()
            .and_then(password_hash)
            .into_iter()
            .chain(
                self.history
                    .as_ref()
                    .map(history_hashes)
                    .unwrap_or_default(),
            )
            .collect()
    }

    /// The hashes a new password may not match.
    fn recent(&self, limit: NonZeroU32) -> Vec<SecretHash> {
        self.previous()
            .into_iter()
            .take(to_usize(limit.get()))
            .collect()
    }

    /// Stores `hash` as the password and remembers as many previous hashes as `policy` asks.
    async fn replace(
        self,
        tx: &dyn TenantTransaction,
        user: &User,
        hash: SecretHash,
        policy: &PasswordPolicy,
        now: Timestamp,
    ) -> Result<(), StorageError> {
        let kept = policy
            .history
            .map_or(0, |limit| to_usize(limit.get()).saturating_sub(1));
        let remembered: Vec<SecretHash> = self.previous().into_iter().take(kept).collect();
        store_password(tx, user, self.current, hash, now).await?;
        store_history(tx, user, self.history, remembered, now).await
    }
}

async fn store_password(
    tx: &dyn TenantTransaction,
    user: &User,
    current: Option<Credential>,
    hash: SecretHash,
    now: Timestamp,
) -> Result<(), StorageError> {
    let data = CredentialData::Password(hash);
    let credentials = tx.credentials();
    match current {
        Some(credential) => {
            credentials
                .update(Credential {
                    data,
                    created_at: now,
                    ..credential
                })
                .await
        }
        None => credentials.create(new_credential(user, data, now)).await,
    }
    .map(|_| ())
}

/// Keeps `remembered` as the history, dropping the credential when nothing is remembered.
async fn store_history(
    tx: &dyn TenantTransaction,
    user: &User,
    history: Option<Credential>,
    remembered: Vec<SecretHash>,
    now: Timestamp,
) -> Result<(), StorageError> {
    let credentials = tx.credentials();
    match (history, remembered.is_empty()) {
        (Some(credential), false) => credentials
            .update(Credential {
                data: CredentialData::PasswordHistory(remembered),
                ..credential
            })
            .await
            .map(|_| ()),
        (Some(credential), true) => credentials
            .delete(user.realm_context(), credential.id)
            .await
            .map(|_| ()),
        (None, false) => credentials
            .create(new_credential(
                user,
                CredentialData::PasswordHistory(remembered),
                now,
            ))
            .await
            .map(|_| ()),
        (None, true) => Ok(()),
    }
}

fn new_credential(user: &User, data: CredentialData, now: Timestamp) -> Credential {
    Credential::new(
        CredentialId::generate(),
        user.realm_context(),
        user.id,
        data,
        now,
    )
}

/// Whether the password `credential` was set more than `policy.expire_after` before `now`.
pub fn password_expired(policy: &PasswordPolicy, credential: &Credential, now: Timestamp) -> bool {
    policy
        .expire_after
        .and_then(|lifetime| chrono::TimeDelta::from_std(lifetime).ok())
        .is_some_and(|lifetime| credential.created_at.saturating_add(lifetime) <= now)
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

/// The violation of `password` repeating a password `change` may not repeat: one of the
/// policy's history, else, for a user, the current one.
async fn reuse(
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
        (None, ChosenBy::Administrator) => return Ok(None),
    };
    let previous = stored.recent(limit);
    if previous.is_empty() {
        return Ok(None);
    }
    Ok(
        reused(change.verifiers.clone(), previous, password.to_owned())
            .await?
            .then_some(violation),
    )
}

fn to_usize(count: u32) -> usize {
    usize::try_from(count).unwrap_or(usize::MAX)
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
