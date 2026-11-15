use std::num::NonZeroU32;

use kc_model::realm::PasswordPolicy;
use kc_model::{
    Credential, CredentialData, CredentialId, CredentialKind, RealmScoped, SecretHash, Timestamp,
    User,
};
use kc_storage::{StorageError, TenantTransaction};

use super::history::{history_hashes, password_hash};
use super::to_usize;

/// The password and password history credentials of a user.
pub(super) struct StoredPasswords {
    current: Option<Credential>,
    history: Option<Credential>,
}

impl StoredPasswords {
    pub(super) async fn load(
        tx: &dyn TenantTransaction,
        user: &User,
    ) -> Result<Self, StorageError> {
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
    pub(super) fn recent(&self, limit: NonZeroU32) -> Vec<SecretHash> {
        self.previous()
            .into_iter()
            .take(to_usize(limit.get()))
            .collect()
    }

    /// Stores `hash` as the password and remembers as many previous hashes as `policy` asks.
    pub(super) async fn replace(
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
