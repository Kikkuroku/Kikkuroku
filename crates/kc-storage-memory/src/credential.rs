use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use kc_model::{Credential, CredentialId, EntityKind, RealmContext, RealmId, UserId};
use kc_storage::grouped_by;
use kc_storage::vocabulary::field;
use kc_storage::{CredentialRepository, StorageError, StorageResult};

use crate::state::{TenantState, ensure, existing, in_realm, inserted, require, sorted_by};
use crate::transaction::MemoryTenantTransaction;

impl TenantState {
    /// Fails unless `credential`'s WebAuthn credential id is free in its realm.
    fn webauthn_id_free(&self, credential: &Credential) -> StorageResult<()> {
        credential.webauthn_id().map_or(Ok(()), |webauthn_id| {
            let taken = self.credentials.values().any(|other| {
                other.realm_id == credential.realm_id
                    && other.id != credential.id
                    && other.webauthn_id() == Some(webauthn_id)
            });
            ensure(!taken, || {
                StorageError::duplicate(EntityKind::Credential, field::WEBAUTHN_ID, webauthn_id)
            })
        })
    }

    fn created_credential(&self, credential: Credential) -> StorageResult<(Self, Credential)> {
        let (kind, realm) = (EntityKind::Credential, credential.realm_id);
        self.require_realm(kind, realm)?;
        require(&self.users, kind, realm, &credential.user_id)?;
        self.webauthn_id_free(&credential)?;
        let credentials = inserted(&self.credentials, credential.id, credential.clone())?;
        Ok((
            Self {
                credentials,
                ..self.clone()
            },
            credential,
        ))
    }

    fn updated_credential(&self, credential: Credential) -> StorageResult<(Self, Credential)> {
        let kind = EntityKind::Credential;
        let stored = existing(&self.credentials, credential.realm_id, &credential.id)?;
        ensure(stored.user_id == credential.user_id, || {
            StorageError::constraint(kind, "a credential cannot move to another user")
        })?;
        ensure(stored.version == credential.version, || {
            StorageError::stale_version(kind, credential.id)
        })?;
        self.webauthn_id_free(&credential)?;
        let updated = Credential {
            version: credential.version.saturating_add(1),
            ..credential
        };
        Ok((
            Self {
                credentials: self.credentials.update(updated.id, updated.clone()),
                ..self.clone()
            },
            updated,
        ))
    }

    fn without_credential(&self, realm: RealmId, id: CredentialId) -> Option<Self> {
        in_realm(&self.credentials, realm, &id).map(|_| Self {
            credentials: self.credentials.without(&id),
            ..self.clone()
        })
    }
}

#[async_trait]
impl CredentialRepository for MemoryTenantTransaction {
    async fn create(&self, credential: Credential) -> StorageResult<Credential> {
        let credential = self.owned(credential)?;
        self.write(|state| state.created_credential(credential.clone()))
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: CredentialId,
    ) -> StorageResult<Option<Credential>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| in_realm(&state.credentials, realm, &id).cloned()))
    }

    async fn find_webauthn(
        &self,
        realm: RealmContext,
        credential_id: &str,
    ) -> StorageResult<Option<Credential>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            state
                .credentials
                .values()
                .find(|c| c.realm_id == realm && c.webauthn_id() == Some(credential_id))
                .cloned()
        }))
    }

    async fn list_for_user(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<Vec<Credential>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let owned = state
                .credentials
                .values()
                .filter(|c| c.realm_id == realm && c.user_id == user);
            sorted_by(owned, |c| (c.kind(), c.created_at))
                .cloned()
                .collect()
        }))
    }

    async fn list_for_users(
        &self,
        realm: RealmContext,
        users: &BTreeSet<UserId>,
    ) -> StorageResult<BTreeMap<UserId, Vec<Credential>>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let owned = state
                .credentials
                .values()
                .filter(|owned| owned.realm_id == realm && users.contains(&owned.user_id));
            grouped_by(
                sorted_by(owned, |c| (c.kind(), c.created_at)).cloned(),
                |owned| owned.user_id,
            )
        }))
    }

    async fn update(&self, credential: Credential) -> StorageResult<Credential> {
        let credential = self.owned(credential)?;
        self.write(|state| state.updated_credential(credential.clone()))
    }

    async fn delete(&self, realm: RealmContext, id: CredentialId) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.without_credential(realm, id))
    }
}
