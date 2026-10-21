use async_trait::async_trait;
use kc_model::{Credential, CredentialId, EntityKind, RealmContext, RealmId, UserId};
use kc_storage::{CredentialRepository, StorageError, StorageResult};

use crate::state::{TenantState, ensure, existing, in_realm, inserted, require, sorted_by};
use crate::transaction::MemoryTenantTransaction;

impl TenantState {
    fn created_credential(&self, credential: Credential) -> StorageResult<(Self, Credential)> {
        let (kind, realm) = (EntityKind::Credential, credential.realm_id);
        self.require_realm(kind, realm)?;
        require(&self.users, kind, realm, &credential.user_id)?;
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
        let updated = Credential {
            version: credential.version + 1,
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

    async fn update(&self, credential: Credential) -> StorageResult<Credential> {
        let credential = self.owned(credential)?;
        self.write(|state| state.updated_credential(credential.clone()))
    }

    async fn delete(&self, realm: RealmContext, id: CredentialId) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.without_credential(realm, id))
    }
}
