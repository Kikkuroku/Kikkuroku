use std::cmp::Reverse;

use async_trait::async_trait;
use kc_model::{EntityKind, RealmContext, RealmId, RealmKey, RealmKeyId};
use kc_storage::vocabulary::field;
use kc_storage::{KeyRepository, StorageError, StorageResult};

use crate::state::{TenantState, ensure, existing, in_realm, inserted, sorted_by};
use crate::transaction::MemoryTenantTransaction;

impl TenantState {
    fn check_key(&self, key: &RealmKey) -> StorageResult<()> {
        let (kind, realm) = (EntityKind::RealmKey, key.realm_id);
        self.require_realm(kind, realm)?;
        ensure(
            !self
                .keys
                .values()
                .any(|k| k.realm_id == realm && k.id != key.id && k.kid == key.kid),
            || StorageError::duplicate(kind, field::KID, &key.kid),
        )
    }

    fn created_key(&self, key: RealmKey) -> StorageResult<(Self, RealmKey)> {
        self.check_key(&key)?;
        let keys = inserted(&self.keys, key.id, key.clone())?;
        Ok((
            Self {
                keys,
                ..self.clone()
            },
            key,
        ))
    }

    fn updated_key(&self, key: RealmKey) -> StorageResult<(Self, RealmKey)> {
        let stored = existing(&self.keys, key.realm_id, &key.id)?;
        ensure(
            stored.material == key.material
                && stored.certificate == key.certificate
                && stored.algorithm == key.algorithm
                && stored.kid == key.kid,
            || {
                StorageError::constraint(
                    EntityKind::RealmKey,
                    "material, certificate, algorithm and kid of a key cannot change",
                )
            },
        )?;
        Ok((
            Self {
                keys: self.keys.update(key.id, key.clone()),
                ..self.clone()
            },
            key,
        ))
    }

    fn without_key(&self, realm: RealmId, id: RealmKeyId) -> Option<Self> {
        in_realm(&self.keys, realm, &id).map(|_| Self {
            keys: self.keys.without(&id),
            ..self.clone()
        })
    }
}

#[async_trait]
impl KeyRepository for MemoryTenantTransaction {
    async fn create(&self, key: RealmKey) -> StorageResult<RealmKey> {
        let key = self.owned(key)?;
        self.write(|state| state.created_key(key.clone()))
    }

    async fn get(&self, realm: RealmContext, id: RealmKeyId) -> StorageResult<Option<RealmKey>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| in_realm(&state.keys, realm, &id).cloned()))
    }

    async fn get_by_kid(&self, realm: RealmContext, kid: &str) -> StorageResult<Option<RealmKey>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            state
                .keys
                .values()
                .find(|k| k.realm_id == realm && k.kid == kid)
                .cloned()
        }))
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<RealmKey>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let found = state.keys.values().filter(|k| k.realm_id == realm);
            sorted_by(found, |k| (Reverse(k.priority), Reverse(k.created_at)))
                .cloned()
                .collect()
        }))
    }

    async fn update(&self, key: RealmKey) -> StorageResult<RealmKey> {
        let key = self.owned(key)?;
        self.write(|state| state.updated_key(key.clone()))
    }

    async fn delete(&self, realm: RealmContext, id: RealmKeyId) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.without_key(realm, id))
    }
}
