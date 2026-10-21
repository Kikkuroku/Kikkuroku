use async_trait::async_trait;
use kc_model::{EntityKind, Realm, RealmContext, RealmId, RealmName};
use kc_storage::vocabulary::field;
use kc_storage::{RealmRepository, StorageError, StorageResult};

use crate::state::{TenantState, ensure, inserted, require, require_all, sorted_by};
use crate::transaction::MemoryTenantTransaction;

impl TenantState {
    fn check_realm(&self, realm: &Realm) -> StorageResult<()> {
        let (kind, id) = (EntityKind::Realm, realm.id);
        ensure(
            !self
                .realms
                .values()
                .any(|r| r.id != id && r.name == realm.name),
            || StorageError::duplicate(kind, field::NAME, &realm.name),
        )?;
        realm
            .defaults
            .role_id
            .iter()
            .try_for_each(|role| require(&self.roles, kind, id, role))?;
        require_all(&self.groups, kind, id, &realm.defaults.group_ids)?;
        require_all(
            &self.client_scopes,
            kind,
            id,
            realm.defaults.client_scopes.keys(),
        )?;
        require_all(&self.flows, kind, id, realm.flows.iter())
    }

    fn created_realm(&self, realm: Realm) -> StorageResult<(Self, Realm)> {
        self.check_realm(&realm)?;
        let realms = inserted(&self.realms, realm.id, realm.clone())?;
        Ok((
            Self {
                realms,
                ..self.clone()
            },
            realm,
        ))
    }

    fn updated_realm(&self, realm: Realm) -> StorageResult<(Self, Realm)> {
        ensure(self.realms.contains_key(&realm.id), || {
            StorageError::not_found(EntityKind::Realm, realm.id)
        })?;
        self.check_realm(&realm)?;
        Ok((
            Self {
                realms: self.realms.update(realm.id, realm.clone()),
                ..self.clone()
            },
            realm,
        ))
    }

    fn without_realm(&self, realm: RealmId) -> Option<Self> {
        self.realms.contains_key(&realm).then(|| {
            Self {
                realms: self.realms.without(&realm),
                ..self.clone()
            }
            .pruned()
        })
    }
}

#[async_trait]
impl RealmRepository for MemoryTenantTransaction {
    async fn create(&self, realm: Realm) -> StorageResult<Realm> {
        let realm = self.owned(realm)?;
        self.write(|state| state.created_realm(realm.clone()))
    }

    async fn get(&self, realm: RealmContext) -> StorageResult<Option<Realm>> {
        let id = self.scope(realm)?;
        Ok(self.read(|state| state.realms.get(&id).cloned()))
    }

    async fn get_by_name(&self, name: &RealmName) -> StorageResult<Option<Realm>> {
        Ok(self.read(|state| state.realms.values().find(|r| &r.name == name).cloned()))
    }

    async fn list(&self) -> StorageResult<Vec<Realm>> {
        Ok(self.read(|state| {
            sorted_by(state.realms.values(), |r| &r.name)
                .cloned()
                .collect()
        }))
    }

    async fn update(&self, realm: Realm) -> StorageResult<Realm> {
        let realm = self.owned(realm)?;
        self.write(|state| state.updated_realm(realm.clone()))
    }

    async fn delete(&self, realm: RealmContext) -> StorageResult<bool> {
        let id = self.scope(realm)?;
        self.remove(|state| state.without_realm(id))
    }
}
