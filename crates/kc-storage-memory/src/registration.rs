use async_trait::async_trait;
use kc_model::{
    ClientInitialAccess, ClientInitialAccessId, EntityKind, RealmContext, RealmId, Timestamp,
};
use kc_storage::{ClientInitialAccessRepository, StorageResult};

use crate::state::{TenantState, count, existing, in_realm, inserted, keep, sorted_by};
use crate::transaction::MemoryTenantTransaction;

impl TenantState {
    fn created_initial_access(
        &self,
        access: ClientInitialAccess,
    ) -> StorageResult<(Self, ClientInitialAccess)> {
        self.require_realm(EntityKind::ClientInitialAccess, access.realm_id)?;
        let client_initial_access =
            inserted(&self.client_initial_access, access.id, access.clone())?;
        Ok((
            Self {
                client_initial_access,
                ..self.clone()
            },
            access,
        ))
    }

    fn updated_initial_access(
        &self,
        access: ClientInitialAccess,
    ) -> StorageResult<(Self, ClientInitialAccess)> {
        existing(&self.client_initial_access, access.realm_id, &access.id)?;
        let client_initial_access = self.client_initial_access.update(access.id, access.clone());
        Ok((
            Self {
                client_initial_access,
                ..self.clone()
            },
            access,
        ))
    }

    fn without_initial_access(&self, realm: RealmId, id: ClientInitialAccessId) -> Option<Self> {
        in_realm(&self.client_initial_access, realm, &id).map(|_| Self {
            client_initial_access: self.client_initial_access.without(&id),
            ..self.clone()
        })
    }

    fn purged_initial_access(&self, now: Timestamp) -> (Option<Self>, u64) {
        let usable = keep(&self.client_initial_access, |_, a| {
            !a.is_expired(now) && a.remaining > 0
        });
        let purged = count(
            self.client_initial_access
                .keys()
                .filter(|id| !usable.contains_key(*id)),
        );
        (
            (purged > 0).then(|| Self {
                client_initial_access: usable,
                ..self.clone()
            }),
            purged,
        )
    }
}

#[async_trait]
impl ClientInitialAccessRepository for MemoryTenantTransaction {
    async fn create(&self, access: ClientInitialAccess) -> StorageResult<ClientInitialAccess> {
        let access = self.owned(access)?;
        self.write(|state| state.created_initial_access(access.clone()))
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: ClientInitialAccessId,
    ) -> StorageResult<Option<ClientInitialAccess>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| in_realm(&state.client_initial_access, realm, &id).cloned()))
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<ClientInitialAccess>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let found = state
                .client_initial_access
                .values()
                .filter(|a| a.realm_id == realm);
            sorted_by(found, |a| a.created_at).cloned().collect()
        }))
    }

    async fn update(&self, access: ClientInitialAccess) -> StorageResult<ClientInitialAccess> {
        let access = self.owned(access)?;
        self.write(|state| state.updated_initial_access(access.clone()))
    }

    async fn delete(&self, realm: RealmContext, id: ClientInitialAccessId) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.without_initial_access(realm, id))
    }

    async fn purge(&self, now: Timestamp) -> StorageResult<u64> {
        self.apply(|state| Ok(state.purged_initial_access(now)))
    }
}
