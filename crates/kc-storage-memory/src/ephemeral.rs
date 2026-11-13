use async_trait::async_trait;
use kc_model::{EntityKind, RealmContext, RealmId, SingleUseEntry, Timestamp};
use kc_storage::{SingleUseRepository, StorageResult};

use crate::state::{TenantState, count, keep};
use crate::transaction::MemoryTenantTransaction;

impl TenantState {
    fn live_entry(&self, realm: RealmId, key: &str, now: Timestamp) -> Option<&SingleUseEntry> {
        self.single_use
            .get(&(realm, key.to_owned()))
            .filter(|entry| now < entry.expires_at)
    }

    fn with_entry_if_absent(
        &self,
        entry: SingleUseEntry,
        now: Timestamp,
    ) -> StorageResult<Option<Self>> {
        self.require_realm(EntityKind::SingleUseEntry, entry.realm_id)?;
        Ok(self
            .live_entry(entry.realm_id, &entry.key, now)
            .is_none()
            .then(|| Self {
                single_use: self
                    .single_use
                    .update((entry.realm_id, entry.key.clone()), entry),
                ..self.clone()
            }))
    }

    fn without_entry(
        &self,
        realm: RealmId,
        key: &str,
        now: Timestamp,
    ) -> (Option<Self>, Option<SingleUseEntry>) {
        self.live_entry(realm, key, now)
            .map_or((None, None), |entry| {
                let single_use = self.single_use.without(&(realm, key.to_owned()));
                (
                    Some(Self {
                        single_use,
                        ..self.clone()
                    }),
                    Some(entry.clone()),
                )
            })
    }

    fn purged_entries(&self, now: Timestamp) -> (Option<Self>, u64) {
        let live = keep(&self.single_use, |_, entry| now < entry.expires_at);
        let purged = count(
            self.single_use
                .keys()
                .filter(|key| !live.contains_key(*key)),
        );
        (
            (purged > 0).then(|| Self {
                single_use: live,
                ..self.clone()
            }),
            purged,
        )
    }
}

#[async_trait]
impl SingleUseRepository for MemoryTenantTransaction {
    async fn put_if_absent(&self, entry: SingleUseEntry, now: Timestamp) -> StorageResult<bool> {
        let entry = self.owned(entry)?;
        self.write_if(|state| state.with_entry_if_absent(entry.clone(), now))
    }

    async fn take(
        &self,
        realm: RealmContext,
        key: &str,
        now: Timestamp,
    ) -> StorageResult<Option<SingleUseEntry>> {
        let realm = self.scope(realm)?;
        self.apply(|state| Ok(state.without_entry(realm, key, now)))
    }

    async fn get(
        &self,
        realm: RealmContext,
        key: &str,
        now: Timestamp,
    ) -> StorageResult<Option<SingleUseEntry>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| state.live_entry(realm, key, now).cloned()))
    }

    async fn purge(&self, now: Timestamp) -> StorageResult<u64> {
        self.apply(|state| Ok(state.purged_entries(now)))
    }
}
