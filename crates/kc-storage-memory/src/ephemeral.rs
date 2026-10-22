use async_trait::async_trait;
use kc_model::{
    EntityKind, LoginFailures, RealmContext, RealmId, SingleUseEntry, Timestamp, UserId,
};
use kc_storage::{LoginFailureRepository, SingleUseRepository, StorageResult};

use crate::state::{TenantState, count, in_realm, keep, require};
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

    fn with_login_failures(&self, failures: LoginFailures) -> StorageResult<(Self, LoginFailures)> {
        let (kind, realm) = (EntityKind::LoginFailures, failures.realm_id);
        self.require_realm(kind, realm)?;
        require(&self.users, kind, realm, &failures.user_id)?;
        let login_failures = self
            .login_failures
            .update(failures.user_id, failures.clone());
        Ok((
            Self {
                login_failures,
                ..self.clone()
            },
            failures,
        ))
    }

    fn without_realm_login_failures(&self, realm: RealmId) -> (Option<Self>, u64) {
        let kept = keep(&self.login_failures, |_, failures| {
            failures.realm_id != realm
        });
        let removed = count(
            self.login_failures
                .keys()
                .filter(|user| !kept.contains_key(*user)),
        );
        (
            (removed > 0).then(|| Self {
                login_failures: kept,
                ..self.clone()
            }),
            removed,
        )
    }

    fn without_login_failures(&self, realm: RealmId, user: UserId) -> Option<Self> {
        in_realm(&self.login_failures, realm, &user).map(|_| Self {
            login_failures: self.login_failures.without(&user),
            ..self.clone()
        })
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

#[async_trait]
impl LoginFailureRepository for MemoryTenantTransaction {
    async fn get(&self, realm: RealmContext, user: UserId) -> StorageResult<Option<LoginFailures>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| in_realm(&state.login_failures, realm, &user).cloned()))
    }

    async fn put(&self, failures: LoginFailures) -> StorageResult<LoginFailures> {
        let failures = self.owned(failures)?;
        self.write(|state| state.with_login_failures(failures.clone()))
    }

    async fn delete(&self, realm: RealmContext, user: UserId) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.without_login_failures(realm, user))
    }

    async fn delete_all(&self, realm: RealmContext) -> StorageResult<u64> {
        let realm = self.scope(realm)?;
        self.apply(|state| Ok(state.without_realm_login_failures(realm)))
    }
}
