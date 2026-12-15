use async_trait::async_trait;
use kc_model::{EntityKind, LoginFailures, RealmContext, RealmId, Timestamp, UserId};
use kc_storage::{LoginFailureRepository, StorageResult};

use crate::state::{TenantState, in_realm, purged, require};
use crate::transaction::MemoryTenantTransaction;

impl TenantState {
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

    /// The state without at most `limit` of the records `drop` picks, and how many those were.
    fn without_login_failures_where(
        &self,
        limit: u64,
        drop: impl Fn(&LoginFailures) -> bool,
    ) -> (Option<Self>, u64) {
        let (kept, removed) = purged(&self.login_failures, limit, |_, failures| drop(failures));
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
        self.apply(|state| {
            Ok(state.without_login_failures_where(u64::MAX, |failures| failures.realm_id == realm))
        })
    }

    async fn purge(
        &self,
        realm: RealmContext,
        failed_before: Timestamp,
        now: Timestamp,
        limit: u64,
    ) -> StorageResult<u64> {
        let realm = self.scope(realm)?;
        let stale = |failures: &LoginFailures| {
            failures.realm_id == realm
                && failures
                    .last_failure
                    .is_some_and(|last| last < failed_before)
                && !failures.is_locked(now)
        };
        self.apply(|state| Ok(state.without_login_failures_where(limit, stale)))
    }
}
