use async_trait::async_trait;
use kc_model::{EntityKind, RealmContext, RevokedToken, Timestamp};
use kc_storage::{RevokedTokenRepository, StorageResult};

use crate::state::{TenantState, count, keep};
use crate::transaction::MemoryTenantTransaction;

impl TenantState {
    fn with_revoked(&self, token: RevokedToken) -> StorageResult<Option<Self>> {
        self.require_realm(EntityKind::RevokedToken, token.realm_id)?;
        let key = (token.realm_id, token.token_id.clone());
        let extends = self
            .revoked_tokens
            .get(&key)
            .is_none_or(|stored| stored.expires_at < token.expires_at);
        Ok(extends.then(|| Self {
            revoked_tokens: self.revoked_tokens.update(key, token),
            ..self.clone()
        }))
    }

    fn purged_revocations(&self, now: Timestamp) -> (Option<Self>, u64) {
        let active = keep(&self.revoked_tokens, |_, token| now < token.expires_at);
        let purged = count(
            self.revoked_tokens
                .keys()
                .filter(|key| !active.contains_key(*key)),
        );
        (
            (purged > 0).then(|| Self {
                revoked_tokens: active,
                ..self.clone()
            }),
            purged,
        )
    }
}

#[async_trait]
impl RevokedTokenRepository for MemoryTenantTransaction {
    async fn revoke(&self, token: RevokedToken) -> StorageResult<()> {
        let token = self.owned(token)?;
        self.write_if(|state| state.with_revoked(token.clone()))
            .map(|_| ())
    }

    async fn is_revoked(
        &self,
        realm: RealmContext,
        token_id: &str,
        now: Timestamp,
    ) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            state
                .revoked_tokens
                .get(&(realm, token_id.to_owned()))
                .is_some_and(|token| now < token.expires_at)
        }))
    }

    async fn purge(&self, now: Timestamp) -> StorageResult<u64> {
        self.apply(|state| Ok(state.purged_revocations(now)))
    }
}
