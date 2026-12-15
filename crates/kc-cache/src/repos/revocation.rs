use async_trait::async_trait;
use kc_model::{RealmContext, RealmScoped, RevokedToken, Timestamp};
use kc_storage::{RevokedTokenRepository, StorageResult};

use crate::key::Lookup;
use crate::transaction::CachedTenantTransaction;

#[async_trait]
impl RevokedTokenRepository for CachedTenantTransaction {
    async fn revoke(&self, token: RevokedToken) -> StorageResult<()> {
        self.touch_revocations(token.realm_context());
        self.inner.revoked_tokens().revoke(token).await
    }

    async fn is_revoked(
        &self,
        realm: RealmContext,
        token_id: &str,
        now: Timestamp,
    ) -> StorageResult<bool> {
        match self.revocation_key(realm, Lookup::NotRevoked(token_id.to_owned())) {
            Some(key) if self.hit::<()>(&key).is_some() => Ok(false),
            key => {
                let revoked = self
                    .inner
                    .revoked_tokens()
                    .is_revoked(realm, token_id, now)
                    .await?;
                if let Some(key) = key.filter(|_| !revoked) {
                    self.keep(key, ());
                }
                Ok(revoked)
            }
        }
    }

    async fn purge(&self, now: Timestamp, limit: u64) -> StorageResult<u64> {
        self.inner.revoked_tokens().purge(now, limit).await
    }
}
