use async_trait::async_trait;
use kc_model::{RealmContext, RevokedToken, Timestamp};

use crate::error::StorageResult;

#[async_trait]
pub trait RevokedTokenRepository: Send + Sync {
    /// Idempotent; revoking a token again keeps the later expiry.
    async fn revoke(&self, token: RevokedToken) -> StorageResult<()>;
    /// `true` until the revocation expires.
    async fn is_revoked(
        &self,
        realm: RealmContext,
        token_id: &str,
        now: Timestamp,
    ) -> StorageResult<bool>;
    /// Deletes the revocations of every realm of the tenant that expired at `now`; returns how
    /// many.
    async fn purge(&self, now: Timestamp) -> StorageResult<u64>;
}
