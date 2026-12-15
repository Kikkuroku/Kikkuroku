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
    /// many. At most `limit` of
    /// them go, in no order: a caller repeats the call, each in a transaction of its own, while
    /// it returns `limit` or more.
    async fn purge(&self, now: Timestamp, limit: u64) -> StorageResult<u64>;
}
