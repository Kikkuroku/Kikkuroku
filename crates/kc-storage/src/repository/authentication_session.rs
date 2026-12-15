use async_trait::async_trait;
use kc_model::{AuthenticationSession, AuthenticationSessionId, RealmContext, Timestamp};

use crate::error::StorageResult;

/// Sessions past their `expires_at` behave as missing, before and after they are purged.
/// Deleting the client or the identified user deletes the session.
#[async_trait]
pub trait AuthenticationSessionRepository: Send + Sync {
    /// The client must exist, and the user when one is set.
    async fn create(&self, session: AuthenticationSession) -> StorageResult<AuthenticationSession>;
    async fn get(
        &self,
        realm: RealmContext,
        id: AuthenticationSessionId,
        now: Timestamp,
    ) -> StorageResult<Option<AuthenticationSession>>;
    /// Fails with `StaleVersion` unless `session.version` is the stored version; returns the
    /// session with the incremented version. The client of a session cannot change.
    async fn update(&self, session: AuthenticationSession) -> StorageResult<AuthenticationSession>;
    async fn delete(&self, realm: RealmContext, id: AuthenticationSessionId)
    -> StorageResult<bool>;
    /// Deletes expired sessions of every realm of the tenant; returns how many. At most `limit` of
    /// them go, in no order: a caller repeats the call, each in a transaction of its own, while
    /// it returns `limit` or more.
    async fn purge(&self, now: Timestamp, limit: u64) -> StorageResult<u64>;
}
