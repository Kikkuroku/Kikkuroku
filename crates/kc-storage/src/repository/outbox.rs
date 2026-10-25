use async_trait::async_trait;
use kc_model::{OutgoingEmail, OutgoingEmailId, RealmContext, Timestamp};

use crate::error::StorageResult;

/// E-mails waiting to be sent. A sender claims a due e-mail by updating it with the attempt
/// started (`OutgoingEmail::attempting`) and committing before it sends, so that a concurrent
/// sender's claim fails with `StaleVersion` and the e-mail goes out once. Deleting the realm
/// deletes its e-mails.
#[async_trait]
pub trait OutgoingEmailRepository: Send + Sync {
    /// The realm must exist.
    async fn enqueue(&self, email: OutgoingEmail) -> StorageResult<OutgoingEmail>;
    async fn get(
        &self,
        realm: RealmContext,
        id: OutgoingEmailId,
    ) -> StorageResult<Option<OutgoingEmail>>;
    /// At most `limit` e-mails of every realm of the tenant whose next attempt may start at
    /// `now`, earliest `next_attempt_at` first, then by id.
    async fn due(&self, now: Timestamp, limit: usize) -> StorageResult<Vec<OutgoingEmail>>;
    /// Fails with `StaleVersion` unless `email.version` is the stored version; returns the
    /// e-mail with the incremented version. Only the attempts, the next attempt and the last
    /// error change; the message stays as enqueued.
    async fn update(&self, email: OutgoingEmail) -> StorageResult<OutgoingEmail>;
    async fn delete(&self, realm: RealmContext, id: OutgoingEmailId) -> StorageResult<bool>;
}
