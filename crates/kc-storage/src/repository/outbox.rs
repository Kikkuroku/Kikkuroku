use async_trait::async_trait;
use kc_model::{
    OutgoingEmail, OutgoingEmailId, OutgoingEvent, OutgoingEventId, RealmContext, Timestamp,
};

use crate::error::StorageResult;

/// E-mails waiting to be sent. A sender claims due e-mails by updating them with the attempt
/// started (`OutgoingEmail::attempting`) in the transaction that found them, and committing
/// before it sends: of concurrent claims of an e-mail one commits, the others fail with
/// `StaleVersion` or `Conflict`, so the e-mail goes out once. Deleting the realm deletes its
/// e-mails.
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
    /// `now`, earliest `next_attempt_at` first, then by id. A backend may hold them for this
    /// transaction and leave out those a concurrent transaction holds, so concurrent senders
    /// claim different e-mails.
    async fn due(&self, now: Timestamp, limit: usize) -> StorageResult<Vec<OutgoingEmail>>;
    /// Fails with `StaleVersion` unless `email.version` is the stored version; returns the
    /// e-mail with the incremented version. Only the attempts, the next attempt and the last
    /// error change; the message stays as enqueued.
    async fn update(&self, email: OutgoingEmail) -> StorageResult<OutgoingEmail>;
    async fn delete(&self, realm: RealmContext, id: OutgoingEmailId) -> StorageResult<bool>;
}

/// Events waiting for their sinks, one entry per event and sink. A deliverer claims due entries
/// by updating them with the attempt started (`OutgoingEvent::attempting`) in the transaction
/// that found them, and committing before it delivers: of concurrent claims of an entry one
/// commits, the others fail with `StaleVersion` or `Conflict`. Deleting the realm deletes its
/// entries.
#[async_trait]
pub trait OutgoingEventRepository: Send + Sync {
    /// The realm must exist.
    async fn enqueue(&self, event: OutgoingEvent) -> StorageResult<OutgoingEvent>;
    async fn get(
        &self,
        realm: RealmContext,
        id: OutgoingEventId,
    ) -> StorageResult<Option<OutgoingEvent>>;
    /// At most `limit` entries of every realm of the tenant whose next attempt may start at
    /// `now`, earliest `next_attempt_at` first, then by id. A backend may hold them for this
    /// transaction and leave out those a concurrent transaction holds, so concurrent
    /// deliverers claim different entries.
    async fn due(&self, now: Timestamp, limit: usize) -> StorageResult<Vec<OutgoingEvent>>;
    /// Fails with `StaleVersion` unless `event.version` is the stored version; returns the
    /// entry with the incremented version. Only the attempts, the next attempt and the last
    /// error change.
    async fn update(&self, event: OutgoingEvent) -> StorageResult<OutgoingEvent>;
    async fn delete(&self, realm: RealmContext, id: OutgoingEventId) -> StorageResult<bool>;
    /// When the oldest entry of any realm of the tenant was queued.
    async fn oldest(&self) -> StorageResult<Option<Timestamp>>;
}
