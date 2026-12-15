use async_trait::async_trait;
use kc_model::{
    ClientId, ClientSession, RealmContext, SessionKind, Timestamp, UserId, UserSession,
    UserSessionId,
};

use crate::error::StorageResult;
use crate::query::{Page, SessionQuery};

/// Sessions past their `expires_at` behave as missing, before and after they are purged.
/// Sessions are stored as given, `authenticated_at`, `assurance` (levels with their times,
/// methods) and `user_agent` included.
#[async_trait]
pub trait UserSessionRepository: Send + Sync {
    /// The user must exist.
    async fn create(&self, session: UserSession) -> StorageResult<UserSession>;
    async fn get(
        &self,
        realm: RealmContext,
        id: UserSessionId,
        now: Timestamp,
    ) -> StorageResult<Option<UserSession>>;
    /// Oldest first.
    async fn list_for_user(
        &self,
        realm: RealmContext,
        user: UserId,
        now: Timestamp,
    ) -> StorageResult<Vec<UserSession>>;
    /// The live sessions of the realm `query` matches, oldest first: by start, then by id.
    async fn list(
        &self,
        realm: RealmContext,
        query: &SessionQuery,
        page: Page,
        now: Timestamp,
    ) -> StorageResult<Vec<UserSession>>;
    /// How many live sessions of the realm `query` matches, e.g. a user's sessions or those a
    /// client takes part in; `query.after` is ignored.
    async fn count(
        &self,
        realm: RealmContext,
        query: &SessionQuery,
        now: Timestamp,
    ) -> StorageResult<u64>;
    /// The user of a session cannot change.
    async fn update(&self, session: UserSession) -> StorageResult<UserSession>;
    /// Also deletes the session's client sessions.
    async fn delete(&self, realm: RealmContext, id: UserSessionId) -> StorageResult<bool>;
    /// Deletes the user's sessions, only those of `kind` when given; returns how many.
    async fn delete_for_user(
        &self,
        realm: RealmContext,
        user: UserId,
        kind: Option<SessionKind>,
    ) -> StorageResult<u64>;
    /// Deletes expired client sessions and then expired user sessions of every realm of the
    /// tenant, at most `limit` of each, in no order; returns how many of both, the client
    /// sessions that went with their user session not counted. A caller repeats the call,
    /// each in a transaction of its own, while it returns `limit` or more.
    async fn purge(&self, now: Timestamp, limit: u64) -> StorageResult<u64>;
}

#[async_trait]
pub trait ClientSessionRepository: Send + Sync {
    /// Creates or replaces the client's part of a user session; the user session and the
    /// client must exist.
    async fn put(&self, session: ClientSession) -> StorageResult<ClientSession>;
    async fn get(
        &self,
        realm: RealmContext,
        user_session: UserSessionId,
        client: ClientId,
        now: Timestamp,
    ) -> StorageResult<Option<ClientSession>>;
    /// Sorted by client id.
    async fn list_for_session(
        &self,
        realm: RealmContext,
        user_session: UserSessionId,
        now: Timestamp,
    ) -> StorageResult<Vec<ClientSession>>;
    async fn delete(
        &self,
        realm: RealmContext,
        user_session: UserSessionId,
        client: ClientId,
    ) -> StorageResult<bool>;
}
