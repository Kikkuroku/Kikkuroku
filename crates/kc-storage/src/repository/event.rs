use async_trait::async_trait;
use kc_model::{AdminEvent, LoginEvent, RealmContext, Timestamp};

use crate::error::StorageResult;
use crate::query::{AdminEventQuery, LoginEventQuery, Page};

/// Events reference users, clients and sessions without constraints and survive their deletion.
#[async_trait]
pub trait EventRepository: Send + Sync {
    async fn store_login(&self, event: LoginEvent) -> StorageResult<()>;
    async fn store_admin(&self, event: AdminEvent) -> StorageResult<()>;
    /// Newest first.
    async fn login_events(
        &self,
        realm: RealmContext,
        query: &LoginEventQuery,
        page: Page,
    ) -> StorageResult<Vec<LoginEvent>>;
    /// Newest first.
    async fn admin_events(
        &self,
        realm: RealmContext,
        query: &AdminEventQuery,
        page: Page,
    ) -> StorageResult<Vec<AdminEvent>>;
    /// Deletes login events older than `before`; returns how many. At most `limit` of
    /// them go, in no order: a caller repeats the call, each in a transaction of its own, while
    /// it returns `limit` or more.
    async fn purge_login(
        &self,
        realm: RealmContext,
        before: Timestamp,
        limit: u64,
    ) -> StorageResult<u64>;
    /// Deletes admin events older than `before`; returns how many, at most `limit` as
    /// [`purge_login`](Self::purge_login).
    async fn purge_admin(
        &self,
        realm: RealmContext,
        before: Timestamp,
        limit: u64,
    ) -> StorageResult<u64>;
}
