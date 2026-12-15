use async_trait::async_trait;
use kc_model::{LoginFailures, RealmContext, SingleUseEntry, Timestamp, UserId};

use crate::error::StorageResult;

/// Concurrent transactions consuming the same entry cannot both commit.
#[async_trait]
pub trait SingleUseRepository: Send + Sync {
    /// Stores `entry` unless an unexpired entry with the same key exists (`false` then).
    async fn put_if_absent(&self, entry: SingleUseEntry, now: Timestamp) -> StorageResult<bool>;
    /// Removes and returns the unexpired entry.
    async fn take(
        &self,
        realm: RealmContext,
        key: &str,
        now: Timestamp,
    ) -> StorageResult<Option<SingleUseEntry>>;
    async fn get(
        &self,
        realm: RealmContext,
        key: &str,
        now: Timestamp,
    ) -> StorageResult<Option<SingleUseEntry>>;
    /// Deletes expired entries of every realm of the tenant; returns how many. At most `limit` of
    /// them go, in no order: a caller repeats the call, each in a transaction of its own, while
    /// it returns `limit` or more.
    async fn purge(&self, now: Timestamp, limit: u64) -> StorageResult<u64>;
}

#[async_trait]
pub trait LoginFailureRepository: Send + Sync {
    async fn get(&self, realm: RealmContext, user: UserId) -> StorageResult<Option<LoginFailures>>;
    /// Creates or replaces; the user must exist.
    async fn put(&self, failures: LoginFailures) -> StorageResult<LoginFailures>;
    async fn delete(&self, realm: RealmContext, user: UserId) -> StorageResult<bool>;
    /// Deletes the failures of every user of the realm; returns how many records there were.
    async fn delete_all(&self, realm: RealmContext) -> StorageResult<u64>;
    /// Deletes the realm's records whose last failure came before `failed_before` and that lock
    /// nobody at `now`; returns how many. Records without a failure are kept. At most `limit` of
    /// them go, in no order: a caller repeats the call, each in a transaction of its own, while
    /// it returns `limit` or more.
    async fn purge(
        &self,
        realm: RealmContext,
        failed_before: Timestamp,
        now: Timestamp,
        limit: u64,
    ) -> StorageResult<u64>;
}
