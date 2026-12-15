use async_trait::async_trait;
use kc_model::{ClientInitialAccess, ClientInitialAccessId, RealmContext, Timestamp};

use crate::error::StorageResult;

#[async_trait]
pub trait ClientInitialAccessRepository: Send + Sync {
    async fn create(&self, access: ClientInitialAccess) -> StorageResult<ClientInitialAccess>;
    async fn get(
        &self,
        realm: RealmContext,
        id: ClientInitialAccessId,
    ) -> StorageResult<Option<ClientInitialAccess>>;
    /// Sorted by creation time.
    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<ClientInitialAccess>>;
    async fn update(&self, access: ClientInitialAccess) -> StorageResult<ClientInitialAccess>;
    async fn delete(&self, realm: RealmContext, id: ClientInitialAccessId) -> StorageResult<bool>;
    /// Deletes the expired and used-up entries of every realm of the tenant; returns how many. At most `limit` of
    /// them go, in no order: a caller repeats the call, each in a transaction of its own, while
    /// it returns `limit` or more.
    async fn purge(&self, now: Timestamp, limit: u64) -> StorageResult<u64>;
}
