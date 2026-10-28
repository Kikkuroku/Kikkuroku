use async_trait::async_trait;
use kc_model::{RealmContext, RealmKey, RealmKeyId};

use crate::error::StorageResult;

#[async_trait]
pub trait KeyRepository: Send + Sync {
    /// `kid` is unique within the realm.
    async fn create(&self, key: RealmKey) -> StorageResult<RealmKey>;
    async fn get(&self, realm: RealmContext, id: RealmKeyId) -> StorageResult<Option<RealmKey>>;
    async fn get_by_kid(&self, realm: RealmContext, kid: &str) -> StorageResult<Option<RealmKey>>;
    /// Sorted by priority (highest first), then creation time (newest first).
    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<RealmKey>>;
    /// Changing `material`, `certificate`, `algorithm` or `kid` is a `Constraint` violation.
    async fn update(&self, key: RealmKey) -> StorageResult<RealmKey>;
    async fn delete(&self, realm: RealmContext, id: RealmKeyId) -> StorageResult<bool>;
}
