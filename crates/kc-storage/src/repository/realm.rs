use async_trait::async_trait;
use kc_model::{Realm, RealmContext, RealmName};

use crate::error::StorageResult;

#[async_trait]
pub trait RealmRepository: Send + Sync {
    /// A new realm cannot reference anything yet; wire defaults and flows with `update`.
    async fn create(&self, realm: Realm) -> StorageResult<Realm>;
    async fn get(&self, realm: RealmContext) -> StorageResult<Option<Realm>>;
    async fn get_by_name(&self, name: &RealmName) -> StorageResult<Option<Realm>>;
    /// Sorted by name.
    async fn list(&self) -> StorageResult<Vec<Realm>>;
    async fn update(&self, realm: Realm) -> StorageResult<Realm>;
    /// Deletes everything inside the realm.
    async fn delete(&self, realm: RealmContext) -> StorageResult<bool>;
}
