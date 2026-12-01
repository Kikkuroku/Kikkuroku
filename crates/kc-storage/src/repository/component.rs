use async_trait::async_trait;
use kc_model::{Component, ComponentId, RealmContext};

use crate::error::StorageResult;
use crate::query::ComponentQuery;

#[async_trait]
pub trait ComponentRepository: Send + Sync {
    async fn create(&self, component: Component) -> StorageResult<Component>;
    async fn get(&self, realm: RealmContext, id: ComponentId) -> StorageResult<Option<Component>>;
    /// Sorted by name.
    async fn list(
        &self,
        realm: RealmContext,
        query: &ComponentQuery,
    ) -> StorageResult<Vec<Component>>;
    /// Making a component its own ancestor is a `Constraint` violation. Moves of a realm's
    /// components take turns: of two concurrent transactions each giving a component another
    /// parent, the one finishing second fails with a retryable `Conflict`, here or at `commit`.
    async fn update(&self, component: Component) -> StorageResult<Component>;
    /// Also deletes child components and the users federated through them.
    async fn delete(&self, realm: RealmContext, id: ComponentId) -> StorageResult<bool>;
}
