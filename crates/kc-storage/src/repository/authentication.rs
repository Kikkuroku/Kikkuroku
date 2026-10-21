use async_trait::async_trait;
use kc_model::{
    Alias, AuthenticationFlow, AuthenticationFlowId, RealmContext, RequiredAction, RequiredActionId,
};

use crate::error::StorageResult;

#[async_trait]
pub trait AuthenticationFlowRepository: Send + Sync {
    /// Aliases are unique within the realm.
    async fn create(&self, flow: AuthenticationFlow) -> StorageResult<AuthenticationFlow>;
    async fn get(
        &self,
        realm: RealmContext,
        id: AuthenticationFlowId,
    ) -> StorageResult<Option<AuthenticationFlow>>;
    async fn get_by_alias(
        &self,
        realm: RealmContext,
        alias: &Alias,
    ) -> StorageResult<Option<AuthenticationFlow>>;
    /// Sorted by alias.
    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<AuthenticationFlow>>;
    async fn update(&self, flow: AuthenticationFlow) -> StorageResult<AuthenticationFlow>;
    /// A `Constraint` violation while the flow is bound to the realm, a client or an identity
    /// provider.
    async fn delete(&self, realm: RealmContext, id: AuthenticationFlowId) -> StorageResult<bool>;
}

#[async_trait]
pub trait RequiredActionRepository: Send + Sync {
    /// Aliases are unique within the realm.
    async fn create(&self, action: RequiredAction) -> StorageResult<RequiredAction>;
    async fn get(
        &self,
        realm: RealmContext,
        id: RequiredActionId,
    ) -> StorageResult<Option<RequiredAction>>;
    async fn get_by_alias(
        &self,
        realm: RealmContext,
        alias: &Alias,
    ) -> StorageResult<Option<RequiredAction>>;
    /// Sorted by priority, then name.
    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<RequiredAction>>;
    async fn update(&self, action: RequiredAction) -> StorageResult<RequiredAction>;
    async fn delete(&self, realm: RealmContext, id: RequiredActionId) -> StorageResult<bool>;
}
