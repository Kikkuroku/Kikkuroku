use async_trait::async_trait;
use kc_model::{
    Alias, AuthenticationFlow, AuthenticationFlowId, RealmContext, RealmScoped, RequiredAction,
    RequiredActionId,
};
use kc_storage::{AuthenticationFlowRepository, RequiredActionRepository, StorageResult};

use crate::key::Lookup;
use crate::transaction::CachedTenantTransaction;

#[async_trait]
impl AuthenticationFlowRepository for CachedTenantTransaction {
    async fn create(&self, flow: AuthenticationFlow) -> StorageResult<AuthenticationFlow> {
        self.touch(flow.realm_context());
        self.inner.authentication_flows().create(flow).await
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: AuthenticationFlowId,
    ) -> StorageResult<Option<AuthenticationFlow>> {
        self.realm_level(
            realm,
            Lookup::Flow(id),
            self.inner.authentication_flows().get(realm, id),
        )
        .await
    }

    async fn get_by_alias(
        &self,
        realm: RealmContext,
        alias: &Alias,
    ) -> StorageResult<Option<AuthenticationFlow>> {
        let load = self.inner.authentication_flows().get_by_alias(realm, alias);
        self.realm_level(realm, Lookup::FlowByAlias(alias.clone()), load)
            .await
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<AuthenticationFlow>> {
        self.realm_level(
            realm,
            Lookup::Flows,
            self.inner.authentication_flows().list(realm),
        )
        .await
    }

    async fn update(&self, flow: AuthenticationFlow) -> StorageResult<AuthenticationFlow> {
        self.touch(flow.realm_context());
        self.inner.authentication_flows().update(flow).await
    }

    async fn delete(&self, realm: RealmContext, id: AuthenticationFlowId) -> StorageResult<bool> {
        self.touch(realm);
        self.inner.authentication_flows().delete(realm, id).await
    }
}

#[async_trait]
impl RequiredActionRepository for CachedTenantTransaction {
    async fn create(&self, action: RequiredAction) -> StorageResult<RequiredAction> {
        self.touch(action.realm_context());
        self.inner.required_actions().create(action).await
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: RequiredActionId,
    ) -> StorageResult<Option<RequiredAction>> {
        self.realm_level(
            realm,
            Lookup::RequiredAction(id),
            self.inner.required_actions().get(realm, id),
        )
        .await
    }

    async fn get_by_alias(
        &self,
        realm: RealmContext,
        alias: &Alias,
    ) -> StorageResult<Option<RequiredAction>> {
        let load = self.inner.required_actions().get_by_alias(realm, alias);
        self.realm_level(realm, Lookup::RequiredActionByAlias(alias.clone()), load)
            .await
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<RequiredAction>> {
        self.realm_level(
            realm,
            Lookup::RequiredActions,
            self.inner.required_actions().list(realm),
        )
        .await
    }

    async fn update(&self, action: RequiredAction) -> StorageResult<RequiredAction> {
        self.touch(action.realm_context());
        self.inner.required_actions().update(action).await
    }

    async fn delete(&self, realm: RealmContext, id: RequiredActionId) -> StorageResult<bool> {
        self.touch(realm);
        self.inner.required_actions().delete(realm, id).await
    }
}
