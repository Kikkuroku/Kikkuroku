use async_trait::async_trait;
use kc_model::{
    Alias, AuthenticationFlow, AuthenticationFlowId, EntityKind, RealmContext, RealmId,
    RequiredAction, RequiredActionId,
};
use kc_storage::vocabulary::field;
use kc_storage::{
    AuthenticationFlowRepository, RequiredActionRepository, StorageError, StorageResult,
};

use crate::state::{TenantState, ensure, existing, in_realm, inserted, sorted_by};
use crate::transaction::MemoryTenantTransaction;

impl TenantState {
    fn check_flow(&self, flow: &AuthenticationFlow) -> StorageResult<()> {
        let (kind, realm) = (EntityKind::AuthenticationFlow, flow.realm_id);
        self.require_realm(kind, realm)?;
        ensure(
            !self
                .flows
                .values()
                .any(|f| f.realm_id == realm && f.id != flow.id && f.alias == flow.alias),
            || StorageError::duplicate(kind, field::ALIAS, &flow.alias),
        )
    }

    fn created_flow(&self, flow: AuthenticationFlow) -> StorageResult<(Self, AuthenticationFlow)> {
        self.check_flow(&flow)?;
        let flows = inserted(&self.flows, flow.id, flow.clone())?;
        Ok((
            Self {
                flows,
                ..self.clone()
            },
            flow,
        ))
    }

    fn updated_flow(&self, flow: AuthenticationFlow) -> StorageResult<(Self, AuthenticationFlow)> {
        existing(&self.flows, flow.realm_id, &flow.id)?;
        self.check_flow(&flow)?;
        Ok((
            Self {
                flows: self.flows.update(flow.id, flow.clone()),
                ..self.clone()
            },
            flow,
        ))
    }

    fn flow_binding(&self, realm: RealmId, flow: AuthenticationFlowId) -> Option<&'static str> {
        let bound_to_realm = self
            .realms
            .get(&realm)
            .is_some_and(|r| r.flows.references(flow));
        let bound_to_client = self
            .clients
            .values()
            .any(|c| c.realm_id == realm && c.browser_flow == Some(flow));
        let bound_to_provider = self.identity_providers.values().any(|p| {
            p.realm_id == realm
                && (p.first_broker_login_flow == Some(flow)
                    || p.post_broker_login_flow == Some(flow))
        });
        [
            (bound_to_realm, "the flow is bound to the realm"),
            (bound_to_client, "the flow is bound to a client"),
            (
                bound_to_provider,
                "the flow is bound to an identity provider",
            ),
        ]
        .into_iter()
        .find_map(|(bound, reason)| bound.then_some(reason))
    }

    fn without_flow(
        &self,
        realm: RealmId,
        id: AuthenticationFlowId,
    ) -> StorageResult<Option<Self>> {
        in_realm(&self.flows, realm, &id)
            .map(|_| {
                self.flow_binding(realm, id).map_or_else(
                    || {
                        Ok(Self {
                            flows: self.flows.without(&id),
                            ..self.clone()
                        })
                    },
                    |reason| {
                        Err(StorageError::constraint(
                            EntityKind::AuthenticationFlow,
                            reason,
                        ))
                    },
                )
            })
            .transpose()
    }

    fn check_required_action(&self, action: &RequiredAction) -> StorageResult<()> {
        let (kind, realm) = (EntityKind::RequiredAction, action.realm_id);
        self.require_realm(kind, realm)?;
        ensure(
            !self
                .required_actions
                .values()
                .any(|a| a.realm_id == realm && a.id != action.id && a.alias == action.alias),
            || StorageError::duplicate(kind, field::ALIAS, &action.alias),
        )
    }

    fn created_required_action(
        &self,
        action: RequiredAction,
    ) -> StorageResult<(Self, RequiredAction)> {
        self.check_required_action(&action)?;
        let required_actions = inserted(&self.required_actions, action.id, action.clone())?;
        Ok((
            Self {
                required_actions,
                ..self.clone()
            },
            action,
        ))
    }

    fn updated_required_action(
        &self,
        action: RequiredAction,
    ) -> StorageResult<(Self, RequiredAction)> {
        existing(&self.required_actions, action.realm_id, &action.id)?;
        self.check_required_action(&action)?;
        let required_actions = self.required_actions.update(action.id, action.clone());
        Ok((
            Self {
                required_actions,
                ..self.clone()
            },
            action,
        ))
    }

    fn without_required_action(&self, realm: RealmId, id: RequiredActionId) -> Option<Self> {
        in_realm(&self.required_actions, realm, &id).map(|_| Self {
            required_actions: self.required_actions.without(&id),
            ..self.clone()
        })
    }
}

#[async_trait]
impl AuthenticationFlowRepository for MemoryTenantTransaction {
    async fn create(&self, flow: AuthenticationFlow) -> StorageResult<AuthenticationFlow> {
        let flow = self.owned(flow)?;
        self.write(|state| state.created_flow(flow.clone()))
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: AuthenticationFlowId,
    ) -> StorageResult<Option<AuthenticationFlow>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| in_realm(&state.flows, realm, &id).cloned()))
    }

    async fn get_by_alias(
        &self,
        realm: RealmContext,
        alias: &Alias,
    ) -> StorageResult<Option<AuthenticationFlow>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            state
                .flows
                .values()
                .find(|f| f.realm_id == realm && &f.alias == alias)
                .cloned()
        }))
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<AuthenticationFlow>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            sorted_by(state.flows.values().filter(|f| f.realm_id == realm), |f| {
                &f.alias
            })
            .cloned()
            .collect()
        }))
    }

    async fn update(&self, flow: AuthenticationFlow) -> StorageResult<AuthenticationFlow> {
        let flow = self.owned(flow)?;
        self.write(|state| state.updated_flow(flow.clone()))
    }

    async fn delete(&self, realm: RealmContext, id: AuthenticationFlowId) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.write_if(|state| state.without_flow(realm, id))
    }
}

#[async_trait]
impl RequiredActionRepository for MemoryTenantTransaction {
    async fn create(&self, action: RequiredAction) -> StorageResult<RequiredAction> {
        let action = self.owned(action)?;
        self.write(|state| state.created_required_action(action.clone()))
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: RequiredActionId,
    ) -> StorageResult<Option<RequiredAction>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| in_realm(&state.required_actions, realm, &id).cloned()))
    }

    async fn get_by_alias(
        &self,
        realm: RealmContext,
        alias: &Alias,
    ) -> StorageResult<Option<RequiredAction>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            state
                .required_actions
                .values()
                .find(|a| a.realm_id == realm && &a.alias == alias)
                .cloned()
        }))
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<RequiredAction>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let actions = state
                .required_actions
                .values()
                .filter(|a| a.realm_id == realm);
            sorted_by(actions, |a| (a.priority, &a.name))
                .cloned()
                .collect()
        }))
    }

    async fn update(&self, action: RequiredAction) -> StorageResult<RequiredAction> {
        let action = self.owned(action)?;
        self.write(|state| state.updated_required_action(action.clone()))
    }

    async fn delete(&self, realm: RealmContext, id: RequiredActionId) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.without_required_action(realm, id))
    }
}
