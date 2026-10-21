use async_trait::async_trait;
use kc_model::{
    Alias, AuthenticationFlow, AuthenticationFlowId, EntityKind, FlowKind, FlowStep, ProviderId,
    RealmContext, RequiredAction, RequiredActionId, StringMap,
};
use kc_storage::{
    AuthenticationFlowRepository, RequiredActionRepository, StorageError, StorageResult,
};
use sea_query::{Condition, Expr, ExprTrait, Order, SelectStatement};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgRow;

use crate::error::OpResult;
use crate::rows::{id, json, parsed, touched, uuid, value};
use crate::schema::{AuthenticationFlows, RequiredActions};
use crate::sql::{
    Fields, Run, by_id, byte_order, col, insert, json as to_json, scope_fields, scoped, select,
    update,
};
use crate::tx::PgTenantTransaction;

const FLOW: EntityKind = EntityKind::AuthenticationFlow;
const ACTION: EntityKind = EntityKind::RequiredAction;

const FLOW_COLUMNS: [AuthenticationFlows; 5] = [
    AuthenticationFlows::TenantId,
    AuthenticationFlows::RealmId,
    AuthenticationFlows::Id,
    AuthenticationFlows::Alias,
    AuthenticationFlows::Settings,
];

const ACTION_COLUMNS: [RequiredActions; 7] = [
    RequiredActions::TenantId,
    RequiredActions::RealmId,
    RequiredActions::Id,
    RequiredActions::Alias,
    RequiredActions::Name,
    RequiredActions::Priority,
    RequiredActions::Settings,
];

#[derive(Serialize, Deserialize)]
struct FlowSettings {
    description: Option<String>,
    kind: FlowKind,
    built_in: bool,
    steps: Vec<FlowStep>,
}

impl From<&AuthenticationFlow> for FlowSettings {
    fn from(flow: &AuthenticationFlow) -> Self {
        Self {
            description: flow.description.clone(),
            kind: flow.kind,
            built_in: flow.built_in,
            steps: flow.steps.clone(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct ActionSettings {
    provider: ProviderId,
    enabled: bool,
    default_action: bool,
    config: StringMap,
}

impl From<&RequiredAction> for ActionSettings {
    fn from(action: &RequiredAction) -> Self {
        Self {
            provider: action.provider.clone(),
            enabled: action.enabled,
            default_action: action.default_action,
            config: action.config.clone(),
        }
    }
}

fn flow(row: &PgRow) -> OpResult<AuthenticationFlow> {
    let settings: FlowSettings = json(row, AuthenticationFlows::Settings)?;
    Ok(AuthenticationFlow {
        id: id(row, AuthenticationFlows::Id)?,
        tenant_id: id(row, AuthenticationFlows::TenantId)?,
        realm_id: id(row, AuthenticationFlows::RealmId)?,
        alias: parsed(row, AuthenticationFlows::Alias)?,
        description: settings.description,
        kind: settings.kind,
        built_in: settings.built_in,
        steps: settings.steps,
    })
}

fn flow_fields(flow: &AuthenticationFlow) -> OpResult<Fields<AuthenticationFlows>> {
    Ok(vec![
        (AuthenticationFlows::Alias, Expr::val(flow.alias.as_str())),
        (
            AuthenticationFlows::Settings,
            Expr::val(to_json(&FlowSettings::from(flow))?),
        ),
    ])
}

fn flows(condition: Condition) -> SelectStatement {
    select(&FLOW_COLUMNS).cond_where(condition).to_owned()
}

fn action(row: &PgRow) -> OpResult<RequiredAction> {
    let settings: ActionSettings = json(row, RequiredActions::Settings)?;
    Ok(RequiredAction {
        id: id(row, RequiredActions::Id)?,
        tenant_id: id(row, RequiredActions::TenantId)?,
        realm_id: id(row, RequiredActions::RealmId)?,
        alias: parsed(row, RequiredActions::Alias)?,
        name: value(row, RequiredActions::Name)?,
        provider: settings.provider,
        enabled: settings.enabled,
        default_action: settings.default_action,
        priority: value(row, RequiredActions::Priority)?,
        config: settings.config,
    })
}

fn action_fields(action: &RequiredAction) -> OpResult<Fields<RequiredActions>> {
    Ok(vec![
        (RequiredActions::Alias, Expr::val(action.alias.as_str())),
        (RequiredActions::Name, Expr::val(action.name.as_str())),
        (RequiredActions::Priority, Expr::val(action.priority)),
        (
            RequiredActions::Settings,
            Expr::val(to_json(&ActionSettings::from(action))?),
        ),
    ])
}

fn actions(condition: Condition) -> SelectStatement {
    select(&ACTION_COLUMNS).cond_where(condition).to_owned()
}

#[async_trait]
impl AuthenticationFlowRepository for PgTenantTransaction {
    async fn create(&self, flow: AuthenticationFlow) -> StorageResult<AuthenticationFlow> {
        let scope = self.scope_of(&flow)?;
        self.write(FLOW, async move |conn| {
            insert(
                [
                    scope_fields::<AuthenticationFlows>(scope),
                    vec![(AuthenticationFlows::Id, Expr::val(uuid(flow.id)))],
                    flow_fields(&flow)?,
                ]
                .concat(),
            )?
            .run(conn)
            .await?;
            Ok(flow)
        })
        .await
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: AuthenticationFlowId,
    ) -> StorageResult<Option<AuthenticationFlow>> {
        let scope = self.scope(realm, FLOW)?;
        self.find_one(
            FLOW,
            flows(by_id::<AuthenticationFlows>(scope, uuid(id))),
            flow,
        )
        .await
    }

    async fn get_by_alias(
        &self,
        realm: RealmContext,
        alias: &Alias,
    ) -> StorageResult<Option<AuthenticationFlow>> {
        let scope = self.scope(realm, FLOW)?;
        let condition = scoped::<AuthenticationFlows>(scope)
            .add(col(AuthenticationFlows::Alias).eq(alias.as_str()));
        self.find_one(FLOW, flows(condition), flow).await
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<AuthenticationFlow>> {
        let scope = self.scope(realm, FLOW)?;
        self.find_all(
            FLOW,
            flows(scoped::<AuthenticationFlows>(scope))
                .order_by_expr(byte_order(col(AuthenticationFlows::Alias)), Order::Asc)
                .to_owned(),
            flow,
        )
        .await
    }

    async fn update(&self, flow: AuthenticationFlow) -> StorageResult<AuthenticationFlow> {
        let scope = self.scope_of(&flow)?;
        self.write(FLOW, async move |conn| {
            let result = update(
                flow_fields(&flow)?,
                by_id::<AuthenticationFlows>(scope, uuid(flow.id)),
            )
            .run(conn)
            .await?;
            touched(&result, || StorageError::not_found(FLOW, flow.id))?;
            Ok(flow)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: AuthenticationFlowId) -> StorageResult<bool> {
        let scope = self.scope(realm, FLOW)?;
        self.delete_rows::<AuthenticationFlows>(FLOW, by_id::<AuthenticationFlows>(scope, uuid(id)))
            .await
    }
}

#[async_trait]
impl RequiredActionRepository for PgTenantTransaction {
    async fn create(&self, action: RequiredAction) -> StorageResult<RequiredAction> {
        let scope = self.scope_of(&action)?;
        self.write(ACTION, async move |conn| {
            insert(
                [
                    scope_fields::<RequiredActions>(scope),
                    vec![(RequiredActions::Id, Expr::val(uuid(action.id)))],
                    action_fields(&action)?,
                ]
                .concat(),
            )?
            .run(conn)
            .await?;
            Ok(action)
        })
        .await
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: RequiredActionId,
    ) -> StorageResult<Option<RequiredAction>> {
        let scope = self.scope(realm, ACTION)?;
        self.find_one(
            ACTION,
            actions(by_id::<RequiredActions>(scope, uuid(id))),
            action,
        )
        .await
    }

    async fn get_by_alias(
        &self,
        realm: RealmContext,
        alias: &Alias,
    ) -> StorageResult<Option<RequiredAction>> {
        let scope = self.scope(realm, ACTION)?;
        let condition =
            scoped::<RequiredActions>(scope).add(col(RequiredActions::Alias).eq(alias.as_str()));
        self.find_one(ACTION, actions(condition), action).await
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<RequiredAction>> {
        let scope = self.scope(realm, ACTION)?;
        self.find_all(
            ACTION,
            actions(scoped::<RequiredActions>(scope))
                .order_by(
                    (RequiredActions::Table, RequiredActions::Priority),
                    Order::Asc,
                )
                .order_by_expr(byte_order(col(RequiredActions::Name)), Order::Asc)
                .to_owned(),
            action,
        )
        .await
    }

    async fn update(&self, action: RequiredAction) -> StorageResult<RequiredAction> {
        let scope = self.scope_of(&action)?;
        self.write(ACTION, async move |conn| {
            let result = update(
                action_fields(&action)?,
                by_id::<RequiredActions>(scope, uuid(action.id)),
            )
            .run(conn)
            .await?;
            touched(&result, || StorageError::not_found(ACTION, action.id))?;
            Ok(action)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: RequiredActionId) -> StorageResult<bool> {
        let scope = self.scope(realm, ACTION)?;
        self.delete_rows::<RequiredActions>(ACTION, by_id::<RequiredActions>(scope, uuid(id)))
            .await
    }
}
