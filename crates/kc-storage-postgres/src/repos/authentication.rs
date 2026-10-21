use async_trait::async_trait;
use kc_model::{
    Alias, AuthenticationFlow, AuthenticationFlowId, EntityKind, FlowKind, FlowStep, ProviderId,
    RealmContext, RequiredAction, RequiredActionId, StringMap,
};
use kc_storage::{
    AuthenticationFlowRepository, RequiredActionRepository, StorageError, StorageResult,
};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use sqlx::postgres::PgRow;
use sqlx::types::Json;

use crate::error::OpResult;
use crate::rows::{id, json, parsed, touched, uuid};
use crate::tx::PgTenantTransaction;

const FLOW: EntityKind = EntityKind::AuthenticationFlow;
const ACTION: EntityKind = EntityKind::RequiredAction;

macro_rules! select_flow {
    ($tail:literal) => {
        concat!(
            "SELECT tenant_id, realm_id, id, alias, settings FROM authentication_flows \
             WHERE tenant_id = $1 AND realm_id = $2 ",
            $tail
        )
    };
}

macro_rules! select_action {
    ($tail:literal) => {
        concat!(
            "SELECT tenant_id, realm_id, id, alias, name, priority, settings FROM required_actions \
             WHERE tenant_id = $1 AND realm_id = $2 ",
            $tail
        )
    };
}

#[derive(Serialize, Deserialize)]
struct FlowSettings {
    description: Option<String>,
    kind: FlowKind,
    built_in: bool,
    steps: Vec<FlowStep>,
}

#[derive(Serialize, Deserialize)]
struct ActionSettings {
    provider: ProviderId,
    enabled: bool,
    default_action: bool,
    config: StringMap,
}

fn flow(row: &PgRow) -> OpResult<AuthenticationFlow> {
    let settings: FlowSettings = json(row, "settings")?;
    Ok(AuthenticationFlow {
        id: id(row, "id")?,
        tenant_id: id(row, "tenant_id")?,
        realm_id: id(row, "realm_id")?,
        alias: parsed(row, "alias")?,
        description: settings.description,
        kind: settings.kind,
        built_in: settings.built_in,
        steps: settings.steps,
    })
}

fn flow_settings(flow: &AuthenticationFlow) -> Json<FlowSettings> {
    Json(FlowSettings {
        description: flow.description.clone(),
        kind: flow.kind,
        built_in: flow.built_in,
        steps: flow.steps.clone(),
    })
}

fn action(row: &PgRow) -> OpResult<RequiredAction> {
    let settings: ActionSettings = json(row, "settings")?;
    Ok(RequiredAction {
        id: id(row, "id")?,
        tenant_id: id(row, "tenant_id")?,
        realm_id: id(row, "realm_id")?,
        alias: parsed(row, "alias")?,
        name: row.try_get("name")?,
        provider: settings.provider,
        enabled: settings.enabled,
        default_action: settings.default_action,
        priority: row.try_get("priority")?,
        config: settings.config,
    })
}

fn action_settings(action: &RequiredAction) -> Json<ActionSettings> {
    Json(ActionSettings {
        provider: action.provider.clone(),
        enabled: action.enabled,
        default_action: action.default_action,
        config: action.config.clone(),
    })
}

#[async_trait]
impl AuthenticationFlowRepository for PgTenantTransaction {
    async fn create(&self, flow: AuthenticationFlow) -> StorageResult<AuthenticationFlow> {
        let scope = self.scope_of(&flow)?;
        self.write(FLOW, async move |conn| {
            sqlx::query(
                "INSERT INTO authentication_flows (tenant_id, realm_id, id, alias, settings) VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(flow.id))
            .bind(flow.alias.as_str())
            .bind(flow_settings(&flow))
            .execute(conn)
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
        self.read(FLOW, async |conn| {
            sqlx::query(select_flow!("AND id = $3"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(uuid(id))
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(flow)
                .transpose()
        })
        .await
    }

    async fn get_by_alias(
        &self,
        realm: RealmContext,
        alias: &Alias,
    ) -> StorageResult<Option<AuthenticationFlow>> {
        let scope = self.scope(realm, FLOW)?;
        self.read(FLOW, async |conn| {
            sqlx::query(select_flow!("AND alias = $3"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(alias.as_str())
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(flow)
                .transpose()
        })
        .await
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<AuthenticationFlow>> {
        let scope = self.scope(realm, FLOW)?;
        self.read(FLOW, async |conn| {
            sqlx::query(select_flow!(r#"ORDER BY alias COLLATE "C""#))
                .bind(scope.tenant)
                .bind(scope.realm)
                .fetch_all(conn)
                .await?
                .iter()
                .map(flow)
                .collect()
        })
        .await
    }

    async fn update(&self, flow: AuthenticationFlow) -> StorageResult<AuthenticationFlow> {
        let scope = self.scope_of(&flow)?;
        self.write(FLOW, async move |conn| {
            let result = sqlx::query(
                "UPDATE authentication_flows SET alias = $4, settings = $5 \
                 WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(flow.id))
            .bind(flow.alias.as_str())
            .bind(flow_settings(&flow))
            .execute(conn)
            .await?;
            touched(&result, || StorageError::not_found(FLOW, flow.id))?;
            Ok(flow)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: AuthenticationFlowId) -> StorageResult<bool> {
        let scope = self.scope(realm, FLOW)?;
        self.remove(FLOW, async |conn| {
            let result =
                sqlx::query("DELETE FROM authentication_flows WHERE tenant_id = $1 AND realm_id = $2 AND id = $3")
                    .bind(scope.tenant)
                    .bind(scope.realm)
                    .bind(uuid(id))
                    .execute(conn)
                    .await?;
            Ok(result.rows_affected() > 0)
        })
        .await
    }
}

#[async_trait]
impl RequiredActionRepository for PgTenantTransaction {
    async fn create(&self, action: RequiredAction) -> StorageResult<RequiredAction> {
        let scope = self.scope_of(&action)?;
        self.write(ACTION, async move |conn| {
            sqlx::query(
                "INSERT INTO required_actions (tenant_id, realm_id, id, alias, name, priority, settings) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(action.id))
            .bind(action.alias.as_str())
            .bind(action.name.as_str())
            .bind(action.priority)
            .bind(action_settings(&action))
            .execute(conn)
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
        self.read(ACTION, async |conn| {
            sqlx::query(select_action!("AND id = $3"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(uuid(id))
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(action)
                .transpose()
        })
        .await
    }

    async fn get_by_alias(
        &self,
        realm: RealmContext,
        alias: &Alias,
    ) -> StorageResult<Option<RequiredAction>> {
        let scope = self.scope(realm, ACTION)?;
        self.read(ACTION, async |conn| {
            sqlx::query(select_action!("AND alias = $3"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(alias.as_str())
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(action)
                .transpose()
        })
        .await
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<RequiredAction>> {
        let scope = self.scope(realm, ACTION)?;
        self.read(ACTION, async |conn| {
            sqlx::query(select_action!(r#"ORDER BY priority, name COLLATE "C""#))
                .bind(scope.tenant)
                .bind(scope.realm)
                .fetch_all(conn)
                .await?
                .iter()
                .map(action)
                .collect()
        })
        .await
    }

    async fn update(&self, action: RequiredAction) -> StorageResult<RequiredAction> {
        let scope = self.scope_of(&action)?;
        self.write(ACTION, async move |conn| {
            let result = sqlx::query(
                "UPDATE required_actions SET alias = $4, name = $5, priority = $6, settings = $7 \
                 WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(action.id))
            .bind(action.alias.as_str())
            .bind(action.name.as_str())
            .bind(action.priority)
            .bind(action_settings(&action))
            .execute(conn)
            .await?;
            touched(&result, || StorageError::not_found(ACTION, action.id))?;
            Ok(action)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: RequiredActionId) -> StorageResult<bool> {
        let scope = self.scope(realm, ACTION)?;
        self.remove(ACTION, async |conn| {
            let result = sqlx::query(
                "DELETE FROM required_actions WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(id))
            .execute(conn)
            .await?;
            Ok(result.rows_affected() > 0)
        })
        .await
    }
}
