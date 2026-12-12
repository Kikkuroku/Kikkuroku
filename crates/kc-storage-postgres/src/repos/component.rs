use async_trait::async_trait;
use kc_model::{Component, ComponentConfig, ComponentId, EntityKind, RealmContext};
use kc_storage::{
    ComponentParent, ComponentQuery, ComponentRepository, GuardKey, StorageError, StorageResult,
};
use sea_query::{Expr, ExprTrait, Order};
use sqlx::postgres::PgRow;

use super::tree::closes_cycle;
use crate::error::OpResult;
use crate::rows::{ensure, id, optional_id, secret_json, touched, uuid, value};
use crate::schema::Components;
use crate::sealing::{JsonColumn, RowKey, SecretColumn};
use crate::sql::{
    Fields, Run, by_id, byte_order, col, equals_optional, insert, scope_fields, scoped,
    secret_json as secret_to_json, select, update,
};
use crate::tx::PgTenantTransaction;
use crate::vocabulary::message;

const KIND: EntityKind = EntityKind::Component;

pub(super) fn secret_columns() -> Vec<Box<dyn SecretColumn>> {
    vec![Box::new(JsonColumn::<_, ComponentConfig>::new(
        Components::Config,
    ))]
}

const COLUMNS: [Components; 8] = [
    Components::TenantId,
    Components::RealmId,
    Components::Id,
    Components::ParentId,
    Components::Name,
    Components::ProviderType,
    Components::Provider,
    Components::Config,
];

fn component(row: &PgRow) -> OpResult<Component> {
    Ok(Component {
        id: id(row, Components::Id)?,
        tenant_id: id(row, Components::TenantId)?,
        realm_id: id(row, Components::RealmId)?,
        parent_id: optional_id(row, Components::ParentId)?,
        name: value(row, Components::Name)?,
        config: secret_json(row, Components::Config)?,
    })
}

fn fields(component: &Component) -> OpResult<Fields<Components>> {
    Ok(vec![
        (
            Components::ParentId,
            Expr::val(component.parent_id.map(uuid)),
        ),
        (Components::Name, Expr::val(component.name.as_str())),
        (
            Components::ProviderType,
            Expr::val(component.provider_type()),
        ),
        (Components::Provider, Expr::val(component.provider())),
        (
            Components::Config,
            Expr::val(secret_to_json(
                Components::Config,
                &RowKey::of(&[&uuid(component.id)]),
                &component.config,
            )?),
        ),
    ])
}

#[async_trait]
impl ComponentRepository for PgTenantTransaction {
    async fn create(&self, component: Component) -> StorageResult<Component> {
        let scope = self.scope_of(&component)?;
        self.write(KIND, async move |conn| {
            insert(
                [
                    scope_fields::<Components>(scope),
                    vec![(Components::Id, Expr::val(uuid(component.id)))],
                    fields(&component)?,
                ]
                .concat(),
            )?
            .run(conn)
            .await?;
            Ok(component)
        })
        .await
    }

    async fn get(&self, realm: RealmContext, id: ComponentId) -> StorageResult<Option<Component>> {
        let scope = self.scope(realm, KIND)?;
        self.find_one(
            KIND,
            select(&COLUMNS)
                .cond_where(by_id::<Components>(scope, uuid(id)))
                .to_owned(),
            component,
        )
        .await
    }

    async fn list(
        &self,
        realm: RealmContext,
        query: &ComponentQuery,
    ) -> StorageResult<Vec<Component>> {
        let scope = self.scope(realm, KIND)?;
        let parent = match query.parent {
            ComponentParent::Any => None,
            ComponentParent::Realm => Some(None),
            ComponentParent::Component(parent) => Some(Some(uuid(parent))),
        };
        let condition = scoped::<Components>(scope)
            .add_option(parent.map(|parent| equals_optional(col(Components::ParentId), parent)))
            .add_option(
                query
                    .provider_type
                    .as_ref()
                    .map(|provider_type| col(Components::ProviderType).eq(provider_type.as_str())),
            );
        self.find_all(
            KIND,
            select(&COLUMNS)
                .cond_where(condition)
                .order_by_expr(byte_order(col(Components::Name)), Order::Asc)
                .to_owned(),
            component,
        )
        .await
    }

    async fn update(&self, component: Component) -> StorageResult<Component> {
        let scope = self.scope_of(&component)?;
        self.write(KIND, async move |conn| {
            let creates_cycle = closes_cycle::<Components>(
                &mut *conn,
                scope,
                GuardKey::ComponentTree(component.realm_id),
                component.parent_id.map(uuid),
                uuid(component.id),
            )
            .await?;
            ensure(!creates_cycle, || {
                StorageError::constraint(KIND, message::COMPONENT_CYCLE)
            })?;
            let result = update(
                fields(&component)?,
                by_id::<Components>(scope, uuid(component.id)),
            )
            .run(conn)
            .await?;
            touched(&result, || StorageError::not_found(KIND, component.id))?;
            Ok(component)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: ComponentId) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.delete_rows::<Components>(KIND, by_id::<Components>(scope, uuid(id)))
            .await
    }
}
