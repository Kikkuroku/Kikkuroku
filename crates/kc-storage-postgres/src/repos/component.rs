use async_trait::async_trait;
use kc_model::{Component, ComponentId, EntityKind, ProviderId, RealmContext};
use kc_storage::{
    ComponentParent, ComponentQuery, ComponentRepository, StorageError, StorageResult,
};
use sqlx::postgres::PgRow;
use sqlx::types::Json;
use sqlx::{PgConnection, Row};

use crate::error::OpResult;
use crate::rows::{ensure, id, json, optional_id, parsed, touched, uuid};
use crate::tx::{PgTenantTransaction, Scope};

const KIND: EntityKind = EntityKind::Component;

macro_rules! select {
    ($tail:literal) => {
        concat!(
            "SELECT tenant_id, realm_id, id, parent_id, name, provider_type, provider, config FROM components \
             WHERE tenant_id = $1 AND realm_id = $2 ",
            $tail
        )
    };
}

fn component(row: &PgRow) -> OpResult<Component> {
    Ok(Component {
        id: id(row, "id")?,
        tenant_id: id(row, "tenant_id")?,
        realm_id: id(row, "realm_id")?,
        parent_id: optional_id(row, "parent_id")?,
        name: row.try_get("name")?,
        provider_type: parsed(row, "provider_type")?,
        provider: parsed(row, "provider")?,
        config: json(row, "config")?,
    })
}

async fn check_ancestry(
    conn: &mut PgConnection,
    scope: Scope,
    component: &Component,
) -> OpResult<()> {
    let creates_cycle: bool = sqlx::query_scalar(
        "WITH RECURSIVE ancestors (id, parent_id) AS ( \
             SELECT id, parent_id FROM components WHERE tenant_id = $1 AND realm_id = $2 AND id = $3 \
             UNION \
             SELECT c.id, c.parent_id FROM components c JOIN ancestors a ON c.id = a.parent_id \
             WHERE c.tenant_id = $1 AND c.realm_id = $2) \
         SELECT EXISTS (SELECT 1 FROM ancestors WHERE id = $4)",
    )
    .bind(scope.tenant)
    .bind(scope.realm)
    .bind(component.parent_id.map(uuid))
    .bind(uuid(component.id))
    .fetch_one(&mut *conn)
    .await?;
    ensure(!creates_cycle, || {
        StorageError::constraint(KIND, "a component cannot be its own ancestor")
    })
}

#[async_trait]
impl ComponentRepository for PgTenantTransaction {
    async fn create(&self, component: Component) -> StorageResult<Component> {
        let scope = self.scope_of(&component)?;
        self.write(KIND, async move |conn| {
            sqlx::query(
                "INSERT INTO components (tenant_id, realm_id, id, parent_id, name, provider_type, provider, config) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(component.id))
            .bind(component.parent_id.map(uuid))
            .bind(component.name.as_str())
            .bind(component.provider_type.as_str())
            .bind(component.provider.as_str())
            .bind(Json(&component.config))
            .execute(conn)
            .await?;
            Ok(component)
        })
        .await
    }

    async fn get(&self, realm: RealmContext, id: ComponentId) -> StorageResult<Option<Component>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!("AND id = $3"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(uuid(id))
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(component)
                .transpose()
        })
        .await
    }

    async fn list(
        &self,
        realm: RealmContext,
        query: &ComponentQuery,
    ) -> StorageResult<Vec<Component>> {
        let scope = self.scope(realm, KIND)?;
        let (any_parent, parent) = match query.parent {
            ComponentParent::Any => (true, None),
            ComponentParent::Realm => (false, None),
            ComponentParent::Component(parent) => (false, Some(uuid(parent))),
        };
        self.read(KIND, async |conn| {
            sqlx::query(select!(
                r#"AND ($3 OR parent_id IS NOT DISTINCT FROM $4)
                   AND ($5::text IS NULL OR provider_type = $5)
                   ORDER BY name COLLATE "C""#
            ))
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(any_parent)
            .bind(parent)
            .bind(query.provider_type.as_ref().map(ProviderId::as_str))
            .fetch_all(conn)
            .await?
            .iter()
            .map(component)
            .collect()
        })
        .await
    }

    async fn update(&self, component: Component) -> StorageResult<Component> {
        let scope = self.scope_of(&component)?;
        self.write(KIND, async move |conn| {
            check_ancestry(conn, scope, &component).await?;
            let result = sqlx::query(
                "UPDATE components SET parent_id = $4, name = $5, provider_type = $6, provider = $7, config = $8 \
                 WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(component.id))
            .bind(component.parent_id.map(uuid))
            .bind(component.name.as_str())
            .bind(component.provider_type.as_str())
            .bind(component.provider.as_str())
            .bind(Json(&component.config))
            .execute(conn)
            .await?;
            touched(&result, || StorageError::not_found(KIND, component.id))?;
            Ok(component)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: ComponentId) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.remove(KIND, async |conn| {
            let result = sqlx::query(
                "DELETE FROM components WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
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
