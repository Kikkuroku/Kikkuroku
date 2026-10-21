use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_model::{ClientId, EntityKind, RealmContext, Role, RoleContainer, RoleId, RoleName};
use kc_storage::{Page, RoleRepository, StorageError, StorageResult};
use sqlx::postgres::PgRow;
use sqlx::types::Json;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use super::replace_relation;
use crate::error::OpResult;
use crate::rows::{ensure, id, json, limit, offset, optional_id, parsed, uuid};
use crate::tx::{PgTenantTransaction, Scope};

const KIND: EntityKind = EntityKind::Role;

macro_rules! select {
    ($tail:literal) => {
        concat!(
            "SELECT r.tenant_id, r.realm_id, r.id, r.client_id, r.name, r.description, r.attributes, \
                    COALESCE((SELECT jsonb_agg(c.composite_id) FROM role_composites c \
                              WHERE c.tenant_id = r.tenant_id AND c.realm_id = r.realm_id AND c.role_id = r.id), \
                             '[]') AS composites \
             FROM roles r WHERE r.tenant_id = $1 AND r.realm_id = $2 ",
            $tail
        )
    };
}

const COMPOSITES: (&str, &str) = (
    "DELETE FROM role_composites WHERE tenant_id = $1 AND realm_id = $2 AND role_id = $3",
    "INSERT INTO role_composites (tenant_id, realm_id, role_id, composite_id) \
     SELECT $1, $2, $3, value::uuid FROM jsonb_array_elements_text($4)",
);

fn container_client(container: RoleContainer) -> Option<Uuid> {
    match container {
        RoleContainer::Realm => None,
        RoleContainer::Client(client) => Some(uuid(client)),
    }
}

fn role(row: &PgRow) -> OpResult<Role> {
    Ok(Role {
        id: id(row, "id")?,
        tenant_id: id(row, "tenant_id")?,
        realm_id: id(row, "realm_id")?,
        container: optional_id::<ClientId>(row, "client_id")?
            .map_or(RoleContainer::Realm, RoleContainer::Client),
        name: parsed(row, "name")?,
        description: row.try_get("description")?,
        composites: json(row, "composites")?,
        attributes: json(row, "attributes")?,
    })
}

async fn upsert(
    conn: &mut PgConnection,
    scope: Scope,
    role: &Role,
    statement: &'static str,
) -> OpResult<u64> {
    let result = sqlx::query(statement)
        .bind(scope.tenant)
        .bind(scope.realm)
        .bind(uuid(role.id))
        .bind(container_client(role.container))
        .bind(role.name.as_str())
        .bind(role.description.as_deref())
        .bind(Json(&role.attributes))
        .execute(&mut *conn)
        .await?;
    replace_relation(conn, COMPOSITES, scope, uuid(role.id), &role.composites).await?;
    Ok(result.rows_affected())
}

#[async_trait]
impl RoleRepository for PgTenantTransaction {
    async fn create(&self, role: Role) -> StorageResult<Role> {
        let scope = self.scope_of(&role)?;
        self.write(KIND, async move |conn| {
            upsert(
                conn,
                scope,
                &role,
                "INSERT INTO roles (tenant_id, realm_id, id, client_id, name, description, attributes) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .await?;
            Ok(role)
        })
        .await
    }

    async fn get(&self, realm: RealmContext, id: RoleId) -> StorageResult<Option<Role>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!("AND r.id = $3"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(uuid(id))
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(role)
                .transpose()
        })
        .await
    }

    async fn get_many(
        &self,
        realm: RealmContext,
        ids: &BTreeSet<RoleId>,
    ) -> StorageResult<Vec<Role>> {
        let scope = self.scope(realm, KIND)?;
        let ids: Vec<Uuid> = ids.iter().copied().map(uuid).collect();
        self.read(KIND, async |conn| {
            sqlx::query(select!(r#"AND r.id = ANY($3) ORDER BY r.name COLLATE "C""#))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(&ids)
                .fetch_all(conn)
                .await?
                .iter()
                .map(role)
                .collect()
        })
        .await
    }

    async fn get_by_name(
        &self,
        realm: RealmContext,
        container: RoleContainer,
        name: &RoleName,
    ) -> StorageResult<Option<Role>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!(
                "AND r.client_id IS NOT DISTINCT FROM $3 AND r.name = $4"
            ))
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(container_client(container))
            .bind(name.as_str())
            .fetch_optional(conn)
            .await?
            .as_ref()
            .map(role)
            .transpose()
        })
        .await
    }

    async fn list(
        &self,
        realm: RealmContext,
        container: RoleContainer,
        search: Option<&str>,
        page: Page,
    ) -> StorageResult<Vec<Role>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!(
                r#"AND r.client_id IS NOT DISTINCT FROM $3
                   AND ($4::text IS NULL
                        OR strpos(lower(r.name), lower($4)) > 0
                        OR strpos(lower(coalesce(r.description, '')), lower($4)) > 0)
                   ORDER BY r.name COLLATE "C" LIMIT $5 OFFSET $6"#
            ))
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(container_client(container))
            .bind(search)
            .bind(limit(page))
            .bind(offset(page))
            .fetch_all(conn)
            .await?
            .iter()
            .map(role)
            .collect()
        })
        .await
    }

    async fn update(&self, role: Role) -> StorageResult<Role> {
        let scope = self.scope_of(&role)?;
        self.write(KIND, async move |conn| {
            let stored: Option<Uuid> = sqlx::query_scalar(
                "SELECT client_id FROM roles WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(role.id))
            .fetch_optional(&mut *conn)
            .await?
            .ok_or_else(|| StorageError::not_found(KIND, role.id))?;
            ensure(stored == container_client(role.container), || {
                StorageError::constraint(KIND, "the container of a role cannot change")
            })?;
            upsert(
                conn,
                scope,
                &role,
                "UPDATE roles SET client_id = $4, name = $5, description = $6, attributes = $7 \
                 WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
            )
            .await?;
            Ok(role)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: RoleId) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.remove(KIND, async |conn| {
            let result =
                sqlx::query("DELETE FROM roles WHERE tenant_id = $1 AND realm_id = $2 AND id = $3")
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
