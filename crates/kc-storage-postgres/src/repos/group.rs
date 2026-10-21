use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_model::{EntityKind, Group, GroupId, RealmContext};
use kc_storage::{GroupParent, GroupRepository, Page, StorageError, StorageResult};
use sqlx::postgres::PgRow;
use sqlx::types::Json;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use super::replace_relation;
use crate::error::OpResult;
use crate::rows::{count, ensure, id, json, limit, offset, optional_id, parsed, uuid};
use crate::tx::{PgTenantTransaction, Scope};

const KIND: EntityKind = EntityKind::Group;

macro_rules! select {
    ($tail:literal) => {
        concat!(
            "SELECT g.tenant_id, g.realm_id, g.id, g.parent_id, g.organization_id, g.name, g.description, \
                    g.attributes, \
                    COALESCE((SELECT jsonb_agg(m.role_id) FROM group_role_mappings m \
                              WHERE m.tenant_id = g.tenant_id AND m.realm_id = g.realm_id AND m.group_id = g.id), \
                             '[]') AS role_mappings \
             FROM groups g WHERE g.tenant_id = $1 AND g.realm_id = $2 ",
            $tail
        )
    };
}

const ROLE_MAPPINGS: (&str, &str) = (
    "DELETE FROM group_role_mappings WHERE tenant_id = $1 AND realm_id = $2 AND group_id = $3",
    "INSERT INTO group_role_mappings (tenant_id, realm_id, group_id, role_id) \
     SELECT $1, $2, $3, value::uuid FROM jsonb_array_elements_text($4)",
);

fn group(row: &PgRow) -> OpResult<Group> {
    Ok(Group {
        id: id(row, "id")?,
        tenant_id: id(row, "tenant_id")?,
        realm_id: id(row, "realm_id")?,
        parent_id: optional_id(row, "parent_id")?,
        organization_id: optional_id(row, "organization_id")?,
        name: parsed(row, "name")?,
        description: row.try_get("description")?,
        attributes: json(row, "attributes")?,
        role_mappings: json(row, "role_mappings")?,
    })
}

async fn check_parent(conn: &mut PgConnection, scope: Scope, group: &Group) -> OpResult<()> {
    let Some(parent) = group.parent_id else {
        return Ok(());
    };
    let parent_organization: Option<Uuid> = sqlx::query_scalar(
        "SELECT organization_id FROM groups WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
    )
    .bind(scope.tenant)
    .bind(scope.realm)
    .bind(uuid(parent))
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(|| StorageError::invalid_reference(KIND, KIND, parent))?;
    ensure(
        parent_organization == group.organization_id.map(uuid),
        || {
            StorageError::constraint(
                KIND,
                "a subgroup must belong to the organization of its parent",
            )
        },
    )
}

async fn check_move(conn: &mut PgConnection, scope: Scope, group: &Group) -> OpResult<()> {
    let creates_cycle: bool = sqlx::query_scalar(
        "WITH RECURSIVE ancestors (id, parent_id) AS ( \
             SELECT id, parent_id FROM groups WHERE tenant_id = $1 AND realm_id = $2 AND id = $3 \
             UNION \
             SELECT g.id, g.parent_id FROM groups g JOIN ancestors a ON g.id = a.parent_id \
             WHERE g.tenant_id = $1 AND g.realm_id = $2) \
         SELECT EXISTS (SELECT 1 FROM ancestors WHERE id = $4)",
    )
    .bind(scope.tenant)
    .bind(scope.realm)
    .bind(group.parent_id.map(uuid))
    .bind(uuid(group.id))
    .fetch_one(&mut *conn)
    .await?;
    ensure(!creates_cycle, || {
        StorageError::constraint(
            KIND,
            "a group cannot be moved under itself or its subgroups",
        )
    })?;
    let foreign_children: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM groups WHERE tenant_id = $1 AND realm_id = $2 AND parent_id = $3 \
                        AND organization_id IS DISTINCT FROM $4)",
    )
    .bind(scope.tenant)
    .bind(scope.realm)
    .bind(uuid(group.id))
    .bind(group.organization_id.map(uuid))
    .fetch_one(&mut *conn)
    .await?;
    ensure(!foreign_children, || {
        StorageError::constraint(
            KIND,
            "a group with subgroups cannot change its organization",
        )
    })
}

async fn store(
    conn: &mut PgConnection,
    scope: Scope,
    group: &Group,
    statement: &'static str,
) -> OpResult<u64> {
    let result = sqlx::query(statement)
        .bind(scope.tenant)
        .bind(scope.realm)
        .bind(uuid(group.id))
        .bind(group.parent_id.map(uuid))
        .bind(group.organization_id.map(uuid))
        .bind(group.name.as_str())
        .bind(group.description.as_deref())
        .bind(Json(&group.attributes))
        .execute(&mut *conn)
        .await?;
    replace_relation(
        conn,
        ROLE_MAPPINGS,
        scope,
        uuid(group.id),
        &group.role_mappings,
    )
    .await?;
    Ok(result.rows_affected())
}

#[async_trait]
impl GroupRepository for PgTenantTransaction {
    async fn create(&self, group: Group) -> StorageResult<Group> {
        let scope = self.scope_of(&group)?;
        self.write(KIND, async move |conn| {
            check_parent(conn, scope, &group).await?;
            store(
                conn,
                scope,
                &group,
                "INSERT INTO groups (tenant_id, realm_id, id, parent_id, organization_id, name, description, \
                 attributes) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            )
            .await?;
            Ok(group)
        })
        .await
    }

    async fn get(&self, realm: RealmContext, id: GroupId) -> StorageResult<Option<Group>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!("AND g.id = $3"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(uuid(id))
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(group)
                .transpose()
        })
        .await
    }

    async fn get_many(
        &self,
        realm: RealmContext,
        ids: &BTreeSet<GroupId>,
    ) -> StorageResult<Vec<Group>> {
        let scope = self.scope(realm, KIND)?;
        let ids: Vec<Uuid> = ids.iter().copied().map(uuid).collect();
        self.read(KIND, async |conn| {
            sqlx::query(select!(r#"AND g.id = ANY($3) ORDER BY g.name COLLATE "C""#))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(&ids)
                .fetch_all(conn)
                .await?
                .iter()
                .map(group)
                .collect()
        })
        .await
    }

    async fn list_children(
        &self,
        realm: RealmContext,
        parent: GroupParent,
        search: Option<&str>,
        page: Page,
    ) -> StorageResult<Vec<Group>> {
        let scope = self.scope(realm, KIND)?;
        let (parent_id, any_organization, organization_id) = match parent {
            GroupParent::Realm => (None, false, None),
            GroupParent::Organization(organization) => (None, false, Some(uuid(organization))),
            GroupParent::Group(group) => (Some(uuid(group)), true, None),
        };
        self.read(KIND, async |conn| {
            sqlx::query(select!(
                r#"AND g.parent_id IS NOT DISTINCT FROM $3
                   AND ($4 OR g.organization_id IS NOT DISTINCT FROM $5)
                   AND ($6::text IS NULL OR strpos(lower(g.name), lower($6)) > 0)
                   ORDER BY g.name COLLATE "C" LIMIT $7 OFFSET $8"#
            ))
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(parent_id)
            .bind(any_organization)
            .bind(organization_id)
            .bind(search)
            .bind(limit(page))
            .bind(offset(page))
            .fetch_all(conn)
            .await?
            .iter()
            .map(group)
            .collect()
        })
        .await
    }

    async fn search(
        &self,
        realm: RealmContext,
        search: &str,
        page: Page,
    ) -> StorageResult<Vec<Group>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!(
                r#"AND g.organization_id IS NULL AND strpos(lower(g.name), lower($3)) > 0
                   ORDER BY g.name COLLATE "C" LIMIT $4 OFFSET $5"#
            ))
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(search)
            .bind(limit(page))
            .bind(offset(page))
            .fetch_all(conn)
            .await?
            .iter()
            .map(group)
            .collect()
        })
        .await
    }

    async fn count(&self, realm: RealmContext, top_level_only: bool) -> StorageResult<u64> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            let row = sqlx::query(
                "SELECT count(*) FROM groups WHERE tenant_id = $1 AND realm_id = $2 AND organization_id IS NULL \
                 AND (NOT $3 OR parent_id IS NULL)",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(top_level_only)
            .fetch_one(conn)
            .await?;
            count(&row)
        })
        .await
    }

    async fn update(&self, group: Group) -> StorageResult<Group> {
        let scope = self.scope_of(&group)?;
        self.write(KIND, async move |conn| {
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM groups WHERE tenant_id = $1 AND realm_id = $2 AND id = $3)",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(group.id))
            .fetch_one(&mut *conn)
            .await?;
            ensure(exists, || StorageError::not_found(KIND, group.id))?;
            check_parent(conn, scope, &group).await?;
            check_move(conn, scope, &group).await?;
            store(
                conn,
                scope,
                &group,
                "UPDATE groups SET parent_id = $4, organization_id = $5, name = $6, description = $7, \
                 attributes = $8 WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
            )
            .await?;
            Ok(group)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: GroupId) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.remove(KIND, async |conn| {
            let result = sqlx::query(
                "DELETE FROM groups WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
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
