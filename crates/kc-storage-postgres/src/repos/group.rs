use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_model::{EntityKind, Group, GroupId, RealmContext, RoleId};
use kc_storage::{GroupParent, GroupRepository, GuardKey, Page, StorageError, StorageResult};
use sea_query::{Condition, Expr, ExprTrait, Iden, Order, SelectStatement};
use sqlx::PgConnection;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use super::tree::{ancestors, closes_cycle};
use crate::error::OpResult;
use crate::rows::{ensure, id, json, optional_id, parsed, uuid, value};
use crate::schema::{GroupRoleMappings, Groups};
use crate::sql::{
    Fields, Paged, Run, by_id, byte_order, col, contains_ignoring_case, count, differs_optional,
    has_rows, id_rows, insert, json as to_json, matching, replace_relation, scope_fields, scoped,
    select, set_of, update,
};
use crate::tx::{PgTenantTransaction, Scope};
use crate::vocabulary::message;

const KIND: EntityKind = EntityKind::Group;

const COLUMNS: [Groups; 8] = [
    Groups::TenantId,
    Groups::RealmId,
    Groups::Id,
    Groups::ParentId,
    Groups::OrganizationId,
    Groups::Name,
    Groups::Description,
    Groups::Attributes,
];

#[derive(Debug, Clone, Copy, Iden)]
enum Computed {
    RoleMappings,
}

fn group(row: &PgRow) -> OpResult<Group> {
    Ok(Group {
        id: id(row, Groups::Id)?,
        tenant_id: id(row, Groups::TenantId)?,
        realm_id: id(row, Groups::RealmId)?,
        parent_id: optional_id(row, Groups::ParentId)?,
        organization_id: optional_id(row, Groups::OrganizationId)?,
        name: parsed(row, Groups::Name)?,
        description: value(row, Groups::Description)?,
        attributes: json(row, Groups::Attributes)?,
        role_mappings: json(row, Computed::RoleMappings)?,
    })
}

fn fields(group: &Group) -> OpResult<Fields<Groups>> {
    Ok(vec![
        (Groups::ParentId, Expr::val(group.parent_id.map(uuid))),
        (
            Groups::OrganizationId,
            Expr::val(group.organization_id.map(uuid)),
        ),
        (Groups::Name, Expr::val(group.name.as_str())),
        (Groups::Description, Expr::val(group.description.clone())),
        (Groups::Attributes, Expr::val(to_json(&group.attributes)?)),
    ])
}

fn query(condition: Condition) -> SelectStatement {
    select(&COLUMNS)
        .expr_as(
            set_of::<GroupRoleMappings, Groups>(
                GroupRoleMappings::RoleId,
                GroupRoleMappings::GroupId,
            ),
            Computed::RoleMappings,
        )
        .cond_where(condition)
        .to_owned()
}

fn by_name() -> Expr {
    byte_order(col(Groups::Name))
}

fn placement(parent: GroupParent) -> Condition {
    match parent {
        GroupParent::Realm => Condition::all()
            .add(col(Groups::ParentId).is_null())
            .add(col(Groups::OrganizationId).is_null()),
        GroupParent::Organization(organization) => Condition::all()
            .add(col(Groups::ParentId).is_null())
            .add(col(Groups::OrganizationId).eq(uuid(organization))),
        GroupParent::Group(group) => Condition::all().add(col(Groups::ParentId).eq(uuid(group))),
    }
}

async fn check_parent(conn: &mut PgConnection, scope: Scope, group: &Group) -> OpResult<()> {
    let Some(parent) = group.parent_id else {
        return Ok(());
    };
    let stored = select(&[Groups::OrganizationId])
        .cond_where(by_id::<Groups>(scope, uuid(parent)))
        .to_owned()
        .fetch_optional(conn)
        .await?
        .ok_or_else(|| StorageError::invalid_reference(KIND, KIND, parent))?;
    ensure(
        value::<Option<Uuid>>(&stored, Groups::OrganizationId)? == group.organization_id.map(uuid),
        || StorageError::constraint(KIND, message::SUBGROUP_ORGANIZATION),
    )
}

async fn check_move(conn: &mut PgConnection, scope: Scope, group: &Group) -> OpResult<()> {
    let creates_cycle = closes_cycle::<Groups>(
        &mut *conn,
        scope,
        GuardKey::GroupTree(group.realm_id),
        group.parent_id.map(uuid),
        uuid(group.id),
    )
    .await?;
    ensure(!creates_cycle, || {
        StorageError::constraint(KIND, message::GROUP_CYCLE)
    })?;
    let foreign_children = has_rows::<Groups>(
        conn,
        scoped::<Groups>(scope)
            .add(col(Groups::ParentId).eq(uuid(group.id)))
            .add(differs_optional(
                col(Groups::OrganizationId),
                group.organization_id.map(uuid),
            )),
    )
    .await?;
    ensure(!foreign_children, || {
        StorageError::constraint(KIND, message::GROUP_ORGANIZATION_CHANGE)
    })
}

async fn replace_role_mappings(
    conn: &mut PgConnection,
    scope: Scope,
    group: &Group,
) -> OpResult<()> {
    replace_relation(
        conn,
        scope,
        &[(GroupRoleMappings::GroupId, uuid(group.id))],
        &[GroupRoleMappings::RoleId],
        id_rows(&group.role_mappings),
    )
    .await
}

#[async_trait]
impl GroupRepository for PgTenantTransaction {
    async fn create(&self, group: Group) -> StorageResult<Group> {
        let scope = self.scope_of(&group)?;
        self.write(KIND, async move |conn| {
            check_parent(&mut *conn, scope, &group).await?;
            insert(
                [
                    scope_fields::<Groups>(scope),
                    vec![(Groups::Id, Expr::val(uuid(group.id)))],
                    fields(&group)?,
                ]
                .concat(),
            )?
            .run(&mut *conn)
            .await?;
            replace_role_mappings(conn, scope, &group).await?;
            Ok(group)
        })
        .await
    }

    async fn get(&self, realm: RealmContext, id: GroupId) -> StorageResult<Option<Group>> {
        let scope = self.scope(realm, KIND)?;
        self.find_one(KIND, query(by_id::<Groups>(scope, uuid(id))), group)
            .await
    }

    async fn ancestors(&self, realm: RealmContext, start: GroupId) -> StorageResult<Vec<GroupId>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            let rows = ancestors::<Groups>(scope, uuid(start))
                .fetch_all(conn)
                .await?;
            rows.iter().map(|row| id(row, Groups::Id)).collect()
        })
        .await
    }

    async fn get_many(
        &self,
        realm: RealmContext,
        ids: &BTreeSet<GroupId>,
    ) -> StorageResult<Vec<Group>> {
        let scope = self.scope(realm, KIND)?;
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let condition =
            scoped::<Groups>(scope).add(col(Groups::Id).is_in(ids.iter().copied().map(uuid)));
        self.find_all(
            KIND,
            query(condition)
                .order_by_expr(by_name(), Order::Asc)
                .to_owned(),
            group,
        )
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
        let condition = scoped::<Groups>(scope)
            .add(placement(parent))
            .add_option(search.map(|needle| contains_ignoring_case(col(Groups::Name), needle)));
        self.find_all(
            KIND,
            query(condition)
                .order_by_expr(by_name(), Order::Asc)
                .paged(page)
                .to_owned(),
            group,
        )
        .await
    }

    async fn search(
        &self,
        realm: RealmContext,
        search: &str,
        page: Page,
    ) -> StorageResult<Vec<Group>> {
        let scope = self.scope(realm, KIND)?;
        let condition = scoped::<Groups>(scope)
            .add(col(Groups::OrganizationId).is_null())
            .add(contains_ignoring_case(col(Groups::Name), search));
        self.find_all(
            KIND,
            query(condition)
                .order_by_expr(by_name(), Order::Asc)
                .paged(page)
                .to_owned(),
            group,
        )
        .await
    }

    async fn groups_with_role(
        &self,
        realm: RealmContext,
        role: RoleId,
        page: Page,
    ) -> StorageResult<Vec<Group>> {
        let scope = self.scope(realm, KIND)?;
        let holders = select(&[GroupRoleMappings::GroupId])
            .cond_where(matching(scope, [(GroupRoleMappings::RoleId, uuid(role))]))
            .to_owned();
        let condition = scoped::<Groups>(scope).add(col(Groups::Id).in_subquery(holders));
        self.find_all(
            KIND,
            query(condition)
                .order_by_expr(by_name(), Order::Asc)
                .paged(page)
                .to_owned(),
            group,
        )
        .await
    }

    async fn count(&self, realm: RealmContext, top_level_only: bool) -> StorageResult<u64> {
        let scope = self.scope(realm, KIND)?;
        let condition = scoped::<Groups>(scope)
            .add(col(Groups::OrganizationId).is_null())
            .add_option(top_level_only.then(|| col(Groups::ParentId).is_null()));
        self.count_rows(KIND, count::<Groups>(condition)).await
    }

    async fn update(&self, group: Group) -> StorageResult<Group> {
        let scope = self.scope_of(&group)?;
        self.write(KIND, async move |conn| {
            let target = by_id::<Groups>(scope, uuid(group.id));
            ensure(
                has_rows::<Groups>(&mut *conn, target.clone()).await?,
                || StorageError::not_found(KIND, group.id),
            )?;
            check_parent(&mut *conn, scope, &group).await?;
            check_move(&mut *conn, scope, &group).await?;
            update(fields(&group)?, target).run(&mut *conn).await?;
            replace_role_mappings(conn, scope, &group).await?;
            Ok(group)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: GroupId) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.delete_rows::<Groups>(KIND, by_id::<Groups>(scope, uuid(id)))
            .await
    }
}
