use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_model::{ClientId, EntityKind, RealmContext, Role, RoleContainer, RoleId, RoleName};
use kc_storage::{Page, RoleRepository, StorageError, StorageResult};
use sea_query::{Condition, Expr, ExprTrait, Iden, Order, SelectStatement};
use sqlx::PgConnection;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use crate::error::OpResult;
use crate::rows::{ensure, id, ids, json, optional_id, parsed, touched, uuid, value};
use crate::schema::{RoleComposites, RoleSupervisions, Roles};
use crate::sql::{
    Fields, Paged, Run, by_id, byte_order, col, contains_ignoring_case, equals_optional, id_rows,
    insert, json as to_json, replace_relation, scope_fields, scoped, select, set_of, update,
};
use crate::tx::{PgTenantTransaction, Scope};
use crate::vocabulary::message;

const KIND: EntityKind = EntityKind::Role;

const COLUMNS: [Roles; 7] = [
    Roles::TenantId,
    Roles::RealmId,
    Roles::Id,
    Roles::ClientId,
    Roles::Name,
    Roles::Description,
    Roles::Attributes,
];

#[derive(Debug, Clone, Copy, Iden)]
enum Computed {
    Composites,
    Supervises,
}

fn container_client(container: RoleContainer) -> Option<Uuid> {
    match container {
        RoleContainer::Realm => None,
        RoleContainer::Client(client) => Some(uuid(client)),
    }
}

fn in_container(container: RoleContainer) -> Expr {
    equals_optional(col(Roles::ClientId), container_client(container))
}

fn role(row: &PgRow) -> OpResult<Role> {
    Ok(Role {
        id: id(row, Roles::Id)?,
        tenant_id: id(row, Roles::TenantId)?,
        realm_id: id(row, Roles::RealmId)?,
        container: optional_id::<ClientId>(row, Roles::ClientId)?
            .map_or(RoleContainer::Realm, RoleContainer::Client),
        name: parsed(row, Roles::Name)?,
        description: value(row, Roles::Description)?,
        composites: json(row, Computed::Composites)?,
        supervises: json(row, Computed::Supervises)?,
        attributes: json(row, Roles::Attributes)?,
    })
}

fn fields(role: &Role) -> OpResult<Fields<Roles>> {
    Ok(vec![
        (Roles::ClientId, Expr::val(container_client(role.container))),
        (Roles::Name, Expr::val(role.name.as_str())),
        (Roles::Description, Expr::val(role.description.clone())),
        (Roles::Attributes, Expr::val(to_json(&role.attributes)?)),
    ])
}

fn query(condition: Condition) -> SelectStatement {
    select(&COLUMNS)
        .expr_as(
            set_of::<RoleComposites, Roles>(RoleComposites::CompositeId, RoleComposites::RoleId),
            Computed::Composites,
        )
        .expr_as(
            set_of::<RoleSupervisions, Roles>(
                RoleSupervisions::SupervisedId,
                RoleSupervisions::RoleId,
            ),
            Computed::Supervises,
        )
        .cond_where(condition)
        .to_owned()
}

fn by_name() -> Expr {
    byte_order(col(Roles::Name))
}

async fn replace_relations(conn: &mut PgConnection, scope: Scope, role: &Role) -> OpResult<()> {
    replace_relation(
        conn,
        scope,
        &[(RoleComposites::RoleId, uuid(role.id))],
        &[RoleComposites::CompositeId],
        id_rows(&role.composites),
    )
    .await?;
    replace_relation(
        conn,
        scope,
        &[(RoleSupervisions::RoleId, uuid(role.id))],
        &[RoleSupervisions::SupervisedId],
        id_rows(&role.supervises),
    )
    .await
}

#[async_trait]
impl RoleRepository for PgTenantTransaction {
    async fn create(&self, role: Role) -> StorageResult<Role> {
        let scope = self.scope_of(&role)?;
        self.write(KIND, async move |conn| {
            insert(
                [
                    scope_fields::<Roles>(scope),
                    vec![(Roles::Id, Expr::val(uuid(role.id)))],
                    fields(&role)?,
                ]
                .concat(),
            )?
            .run(&mut *conn)
            .await?;
            replace_relations(conn, scope, &role).await?;
            Ok(role)
        })
        .await
    }

    async fn get(&self, realm: RealmContext, id: RoleId) -> StorageResult<Option<Role>> {
        let scope = self.scope(realm, KIND)?;
        self.find_one(KIND, query(by_id::<Roles>(scope, uuid(id))), role)
            .await
    }

    async fn get_many(
        &self,
        realm: RealmContext,
        ids: &BTreeSet<RoleId>,
    ) -> StorageResult<Vec<Role>> {
        let scope = self.scope(realm, KIND)?;
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let condition =
            scoped::<Roles>(scope).add(col(Roles::Id).is_in(ids.iter().copied().map(uuid)));
        self.find_all(
            KIND,
            query(condition)
                .order_by_expr(by_name(), Order::Asc)
                .to_owned(),
            role,
        )
        .await
    }

    async fn containing(
        &self,
        realm: RealmContext,
        roles: &BTreeSet<RoleId>,
    ) -> StorageResult<BTreeSet<RoleId>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            let rows =
                select(&[RoleComposites::RoleId])
                    .distinct()
                    .cond_where(scoped::<RoleComposites>(scope).add(
                        col(RoleComposites::CompositeId).is_in(roles.iter().copied().map(uuid)),
                    ))
                    .to_owned()
                    .fetch_all(conn)
                    .await?;
            ids(&rows, RoleComposites::RoleId)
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
        let condition = scoped::<Roles>(scope)
            .add(in_container(container))
            .add(col(Roles::Name).eq(name.as_str()));
        self.find_one(KIND, query(condition), role).await
    }

    async fn list(
        &self,
        realm: RealmContext,
        container: RoleContainer,
        search: Option<&str>,
        page: Page,
    ) -> StorageResult<Vec<Role>> {
        let scope = self.scope(realm, KIND)?;
        let condition = scoped::<Roles>(scope)
            .add(in_container(container))
            .add_option(search.map(|needle| {
                Condition::any()
                    .add(contains_ignoring_case(col(Roles::Name), needle))
                    .add(contains_ignoring_case(col(Roles::Description), needle))
            }));
        self.find_all(
            KIND,
            query(condition)
                .order_by_expr(by_name(), Order::Asc)
                .paged(page)
                .to_owned(),
            role,
        )
        .await
    }

    async fn update(&self, role: Role) -> StorageResult<Role> {
        let scope = self.scope_of(&role)?;
        self.write(KIND, async move |conn| {
            let target = by_id::<Roles>(scope, uuid(role.id));
            let stored = select(&[Roles::ClientId])
                .cond_where(target.clone())
                .to_owned()
                .fetch_optional(&mut *conn)
                .await?
                .ok_or_else(|| StorageError::not_found(KIND, role.id))?;
            ensure(
                value::<Option<Uuid>>(&stored, Roles::ClientId)?
                    == container_client(role.container),
                || StorageError::constraint(KIND, message::ROLE_CONTAINER_IMMUTABLE),
            )?;
            let result = update(fields(&role)?, target).run(&mut *conn).await?;
            touched(&result, || StorageError::not_found(KIND, role.id))?;
            replace_relations(conn, scope, &role).await?;
            Ok(role)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: RoleId) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.delete_rows::<Roles>(KIND, by_id::<Roles>(scope, uuid(id)))
            .await
    }
}
