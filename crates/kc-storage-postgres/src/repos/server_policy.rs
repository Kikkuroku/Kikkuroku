//! The policies resource servers own, kept apart from the realm's.

use kc_model::authz::{Policy, PolicyOwner, PolicyRule};
use kc_model::{ClientId, EntityKind, PolicyId};
use kc_storage::{StorageError, StorageResult};
use sea_query::{Expr, Order};
use sqlx::PgConnection;
use sqlx::postgres::PgRow;

use super::authz::PolicyData;
use super::resource_server::{of_server, on_server, owned_fields};
use crate::error::OpResult;
use crate::rows::{id, json, parsed, touched, uuid};
use crate::schema::{ServerPolicies, ServerPolicyMembers};
use crate::sql::{
    Fields, Run, byte_order, col, id_rows, insert, json as to_json, replace_relation, select,
    update,
};
use crate::tx::{PgTenantTransaction, Scope};

const POLICY: EntityKind = EntityKind::Policy;

const COLUMNS: [ServerPolicies; 6] = [
    ServerPolicies::TenantId,
    ServerPolicies::RealmId,
    ServerPolicies::ServerId,
    ServerPolicies::Id,
    ServerPolicies::Name,
    ServerPolicies::Data,
];

fn policy(row: &PgRow) -> OpResult<Policy> {
    let data: PolicyData = json(row, ServerPolicies::Data)?;
    Ok(Policy {
        id: id(row, ServerPolicies::Id)?,
        tenant_id: id(row, ServerPolicies::TenantId)?,
        realm_id: id(row, ServerPolicies::RealmId)?,
        owner: PolicyOwner::ResourceServer(id(row, ServerPolicies::ServerId)?),
        name: parsed(row, ServerPolicies::Name)?,
        description: data.description,
        logic: data.logic,
        rule: data.rule,
    })
}

fn values(policy: &Policy) -> OpResult<Fields<ServerPolicies>> {
    Ok(vec![
        (ServerPolicies::Name, Expr::val(policy.name.as_str())),
        (
            ServerPolicies::Data,
            Expr::val(to_json(&PolicyData::of(policy))?),
        ),
    ])
}

/// The policies an aggregate combines, as rows of `server_policy_members`.
async fn replace_members(
    conn: &mut PgConnection,
    scope: Scope,
    server: ClientId,
    policy: &Policy,
) -> OpResult<()> {
    let members = match &policy.rule {
        PolicyRule::Aggregate { policies, .. } => id_rows(policies),
        _ => Vec::new(),
    };
    replace_relation(
        conn,
        scope,
        &[
            (ServerPolicyMembers::ServerId, uuid(server)),
            (ServerPolicyMembers::AggregateId, uuid(policy.id)),
        ],
        &[ServerPolicyMembers::MemberId],
        members,
    )
    .await
}

pub(super) async fn create(
    tx: &PgTenantTransaction,
    scope: Scope,
    server: ClientId,
    policy: Policy,
) -> StorageResult<Policy> {
    tx.write(POLICY, async move |conn| {
        insert(
            [
                owned_fields::<ServerPolicies>(scope, server, uuid(policy.id)),
                values(&policy)?,
            ]
            .concat(),
        )?
        .run(&mut *conn)
        .await?;
        replace_members(conn, scope, server, &policy).await?;
        Ok(policy)
    })
    .await
}

pub(super) async fn get(
    tx: &PgTenantTransaction,
    scope: Scope,
    server: ClientId,
    id: PolicyId,
) -> StorageResult<Option<Policy>> {
    tx.find_one(
        POLICY,
        select(&COLUMNS)
            .cond_where(on_server::<ServerPolicies>(scope, server, uuid(id)))
            .to_owned(),
        policy,
    )
    .await
}

pub(super) async fn list(
    tx: &PgTenantTransaction,
    scope: Scope,
    server: ClientId,
) -> StorageResult<Vec<Policy>> {
    tx.find_all(
        POLICY,
        select(&COLUMNS)
            .cond_where(of_server::<ServerPolicies>(scope, server))
            .order_by_expr(byte_order(col(ServerPolicies::Name)), Order::Asc)
            .to_owned(),
        policy,
    )
    .await
}

pub(super) async fn update_policy(
    tx: &PgTenantTransaction,
    scope: Scope,
    server: ClientId,
    policy: Policy,
) -> StorageResult<Policy> {
    tx.write(POLICY, async move |conn| {
        let result = update(
            values(&policy)?,
            on_server::<ServerPolicies>(scope, server, uuid(policy.id)),
        )
        .run(&mut *conn)
        .await?;
        touched(&result, || StorageError::not_found(POLICY, policy.id))?;
        replace_members(conn, scope, server, &policy).await?;
        Ok(policy)
    })
    .await
}

pub(super) async fn delete(
    tx: &PgTenantTransaction,
    scope: Scope,
    server: ClientId,
    id: PolicyId,
) -> StorageResult<bool> {
    tx.delete_rows::<ServerPolicies>(POLICY, on_server::<ServerPolicies>(scope, server, uuid(id)))
        .await
}
