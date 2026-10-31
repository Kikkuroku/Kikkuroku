use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_model::authz::{
    AdminPermission, DecisionStrategy, Effect, Grant, Logic, Policy, PolicyOwner, PolicyRule,
};
use kc_model::{AdminPermissionId, EntityKind, PolicyId, RealmContext};
use kc_storage::{AdminPermissionRepository, PolicyRepository, StorageError, StorageResult};
use sea_query::{Expr, Order};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use sqlx::postgres::PgRow;

use super::server_policy;
use crate::error::OpResult;
use crate::rows::{id, json, parsed, touched, uuid};
use crate::schema::{AdminPermissionPolicies, AdminPermissions, Policies, PolicyMembers};
use crate::sql::{
    Fields, Run, by_id, byte_order, col, id_rows, insert, json as to_json, replace_relation,
    scope_fields, scoped, select, update,
};
use crate::tx::{PgTenantTransaction, Scope};

const POLICY: EntityKind = EntityKind::Policy;
const PERMISSION: EntityKind = EntityKind::AdminPermission;

const POLICY_COLUMNS: [Policies; 5] = [
    Policies::TenantId,
    Policies::RealmId,
    Policies::Id,
    Policies::Name,
    Policies::Data,
];

const PERMISSION_COLUMNS: [AdminPermissions; 5] = [
    AdminPermissions::TenantId,
    AdminPermissions::RealmId,
    AdminPermissions::Id,
    AdminPermissions::Name,
    AdminPermissions::Data,
];

/// What a policy row keeps as JSON.
#[derive(Serialize, Deserialize)]
pub(super) struct PolicyData {
    pub(super) description: Option<String>,
    pub(super) logic: Logic,
    pub(super) rule: PolicyRule,
}

impl PolicyData {
    pub(super) fn of(policy: &Policy) -> Self {
        Self {
            description: policy.description.clone(),
            logic: policy.logic,
            rule: policy.rule.clone(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct PermissionData {
    description: Option<String>,
    grant: Grant,
    effect: Effect,
    policies: BTreeSet<PolicyId>,
    strategy: DecisionStrategy,
}

fn policy(row: &PgRow) -> OpResult<Policy> {
    let data: PolicyData = json(row, Policies::Data)?;
    Ok(Policy {
        id: id(row, Policies::Id)?,
        tenant_id: id(row, Policies::TenantId)?,
        realm_id: id(row, Policies::RealmId)?,
        owner: PolicyOwner::Realm,
        name: parsed(row, Policies::Name)?,
        description: data.description,
        logic: data.logic,
        rule: data.rule,
    })
}

fn permission(row: &PgRow) -> OpResult<AdminPermission> {
    let data: PermissionData = json(row, AdminPermissions::Data)?;
    Ok(AdminPermission {
        id: id(row, AdminPermissions::Id)?,
        tenant_id: id(row, AdminPermissions::TenantId)?,
        realm_id: id(row, AdminPermissions::RealmId)?,
        name: parsed(row, AdminPermissions::Name)?,
        description: data.description,
        grant: data.grant,
        effect: data.effect,
        policies: data.policies,
        strategy: data.strategy,
    })
}

fn policy_fields(policy: &Policy) -> OpResult<Fields<Policies>> {
    Ok(vec![
        (Policies::Name, Expr::val(policy.name.as_str())),
        (Policies::Data, Expr::val(to_json(&PolicyData::of(policy))?)),
    ])
}

fn permission_fields(permission: &AdminPermission) -> OpResult<Fields<AdminPermissions>> {
    let data = PermissionData {
        description: permission.description.clone(),
        grant: permission.grant.clone(),
        effect: permission.effect,
        policies: permission.policies.clone(),
        strategy: permission.strategy,
    };
    Ok(vec![
        (AdminPermissions::Name, Expr::val(permission.name.as_str())),
        (AdminPermissions::Data, Expr::val(to_json(&data)?)),
    ])
}

/// The policies an aggregate combines, as rows of `policy_members`.
async fn replace_members(conn: &mut PgConnection, scope: Scope, policy: &Policy) -> OpResult<()> {
    let members = match &policy.rule {
        PolicyRule::Aggregate { policies, .. } => id_rows(policies),
        _ => Vec::new(),
    };
    replace_relation(
        conn,
        scope,
        &[(PolicyMembers::AggregateId, uuid(policy.id))],
        &[PolicyMembers::MemberId],
        members,
    )
    .await
}

async fn replace_policies(
    conn: &mut PgConnection,
    scope: Scope,
    permission: &AdminPermission,
) -> OpResult<()> {
    replace_relation(
        conn,
        scope,
        &[(AdminPermissionPolicies::PermissionId, uuid(permission.id))],
        &[AdminPermissionPolicies::PolicyId],
        id_rows(&permission.policies),
    )
    .await
}

/// The policies the realm owns.
mod realm_policy {
    use super::{
        POLICY, POLICY_COLUMNS, PgTenantTransaction, Policies, Policy, PolicyId, Run, Scope,
        StorageError, StorageResult, by_id, byte_order, col, insert, policy, policy_fields,
        replace_members, scope_fields, scoped, select, touched, update, uuid,
    };
    use sea_query::{Expr, Order};

    pub(super) async fn create(
        tx: &PgTenantTransaction,
        scope: Scope,
        policy: Policy,
    ) -> StorageResult<Policy> {
        tx.write(POLICY, async move |conn| {
            insert(
                [
                    scope_fields::<Policies>(scope),
                    vec![(Policies::Id, Expr::val(uuid(policy.id)))],
                    policy_fields(&policy)?,
                ]
                .concat(),
            )?
            .run(&mut *conn)
            .await?;
            replace_members(conn, scope, &policy).await?;
            Ok(policy)
        })
        .await
    }

    pub(super) async fn get(
        tx: &PgTenantTransaction,
        scope: Scope,
        id: PolicyId,
    ) -> StorageResult<Option<Policy>> {
        tx.find_one(
            POLICY,
            select(&POLICY_COLUMNS)
                .cond_where(by_id::<Policies>(scope, uuid(id)))
                .to_owned(),
            policy,
        )
        .await
    }

    pub(super) async fn list(tx: &PgTenantTransaction, scope: Scope) -> StorageResult<Vec<Policy>> {
        tx.find_all(
            POLICY,
            select(&POLICY_COLUMNS)
                .cond_where(scoped::<Policies>(scope))
                .order_by_expr(byte_order(col(Policies::Name)), Order::Asc)
                .to_owned(),
            policy,
        )
        .await
    }

    pub(super) async fn update_policy(
        tx: &PgTenantTransaction,
        scope: Scope,
        policy: Policy,
    ) -> StorageResult<Policy> {
        tx.write(POLICY, async move |conn| {
            let result = update(
                policy_fields(&policy)?,
                by_id::<Policies>(scope, uuid(policy.id)),
            )
            .run(&mut *conn)
            .await?;
            touched(&result, || StorageError::not_found(POLICY, policy.id))?;
            replace_members(conn, scope, &policy).await?;
            Ok(policy)
        })
        .await
    }

    pub(super) async fn delete(
        tx: &PgTenantTransaction,
        scope: Scope,
        id: PolicyId,
    ) -> StorageResult<bool> {
        tx.delete_rows::<Policies>(POLICY, by_id::<Policies>(scope, uuid(id)))
            .await
    }
}

#[async_trait]
impl PolicyRepository for PgTenantTransaction {
    async fn create(&self, policy: Policy) -> StorageResult<Policy> {
        let scope = self.scope_of(&policy)?;
        match policy.owner {
            PolicyOwner::Realm => realm_policy::create(self, scope, policy).await,
            PolicyOwner::ResourceServer(server) => {
                server_policy::create(self, scope, server, policy).await
            }
        }
    }

    async fn get(
        &self,
        realm: RealmContext,
        owner: PolicyOwner,
        id: PolicyId,
    ) -> StorageResult<Option<Policy>> {
        let scope = self.scope(realm, POLICY)?;
        match owner {
            PolicyOwner::Realm => realm_policy::get(self, scope, id).await,
            PolicyOwner::ResourceServer(server) => {
                server_policy::get(self, scope, server, id).await
            }
        }
    }

    async fn list(&self, realm: RealmContext, owner: PolicyOwner) -> StorageResult<Vec<Policy>> {
        let scope = self.scope(realm, POLICY)?;
        match owner {
            PolicyOwner::Realm => realm_policy::list(self, scope).await,
            PolicyOwner::ResourceServer(server) => server_policy::list(self, scope, server).await,
        }
    }

    async fn update(&self, policy: Policy) -> StorageResult<Policy> {
        let scope = self.scope_of(&policy)?;
        match policy.owner {
            PolicyOwner::Realm => realm_policy::update_policy(self, scope, policy).await,
            PolicyOwner::ResourceServer(server) => {
                server_policy::update_policy(self, scope, server, policy).await
            }
        }
    }

    async fn delete(
        &self,
        realm: RealmContext,
        owner: PolicyOwner,
        id: PolicyId,
    ) -> StorageResult<bool> {
        let scope = self.scope(realm, POLICY)?;
        match owner {
            PolicyOwner::Realm => realm_policy::delete(self, scope, id).await,
            PolicyOwner::ResourceServer(server) => {
                server_policy::delete(self, scope, server, id).await
            }
        }
    }
}

#[async_trait]
impl AdminPermissionRepository for PgTenantTransaction {
    async fn create(&self, permission: AdminPermission) -> StorageResult<AdminPermission> {
        let scope = self.scope_of(&permission)?;
        self.write(PERMISSION, async move |conn| {
            insert(
                [
                    scope_fields::<AdminPermissions>(scope),
                    vec![(AdminPermissions::Id, Expr::val(uuid(permission.id)))],
                    permission_fields(&permission)?,
                ]
                .concat(),
            )?
            .run(&mut *conn)
            .await?;
            replace_policies(conn, scope, &permission).await?;
            Ok(permission)
        })
        .await
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: AdminPermissionId,
    ) -> StorageResult<Option<AdminPermission>> {
        let scope = self.scope(realm, PERMISSION)?;
        self.find_one(
            PERMISSION,
            select(&PERMISSION_COLUMNS)
                .cond_where(by_id::<AdminPermissions>(scope, uuid(id)))
                .to_owned(),
            permission,
        )
        .await
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<AdminPermission>> {
        let scope = self.scope(realm, PERMISSION)?;
        self.find_all(
            PERMISSION,
            select(&PERMISSION_COLUMNS)
                .cond_where(scoped::<AdminPermissions>(scope))
                .order_by_expr(byte_order(col(AdminPermissions::Name)), Order::Asc)
                .to_owned(),
            permission,
        )
        .await
    }

    async fn update(&self, permission: AdminPermission) -> StorageResult<AdminPermission> {
        let scope = self.scope_of(&permission)?;
        self.write(PERMISSION, async move |conn| {
            let result = update(
                permission_fields(&permission)?,
                by_id::<AdminPermissions>(scope, uuid(permission.id)),
            )
            .run(&mut *conn)
            .await?;
            touched(&result, || {
                StorageError::not_found(PERMISSION, permission.id)
            })?;
            replace_policies(conn, scope, &permission).await?;
            Ok(permission)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: AdminPermissionId) -> StorageResult<bool> {
        let scope = self.scope(realm, PERMISSION)?;
        self.delete_rows::<AdminPermissions>(PERMISSION, by_id::<AdminPermissions>(scope, uuid(id)))
            .await
    }
}
