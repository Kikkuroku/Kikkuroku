use std::collections::BTreeMap;

use async_trait::async_trait;
use kc_model::{AliasMode, DomainName, EntityKind, Tenant, TenantDomains, TenantId, TenantName};
use kc_storage::{Access, Page, StorageError, StorageResult, TenantRepository};
use sea_query::{Condition, Expr, ExprTrait, Iden, Order, Query, SelectStatement};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use sqlx::postgres::PgRow;

use crate::error::OpResult;
use crate::rows::{affected, decode_error, id, instant, json, parsed, touched, uuid, value};
use crate::schema::{TenantDomains as Domains, Tenants as Table};
use crate::sql::{
    Fields, Paged, Run, at, byte_order, col, delete, insert, json as to_json, map_where, select,
    update,
};
use crate::tx::PgSystemTransaction;

const KIND: EntityKind = EntityKind::Tenant;

const COLUMNS: [Table; 6] = [
    Table::Id,
    Table::Name,
    Table::DisplayName,
    Table::Enabled,
    Table::Limits,
    Table::CreatedAt,
];

#[derive(Debug, Clone, Copy, Iden)]
enum Computed {
    Domains,
}

/// What a stored domain does for its tenant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum DomainRole {
    Canonical,
    Serve,
    Redirect,
}

impl From<AliasMode> for DomainRole {
    fn from(mode: AliasMode) -> Self {
        match mode {
            AliasMode::Serve => Self::Serve,
            AliasMode::Redirect => Self::Redirect,
        }
    }
}

fn domains(stored: BTreeMap<DomainName, DomainRole>) -> OpResult<TenantDomains> {
    let canonical = stored
        .iter()
        .find(|(_, role)| **role == DomainRole::Canonical)
        .map(|(domain, _)| domain.clone());
    let aliases = stored
        .into_iter()
        .filter_map(|(domain, role)| match role {
            DomainRole::Canonical => None,
            DomainRole::Serve => Some((domain, AliasMode::Serve)),
            DomainRole::Redirect => Some((domain, AliasMode::Redirect)),
        })
        .collect();
    TenantDomains::new(canonical, aliases).map_err(|error| decode_error(Computed::Domains, error))
}

fn tenant(row: &PgRow) -> OpResult<Tenant> {
    Ok(Tenant {
        id: id(row, Table::Id)?,
        name: parsed(row, Table::Name)?,
        display_name: value(row, Table::DisplayName)?,
        enabled: value(row, Table::Enabled)?,
        domains: domains(json(row, Computed::Domains)?)?,
        limits: json(row, Table::Limits)?,
        created_at: instant(row, Table::CreatedAt)?,
    })
}

fn fields(tenant: &Tenant) -> OpResult<Fields<Table>> {
    Ok(vec![
        (Table::Name, Expr::val(tenant.name.as_str())),
        (Table::DisplayName, Expr::val(tenant.display_name.clone())),
        (Table::Enabled, Expr::val(tenant.enabled)),
        (Table::Limits, Expr::val(to_json(&tenant.limits)?)),
    ])
}

fn with_id(id: TenantId) -> Condition {
    Condition::all().add(col(Table::Id).eq(uuid(id)))
}

/// Tenants with their domains.
fn query(condition: Condition) -> SelectStatement {
    let owned = Condition::all()
        .add(Expr::col((Domains::Table, Domains::TenantId)).equals((Table::Table, Table::Id)));
    select(&COLUMNS)
        .expr_as(
            map_where(
                Domains::Domain,
                Expr::col((Domains::Table, Domains::Role)),
                owned,
            ),
            Computed::Domains,
        )
        .cond_where(condition)
        .to_owned()
}

/// Replaces the domains of `tenant`.
async fn store_domains(conn: &mut PgConnection, tenant: &Tenant) -> OpResult<()> {
    delete::<Domains>(Condition::all().add(col(Domains::TenantId).eq(uuid(tenant.id))))
        .run(&mut *conn)
        .await?;
    let roles = tenant
        .domains
        .canonical()
        .map(|domain| (domain, DomainRole::Canonical))
        .into_iter()
        .chain(
            tenant
                .domains
                .aliases()
                .iter()
                .map(|(domain, mode)| (domain, DomainRole::from(*mode))),
        );
    for (domain, role) in roles {
        insert([
            (Domains::Domain, Expr::val(domain.as_str())),
            (Domains::TenantId, Expr::val(uuid(tenant.id))),
            (Domains::Role, Expr::val(to_json(&role)?)),
        ])?
        .run(&mut *conn)
        .await?;
    }
    Ok(())
}

impl PgSystemTransaction {
    async fn find(&self, condition: Condition) -> StorageResult<Option<Tenant>> {
        self.session
            .read(KIND, async |conn| {
                query(condition)
                    .fetch_optional(conn)
                    .await?
                    .as_ref()
                    .map(tenant)
                    .transpose()
            })
            .await
    }
}

#[async_trait]
impl TenantRepository for PgSystemTransaction {
    async fn create(&self, tenant: Tenant) -> StorageResult<Tenant> {
        self.session
            .write(KIND, Access::Write, async move |conn| {
                insert(
                    [
                        vec![
                            (Table::Id, Expr::val(uuid(tenant.id))),
                            (Table::CreatedAt, at(tenant.created_at)),
                        ],
                        fields(&tenant)?,
                    ]
                    .concat(),
                )?
                .run(&mut *conn)
                .await?;
                store_domains(conn, &tenant).await?;
                Ok(tenant)
            })
            .await
    }

    async fn get(&self, id: TenantId) -> StorageResult<Option<Tenant>> {
        self.find(with_id(id)).await
    }

    async fn get_by_name(&self, name: &TenantName) -> StorageResult<Option<Tenant>> {
        self.find(Condition::all().add(col(Table::Name).eq(name.as_str())))
            .await
    }

    async fn get_by_domain(&self, domain: &DomainName) -> StorageResult<Option<Tenant>> {
        let owner = Query::select()
            .column(Domains::TenantId)
            .from(Domains::Table)
            .cond_where(Condition::all().add(col(Domains::Domain).eq(domain.as_str())))
            .to_owned();
        self.find(Condition::all().add(col(Table::Id).in_subquery(owner)))
            .await
    }

    async fn list(&self, page: Page) -> StorageResult<Vec<Tenant>> {
        self.session
            .read(KIND, async |conn| {
                query(Condition::all())
                    .order_by_expr(byte_order(col(Table::Name)), Order::Asc)
                    .paged(page)
                    .fetch_all(conn)
                    .await?
                    .iter()
                    .map(tenant)
                    .collect()
            })
            .await
    }

    async fn update(&self, tenant: Tenant) -> StorageResult<Tenant> {
        self.session
            .write(KIND, Access::Write, async move |conn| {
                let result = update(fields(&tenant)?, with_id(tenant.id))
                    .run(&mut *conn)
                    .await?;
                touched(&result, || StorageError::not_found(KIND, tenant.id))?;
                store_domains(conn, &tenant).await?;
                Ok(tenant)
            })
            .await
    }

    async fn delete(&self, id: TenantId) -> StorageResult<bool> {
        self.session
            .write(KIND, Access::Delete, async |conn| {
                Ok(affected(&delete::<Table>(with_id(id)).run(conn).await?))
            })
            .await
    }
}
