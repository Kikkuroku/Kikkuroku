use async_trait::async_trait;
use kc_model::{EntityKind, Tenant, TenantId, TenantName};
use kc_storage::{Page, StorageError, StorageResult, TenantRepository};
use sea_query::{Condition, Expr, ExprTrait, Order};
use sqlx::postgres::PgRow;

use crate::error::{OpResult, Operation};
use crate::rows::{affected, id, parsed, touched, uuid, value};
use crate::schema::Tenants as Table;
use crate::sql::{Fields, Paged, Run, byte_order, col, delete, insert, select, update};
use crate::tx::PgSystemTransaction;

const KIND: EntityKind = EntityKind::Tenant;

const COLUMNS: [Table; 5] = [
    Table::Id,
    Table::Name,
    Table::DisplayName,
    Table::Enabled,
    Table::CreatedAt,
];

fn tenant(row: &PgRow) -> OpResult<Tenant> {
    Ok(Tenant {
        id: id(row, Table::Id)?,
        name: parsed(row, Table::Name)?,
        display_name: value(row, Table::DisplayName)?,
        enabled: value(row, Table::Enabled)?,
        created_at: value(row, Table::CreatedAt)?,
    })
}

fn fields(tenant: &Tenant) -> Fields<Table> {
    vec![
        (Table::Name, Expr::val(tenant.name.as_str())),
        (Table::DisplayName, Expr::val(tenant.display_name.clone())),
        (Table::Enabled, Expr::val(tenant.enabled)),
    ]
}

fn with_id(id: TenantId) -> Condition {
    Condition::all().add(col(Table::Id).eq(uuid(id)))
}

impl PgSystemTransaction {
    async fn find(&self, condition: Condition) -> StorageResult<Option<Tenant>> {
        self.session
            .read(KIND, async |conn| {
                select(&COLUMNS)
                    .cond_where(condition)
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
            .write(KIND, Operation::Write, async move |conn| {
                insert(
                    [
                        vec![
                            (Table::Id, Expr::val(uuid(tenant.id))),
                            (Table::CreatedAt, Expr::val(tenant.created_at)),
                        ],
                        fields(&tenant),
                    ]
                    .concat(),
                )?
                .run(conn)
                .await?;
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

    async fn list(&self, page: Page) -> StorageResult<Vec<Tenant>> {
        self.session
            .read(KIND, async |conn| {
                select(&COLUMNS)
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
            .write(KIND, Operation::Write, async move |conn| {
                let result = update(fields(&tenant), with_id(tenant.id))
                    .run(conn)
                    .await?;
                touched(&result, || StorageError::not_found(KIND, tenant.id))?;
                Ok(tenant)
            })
            .await
    }

    async fn delete(&self, id: TenantId) -> StorageResult<bool> {
        self.session
            .write(KIND, Operation::Delete, async |conn| {
                Ok(affected(&delete::<Table>(with_id(id)).run(conn).await?))
            })
            .await
    }
}
