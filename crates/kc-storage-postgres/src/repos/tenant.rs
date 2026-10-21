use async_trait::async_trait;
use kc_model::{EntityKind, Tenant, TenantId, TenantName};
use kc_storage::{Page, StorageError, StorageResult, TenantRepository};
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::error::{OpResult, Operation};
use crate::rows::{id, limit, offset, parsed, touched, uuid};
use crate::tx::PgSystemTransaction;

const KIND: EntityKind = EntityKind::Tenant;
macro_rules! select {
    ($tail:literal) => {
        concat!(
            "SELECT id, name, display_name, enabled, created_at FROM tenants ",
            $tail
        )
    };
}

fn tenant(row: &PgRow) -> OpResult<Tenant> {
    Ok(Tenant {
        id: id(row, "id")?,
        name: parsed(row, "name")?,
        display_name: row.try_get("display_name")?,
        enabled: row.try_get("enabled")?,
        created_at: row.try_get("created_at")?,
    })
}

#[async_trait]
impl TenantRepository for PgSystemTransaction {
    async fn create(&self, tenant: Tenant) -> StorageResult<Tenant> {
        self.session
            .write(KIND, Operation::Write, async move |conn| {
                sqlx::query(
                    "INSERT INTO tenants (id, name, display_name, enabled, created_at) VALUES ($1, $2, $3, $4, $5)",
                )
                .bind(uuid(tenant.id))
                .bind(tenant.name.as_str())
                .bind(tenant.display_name.as_deref())
                .bind(tenant.enabled)
                .bind(tenant.created_at)
                .execute(conn)
                .await?;
                Ok(tenant)
            })
            .await
    }

    async fn get(&self, id: TenantId) -> StorageResult<Option<Tenant>> {
        self.session
            .read(KIND, async |conn| {
                sqlx::query(select!("WHERE id = $1"))
                    .bind(uuid(id))
                    .fetch_optional(conn)
                    .await?
                    .as_ref()
                    .map(tenant)
                    .transpose()
            })
            .await
    }

    async fn get_by_name(&self, name: &TenantName) -> StorageResult<Option<Tenant>> {
        self.session
            .read(KIND, async |conn| {
                sqlx::query(select!("WHERE name = $1"))
                    .bind(name.as_str())
                    .fetch_optional(conn)
                    .await?
                    .as_ref()
                    .map(tenant)
                    .transpose()
            })
            .await
    }

    async fn list(&self, page: Page) -> StorageResult<Vec<Tenant>> {
        self.session
            .read(KIND, async |conn| {
                sqlx::query(select!(r#"ORDER BY name COLLATE "C" LIMIT $1 OFFSET $2"#))
                    .bind(limit(page))
                    .bind(offset(page))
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
                let result = sqlx::query(
                    "UPDATE tenants SET name = $2, display_name = $3, enabled = $4 WHERE id = $1",
                )
                .bind(uuid(tenant.id))
                .bind(tenant.name.as_str())
                .bind(tenant.display_name.as_deref())
                .bind(tenant.enabled)
                .execute(conn)
                .await?;
                touched(&result, || StorageError::not_found(KIND, tenant.id))?;
                Ok(tenant)
            })
            .await
    }

    async fn delete(&self, id: TenantId) -> StorageResult<bool> {
        self.session
            .write(KIND, Operation::Delete, async |conn| {
                let result = sqlx::query("DELETE FROM tenants WHERE id = $1")
                    .bind(uuid(id))
                    .execute(conn)
                    .await?;
                Ok(result.rows_affected() > 0)
            })
            .await
    }
}
