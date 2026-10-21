use std::num::NonZeroU32;

use async_trait::async_trait;
use kc_model::{ClientInitialAccess, ClientInitialAccessId, EntityKind, RealmContext, Timestamp};
use kc_storage::{ClientInitialAccessRepository, StorageError, StorageResult};
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::error::{Failure, OpResult};
use crate::rows::{id, touched, uuid};
use crate::tx::PgTenantTransaction;

const KIND: EntityKind = EntityKind::ClientInitialAccess;

macro_rules! select {
    ($tail:literal) => {
        concat!(
            "SELECT tenant_id, realm_id, id, created_at, expires_at, count, remaining \
             FROM client_initial_access WHERE tenant_id = $1 AND realm_id = $2 ",
            $tail
        )
    };
}

fn counter(row: &PgRow, column: &str) -> OpResult<u32> {
    u32::try_from(row.try_get::<i64, _>(column)?).map_err(|error| {
        Failure::Sql(sqlx::Error::ColumnDecode {
            index: column.to_owned(),
            source: Box::new(error),
        })
    })
}

fn access(row: &PgRow) -> OpResult<ClientInitialAccess> {
    Ok(ClientInitialAccess {
        id: id(row, "id")?,
        tenant_id: id(row, "tenant_id")?,
        realm_id: id(row, "realm_id")?,
        created_at: row.try_get("created_at")?,
        expires_at: row.try_get("expires_at")?,
        count: NonZeroU32::new(counter(row, "count")?).ok_or_else(|| {
            Failure::Sql(sqlx::Error::ColumnDecode {
                index: "count".into(),
                source: "count must be positive".into(),
            })
        })?,
        remaining: counter(row, "remaining")?,
    })
}

#[async_trait]
impl ClientInitialAccessRepository for PgTenantTransaction {
    async fn create(&self, access: ClientInitialAccess) -> StorageResult<ClientInitialAccess> {
        let scope = self.scope_of(&access)?;
        self.write(KIND, async move |conn| {
            sqlx::query(
                "INSERT INTO client_initial_access \
                 (tenant_id, realm_id, id, created_at, expires_at, count, remaining) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(access.id))
            .bind(access.created_at)
            .bind(access.expires_at)
            .bind(i64::from(access.count.get()))
            .bind(i64::from(access.remaining))
            .execute(conn)
            .await?;
            Ok(access)
        })
        .await
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: ClientInitialAccessId,
    ) -> StorageResult<Option<ClientInitialAccess>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!("AND id = $3"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(uuid(id))
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(self::access)
                .transpose()
        })
        .await
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<ClientInitialAccess>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!("ORDER BY created_at, id"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .fetch_all(conn)
                .await?
                .iter()
                .map(access)
                .collect()
        })
        .await
    }

    async fn update(&self, access: ClientInitialAccess) -> StorageResult<ClientInitialAccess> {
        let scope = self.scope_of(&access)?;
        self.write(KIND, async move |conn| {
            let result = sqlx::query(
                "UPDATE client_initial_access SET created_at = $4, expires_at = $5, count = $6, remaining = $7 \
                 WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(access.id))
            .bind(access.created_at)
            .bind(access.expires_at)
            .bind(i64::from(access.count.get()))
            .bind(i64::from(access.remaining))
            .execute(conn)
            .await?;
            touched(&result, || StorageError::not_found(KIND, access.id))?;
            Ok(access)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: ClientInitialAccessId) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.remove(KIND, async |conn| {
            let result = sqlx::query(
                "DELETE FROM client_initial_access WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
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

    async fn purge(&self, now: Timestamp) -> StorageResult<u64> {
        self.remove(KIND, async |conn| {
            let result = sqlx::query(
                "DELETE FROM client_initial_access \
                 WHERE tenant_id = $1 AND (expires_at <= $2 OR remaining = 0)",
            )
            .bind(self.tenant_uuid())
            .bind(now)
            .execute(conn)
            .await?;
            Ok(result.rows_affected())
        })
        .await
    }
}
