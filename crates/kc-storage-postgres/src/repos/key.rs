use async_trait::async_trait;
use kc_model::{EntityKind, KeyAlgorithm, KeyMaterial, RealmContext, RealmKey, RealmKeyId};
use kc_storage::{KeyRepository, StorageError, StorageResult};
use sqlx::Row;
use sqlx::postgres::PgRow;
use sqlx::types::Json;

use crate::error::OpResult;
use crate::rows::{ensure, id, json, uuid};
use crate::tx::PgTenantTransaction;

const KIND: EntityKind = EntityKind::RealmKey;

macro_rules! select {
    ($tail:literal) => {
        concat!(
            "SELECT tenant_id, realm_id, id, kid, algorithm, status, priority, material, created_at \
             FROM realm_keys WHERE tenant_id = $1 AND realm_id = $2 ",
            $tail
        )
    };
}

fn key(row: &PgRow) -> OpResult<RealmKey> {
    Ok(RealmKey {
        id: id(row, "id")?,
        tenant_id: id(row, "tenant_id")?,
        realm_id: id(row, "realm_id")?,
        kid: row.try_get("kid")?,
        algorithm: json(row, "algorithm")?,
        status: json(row, "status")?,
        priority: row.try_get("priority")?,
        material: json(row, "material")?,
        created_at: row.try_get("created_at")?,
    })
}

#[async_trait]
impl KeyRepository for PgTenantTransaction {
    async fn create(&self, key: RealmKey) -> StorageResult<RealmKey> {
        let scope = self.scope_of(&key)?;
        self.write(KIND, async move |conn| {
            sqlx::query(
                "INSERT INTO realm_keys \
                 (tenant_id, realm_id, id, kid, algorithm, status, priority, material, created_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(key.id))
            .bind(key.kid.as_str())
            .bind(Json(key.algorithm))
            .bind(Json(key.status))
            .bind(key.priority)
            .bind(Json(&key.material))
            .bind(key.created_at)
            .execute(conn)
            .await?;
            Ok(key)
        })
        .await
    }

    async fn get(&self, realm: RealmContext, id: RealmKeyId) -> StorageResult<Option<RealmKey>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!("AND id = $3"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(uuid(id))
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(self::key)
                .transpose()
        })
        .await
    }

    async fn get_by_kid(&self, realm: RealmContext, kid: &str) -> StorageResult<Option<RealmKey>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!("AND kid = $3"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(kid)
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(key)
                .transpose()
        })
        .await
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<RealmKey>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!("ORDER BY priority DESC, created_at DESC, id"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .fetch_all(conn)
                .await?
                .iter()
                .map(key)
                .collect()
        })
        .await
    }

    async fn update(&self, key: RealmKey) -> StorageResult<RealmKey> {
        let scope = self.scope_of(&key)?;
        self.write(KIND, async move |conn| {
            let (kid, Json(algorithm), Json(material)): (
                String,
                Json<KeyAlgorithm>,
                Json<KeyMaterial>,
            ) = sqlx::query_as(
                "SELECT kid, algorithm, material FROM realm_keys \
                     WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(key.id))
            .fetch_optional(&mut *conn)
            .await?
            .ok_or_else(|| StorageError::not_found(KIND, key.id))?;
            ensure(
                kid == key.kid && algorithm == key.algorithm && material == key.material,
                || {
                    StorageError::constraint(
                        KIND,
                        "the kid, algorithm and material of a key cannot change",
                    )
                },
            )?;
            sqlx::query(
                "UPDATE realm_keys SET status = $4, priority = $5, created_at = $6 \
                 WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(key.id))
            .bind(Json(key.status))
            .bind(key.priority)
            .bind(key.created_at)
            .execute(&mut *conn)
            .await?;
            Ok(key)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: RealmKeyId) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.remove(KIND, async |conn| {
            let result = sqlx::query(
                "DELETE FROM realm_keys WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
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
