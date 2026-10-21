use std::collections::BTreeMap;

use async_trait::async_trait;
use kc_model::{Credential, CredentialId, EntityKind, RealmContext, UserId};
use kc_storage::{CredentialRepository, StorageError, StorageResult};
use sqlx::Row;
use sqlx::postgres::PgRow;
use sqlx::types::Json;
use uuid::Uuid;

use crate::error::{Failure, OpResult};
use crate::rows::{ensure, id, json, touched, uuid};
use crate::tx::PgTenantTransaction;

const KIND: EntityKind = EntityKind::Credential;

macro_rules! select {
    ($tail:literal) => {
        concat!(
            "SELECT tenant_id, realm_id, id, user_id, label, data, created_at, version FROM credentials \
             WHERE tenant_id = $1 AND realm_id = $2 ",
            $tail
        )
    };
}

fn version(value: u64) -> OpResult<i64> {
    i64::try_from(value).map_err(|error| Failure::Sql(sqlx::Error::Encode(Box::new(error))))
}

fn credential(row: &PgRow) -> OpResult<Credential> {
    Ok(Credential {
        id: id(row, "id")?,
        tenant_id: id(row, "tenant_id")?,
        realm_id: id(row, "realm_id")?,
        user_id: id(row, "user_id")?,
        label: row.try_get("label")?,
        data: json(row, "data")?,
        created_at: row.try_get("created_at")?,
        version: u64::try_from(row.try_get::<i64, _>("version")?)
            .map_err(|error| Failure::Sql(sqlx::Error::Decode(Box::new(error))))?,
    })
}

#[async_trait]
impl CredentialRepository for PgTenantTransaction {
    async fn create(&self, credential: Credential) -> StorageResult<Credential> {
        let scope = self.scope_of(&credential)?;
        self.write(KIND, async move |conn| {
            sqlx::query(
                "INSERT INTO credentials (tenant_id, realm_id, id, user_id, label, data, created_at, version) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(credential.id))
            .bind(uuid(credential.user_id))
            .bind(credential.label.as_deref())
            .bind(Json(&credential.data))
            .bind(credential.created_at)
            .bind(version(credential.version)?)
            .execute(conn)
            .await?;
            Ok(credential)
        })
        .await
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: CredentialId,
    ) -> StorageResult<Option<Credential>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!("AND id = $3"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(uuid(id))
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(credential)
                .transpose()
        })
        .await
    }

    async fn list_for_user(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<Vec<Credential>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            let credentials = sqlx::query(select!("AND user_id = $3"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(uuid(user))
                .fetch_all(conn)
                .await?
                .iter()
                .map(credential)
                .collect::<OpResult<Vec<_>>>()?;
            Ok(credentials
                .into_iter()
                .map(|credential| {
                    (
                        (credential.kind(), credential.created_at, credential.id),
                        credential,
                    )
                })
                .collect::<BTreeMap<_, _>>()
                .into_values()
                .collect())
        })
        .await
    }

    async fn update(&self, credential: Credential) -> StorageResult<Credential> {
        let scope = self.scope_of(&credential)?;
        self.write(KIND, async move |conn| {
            let (stored_user, stored_version): (Uuid, i64) = sqlx::query_as(
                "SELECT user_id, version FROM credentials WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(credential.id))
            .fetch_optional(&mut *conn)
            .await?
            .ok_or_else(|| StorageError::not_found(KIND, credential.id))?;
            ensure(stored_user == uuid(credential.user_id), || {
                StorageError::constraint(KIND, "a credential cannot move to another user")
            })?;
            let expected = version(credential.version)?;
            let stale = || StorageError::stale_version(KIND, credential.id);
            ensure(stored_version == expected, stale)?;
            let result = sqlx::query(
                "UPDATE credentials SET label = $5, data = $6, version = version + 1 \
                 WHERE tenant_id = $1 AND realm_id = $2 AND id = $3 AND version = $4",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(credential.id))
            .bind(expected)
            .bind(credential.label.as_deref())
            .bind(Json(&credential.data))
            .execute(&mut *conn)
            .await?;
            touched(&result, stale)?;
            Ok(Credential { version: credential.version + 1, ..credential })
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: CredentialId) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.remove(KIND, async |conn| {
            let result = sqlx::query(
                "DELETE FROM credentials WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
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
