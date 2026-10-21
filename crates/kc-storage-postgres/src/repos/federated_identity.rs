use async_trait::async_trait;
use kc_model::{Alias, EntityKind, FederatedIdentity, RealmContext, Secret, UserId};
use kc_storage::vocabulary::separator::COMPOSITE_ID;
use kc_storage::{FederatedIdentityRepository, StorageError, StorageResult};
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::error::OpResult;
use crate::rows::{id, parsed, touched, uuid};
use crate::tx::PgTenantTransaction;

const KIND: EntityKind = EntityKind::FederatedIdentity;

macro_rules! select {
    ($tail:literal) => {
        concat!(
            "SELECT tenant_id, realm_id, user_id, identity_provider, subject, username, token \
             FROM federated_identities WHERE tenant_id = $1 AND realm_id = $2 ",
            $tail
        )
    };
}

fn federated_identity(row: &PgRow) -> OpResult<FederatedIdentity> {
    Ok(FederatedIdentity {
        tenant_id: id(row, "tenant_id")?,
        realm_id: id(row, "realm_id")?,
        user_id: id(row, "user_id")?,
        identity_provider: parsed(row, "identity_provider")?,
        subject: row.try_get("subject")?,
        username: row.try_get("username")?,
        token: row.try_get::<Option<String>, _>("token")?.map(Secret::new),
    })
}

#[async_trait]
impl FederatedIdentityRepository for PgTenantTransaction {
    async fn create(&self, identity: FederatedIdentity) -> StorageResult<FederatedIdentity> {
        let scope = self.scope_of(&identity)?;
        self.write(KIND, async move |conn| {
            sqlx::query(
                "INSERT INTO federated_identities \
                 (tenant_id, realm_id, user_id, identity_provider, subject, username, token) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(identity.user_id))
            .bind(identity.identity_provider.as_str())
            .bind(identity.subject.as_str())
            .bind(identity.username.as_deref())
            .bind(identity.token.as_ref().map(Secret::expose))
            .execute(conn)
            .await?;
            Ok(identity)
        })
        .await
    }

    async fn get(
        &self,
        realm: RealmContext,
        user: UserId,
        provider: &Alias,
    ) -> StorageResult<Option<FederatedIdentity>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!("AND user_id = $3 AND identity_provider = $4"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(uuid(user))
                .bind(provider.as_str())
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(federated_identity)
                .transpose()
        })
        .await
    }

    async fn get_by_subject(
        &self,
        realm: RealmContext,
        provider: &Alias,
        subject: &str,
    ) -> StorageResult<Option<FederatedIdentity>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!("AND identity_provider = $3 AND subject = $4"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(provider.as_str())
                .bind(subject)
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(federated_identity)
                .transpose()
        })
        .await
    }

    async fn list_for_user(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<Vec<FederatedIdentity>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!(
                r#"AND user_id = $3 ORDER BY identity_provider COLLATE "C""#
            ))
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(user))
            .fetch_all(conn)
            .await?
            .iter()
            .map(federated_identity)
            .collect()
        })
        .await
    }

    async fn update(&self, identity: FederatedIdentity) -> StorageResult<FederatedIdentity> {
        let scope = self.scope_of(&identity)?;
        self.write(KIND, async move |conn| {
            let result = sqlx::query(
                "UPDATE federated_identities SET subject = $5, username = $6, token = $7 \
                 WHERE tenant_id = $1 AND realm_id = $2 AND user_id = $3 AND identity_provider = $4",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(identity.user_id))
            .bind(identity.identity_provider.as_str())
            .bind(identity.subject.as_str())
            .bind(identity.username.as_deref())
            .bind(identity.token.as_ref().map(Secret::expose))
            .execute(conn)
            .await?;
            touched(&result, || {
                StorageError::not_found(KIND, format!("{}{COMPOSITE_ID}{}", identity.user_id, identity.identity_provider))
            })?;
            Ok(identity)
        })
        .await
    }

    async fn delete(
        &self,
        realm: RealmContext,
        user: UserId,
        provider: &Alias,
    ) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.remove(KIND, async |conn| {
            let result = sqlx::query(
                "DELETE FROM federated_identities \
                 WHERE tenant_id = $1 AND realm_id = $2 AND user_id = $3 AND identity_provider = $4",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(user))
            .bind(provider.as_str())
            .execute(conn)
            .await?;
            Ok(result.rows_affected() > 0)
        })
        .await
    }
}
