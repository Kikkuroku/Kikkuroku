use async_trait::async_trait;
use kc_model::{ClientId, EntityKind, RealmContext, UserConsent, UserId};
use kc_storage::vocabulary::separator::COMPOSITE_ID;
use kc_storage::{StorageError, StorageResult, UserConsentRepository};
use sqlx::postgres::PgRow;
use sqlx::types::Json;
use sqlx::{PgConnection, Row};

use crate::error::OpResult;
use crate::rows::{id, json, touched, uuid};
use crate::tx::{PgTenantTransaction, Scope};

const KIND: EntityKind = EntityKind::UserConsent;

macro_rules! select {
    ($tail:literal) => {
        concat!(
            "SELECT c.tenant_id, c.realm_id, c.user_id, c.client_id, c.granted_at, c.updated_at, \
                    COALESCE((SELECT jsonb_agg(s.scope_id) FROM user_consent_scopes s \
                              WHERE s.tenant_id = c.tenant_id AND s.realm_id = c.realm_id \
                                AND s.user_id = c.user_id AND s.client_id = c.client_id), '[]') AS scopes \
             FROM user_consents c WHERE c.tenant_id = $1 AND c.realm_id = $2 AND c.user_id = $3 ",
            $tail
        )
    };
}

fn consent(row: &PgRow) -> OpResult<UserConsent> {
    Ok(UserConsent {
        tenant_id: id(row, "tenant_id")?,
        realm_id: id(row, "realm_id")?,
        user_id: id(row, "user_id")?,
        client_id: id(row, "client_id")?,
        scopes: json(row, "scopes")?,
        granted_at: row.try_get("granted_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

async fn replace_scopes(
    conn: &mut PgConnection,
    scope: Scope,
    consent: &UserConsent,
) -> OpResult<()> {
    sqlx::query(
        "DELETE FROM user_consent_scopes WHERE tenant_id = $1 AND realm_id = $2 AND user_id = $3 AND client_id = $4",
    )
    .bind(scope.tenant)
    .bind(scope.realm)
    .bind(uuid(consent.user_id))
    .bind(uuid(consent.client_id))
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO user_consent_scopes (tenant_id, realm_id, user_id, client_id, scope_id) \
         SELECT $1, $2, $3, $4, value::uuid FROM jsonb_array_elements_text($5)",
    )
    .bind(scope.tenant)
    .bind(scope.realm)
    .bind(uuid(consent.user_id))
    .bind(uuid(consent.client_id))
    .bind(Json(&consent.scopes))
    .execute(&mut *conn)
    .await?;
    Ok(())
}

#[async_trait]
impl UserConsentRepository for PgTenantTransaction {
    async fn create(&self, consent: UserConsent) -> StorageResult<UserConsent> {
        let scope = self.scope_of(&consent)?;
        self.write(KIND, async move |conn| {
            sqlx::query(
                "INSERT INTO user_consents (tenant_id, realm_id, user_id, client_id, granted_at, updated_at) \
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(consent.user_id))
            .bind(uuid(consent.client_id))
            .bind(consent.granted_at)
            .bind(consent.updated_at)
            .execute(&mut *conn)
            .await?;
            replace_scopes(conn, scope, &consent).await?;
            Ok(consent)
        })
        .await
    }

    async fn get(
        &self,
        realm: RealmContext,
        user: UserId,
        client: ClientId,
    ) -> StorageResult<Option<UserConsent>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!("AND c.client_id = $4"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(uuid(user))
                .bind(uuid(client))
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(consent)
                .transpose()
        })
        .await
    }

    async fn list_for_user(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<Vec<UserConsent>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!("ORDER BY c.client_id"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(uuid(user))
                .fetch_all(conn)
                .await?
                .iter()
                .map(consent)
                .collect()
        })
        .await
    }

    async fn update(&self, consent: UserConsent) -> StorageResult<UserConsent> {
        let scope = self.scope_of(&consent)?;
        self.write(KIND, async move |conn| {
            let result = sqlx::query(
                "UPDATE user_consents SET granted_at = $5, updated_at = $6 \
                 WHERE tenant_id = $1 AND realm_id = $2 AND user_id = $3 AND client_id = $4",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(consent.user_id))
            .bind(uuid(consent.client_id))
            .bind(consent.granted_at)
            .bind(consent.updated_at)
            .execute(&mut *conn)
            .await?;
            touched(&result, || {
                StorageError::not_found(
                    KIND,
                    format!("{}{COMPOSITE_ID}{}", consent.user_id, consent.client_id),
                )
            })?;
            replace_scopes(conn, scope, &consent).await?;
            Ok(consent)
        })
        .await
    }

    async fn delete(
        &self,
        realm: RealmContext,
        user: UserId,
        client: ClientId,
    ) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.remove(KIND, async |conn| {
            let result = sqlx::query(
                "DELETE FROM user_consents WHERE tenant_id = $1 AND realm_id = $2 AND user_id = $3 AND client_id = $4",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(user))
            .bind(uuid(client))
            .execute(conn)
            .await?;
            Ok(result.rows_affected() > 0)
        })
        .await
    }
}
