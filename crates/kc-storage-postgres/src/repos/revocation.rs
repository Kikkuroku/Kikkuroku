use async_trait::async_trait;
use kc_model::{EntityKind, RealmContext, RevokedToken, Timestamp};
use kc_storage::{RevokedTokenRepository, StorageResult};

use crate::tx::PgTenantTransaction;

const KIND: EntityKind = EntityKind::RevokedToken;

#[async_trait]
impl RevokedTokenRepository for PgTenantTransaction {
    async fn revoke(&self, token: RevokedToken) -> StorageResult<()> {
        let scope = self.scope_of(&token)?;
        self.write(KIND, async move |conn| {
            sqlx::query(
                "INSERT INTO revoked_tokens (tenant_id, realm_id, token_id, expires_at) VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (tenant_id, realm_id, token_id) \
                 DO UPDATE SET expires_at = GREATEST(revoked_tokens.expires_at, EXCLUDED.expires_at)",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(token.token_id.as_str())
            .bind(token.expires_at)
            .execute(conn)
            .await?;
            Ok(())
        })
        .await
    }

    async fn is_revoked(
        &self,
        realm: RealmContext,
        token_id: &str,
        now: Timestamp,
    ) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            let revoked: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM revoked_tokens \
                                WHERE tenant_id = $1 AND realm_id = $2 AND token_id = $3 AND expires_at > $4)",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(token_id)
            .bind(now)
            .fetch_one(conn)
            .await?;
            Ok(revoked)
        })
        .await
    }

    async fn purge(&self, now: Timestamp) -> StorageResult<u64> {
        self.remove(KIND, async |conn| {
            let result =
                sqlx::query("DELETE FROM revoked_tokens WHERE tenant_id = $1 AND expires_at <= $2")
                    .bind(self.tenant_uuid())
                    .bind(now)
                    .execute(conn)
                    .await?;
            Ok(result.rows_affected())
        })
        .await
    }
}
