use async_trait::async_trait;
use kc_model::{EntityKind, RealmContext, RevokedToken, Timestamp};
use kc_storage::{RevokedTokenRepository, StorageResult};
use sea_query::{Expr, ExprTrait, Func, OnConflict, Query};

use crate::rows::result;
use crate::schema::{Excluded, RevokedTokens as Table};
use crate::sql::{Run, at, col, delete_batch, exists, insert, scope_fields, scoped, tenant_wide};
use crate::tx::PgTenantTransaction;

const KIND: EntityKind = EntityKind::RevokedToken;

#[async_trait]
impl RevokedTokenRepository for PgTenantTransaction {
    async fn revoke(&self, token: RevokedToken) -> StorageResult<()> {
        let scope = self.scope_of(&token)?;
        self.write(KIND, async move |conn| {
            insert(
                [
                    scope_fields::<Table>(scope),
                    vec![
                        (Table::TokenId, Expr::val(token.token_id.as_str())),
                        (Table::ExpiresAt, at(token.expires_at)),
                    ],
                ]
                .concat(),
            )?
            .on_conflict(
                OnConflict::columns([Table::TenantId, Table::RealmId, Table::TokenId])
                    .value(
                        Table::ExpiresAt,
                        Func::greatest([
                            col(Table::ExpiresAt),
                            Expr::col((Excluded::Table, Table::ExpiresAt)),
                        ]),
                    )
                    .to_owned(),
            )
            .run(conn)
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
            let live = Query::select()
                .column((Table::Table, Table::TokenId))
                .from(Table::Table)
                .cond_where(
                    scoped::<Table>(scope)
                        .add(col(Table::TokenId).eq(token_id))
                        .add(col(Table::ExpiresAt).gt(at(now))),
                )
                .to_owned();
            result(&exists(live).fetch_one(conn).await?)
        })
        .await
    }

    async fn purge(&self, now: Timestamp, limit: u64) -> StorageResult<u64> {
        self.remove(KIND, async |conn| {
            Ok(delete_batch::<Table>(
                tenant_wide::<Table>(self.tenant_uuid()).add(col(Table::ExpiresAt).lte(at(now))),
                limit,
            )
            .run(conn)
            .await?
            .rows_affected())
        })
        .await
    }
}
