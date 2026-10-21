use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_model::{EntityKind, Locale, LocalizedTexts, RealmContext};
use kc_storage::{LocalizationRepository, StorageResult};
use sqlx::postgres::PgRow;
use sqlx::types::Json;

use crate::error::OpResult;
use crate::rows::{id, json, parsed};
use crate::tx::PgTenantTransaction;

const KIND: EntityKind = EntityKind::LocalizedTexts;

fn localized_texts(row: &PgRow) -> OpResult<LocalizedTexts> {
    Ok(LocalizedTexts {
        tenant_id: id(row, "tenant_id")?,
        realm_id: id(row, "realm_id")?,
        locale: parsed(row, "locale")?,
        texts: json(row, "texts")?,
    })
}

#[async_trait]
impl LocalizationRepository for PgTenantTransaction {
    async fn get(
        &self,
        realm: RealmContext,
        locale: &Locale,
    ) -> StorageResult<Option<LocalizedTexts>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(
                "SELECT tenant_id, realm_id, locale, texts FROM localized_texts \
                 WHERE tenant_id = $1 AND realm_id = $2 AND locale = $3",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(locale.as_str())
            .fetch_optional(conn)
            .await?
            .as_ref()
            .map(localized_texts)
            .transpose()
        })
        .await
    }

    async fn locales(&self, realm: RealmContext) -> StorageResult<BTreeSet<Locale>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query("SELECT locale FROM localized_texts WHERE tenant_id = $1 AND realm_id = $2")
                .bind(scope.tenant)
                .bind(scope.realm)
                .fetch_all(conn)
                .await?
                .iter()
                .map(|row| parsed(row, "locale"))
                .collect()
        })
        .await
    }

    async fn put(&self, texts: LocalizedTexts) -> StorageResult<LocalizedTexts> {
        let scope = self.scope_of(&texts)?;
        self.write(KIND, async move |conn| {
            sqlx::query(
                "INSERT INTO localized_texts (tenant_id, realm_id, locale, texts) VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (tenant_id, realm_id, locale) DO UPDATE SET texts = EXCLUDED.texts",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(texts.locale.as_str())
            .bind(Json(&texts.texts))
            .execute(conn)
            .await?;
            Ok(texts)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, locale: &Locale) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.remove(KIND, async |conn| {
            let result =
                sqlx::query("DELETE FROM localized_texts WHERE tenant_id = $1 AND realm_id = $2 AND locale = $3")
                    .bind(scope.tenant)
                    .bind(scope.realm)
                    .bind(locale.as_str())
                    .execute(conn)
                    .await?;
            Ok(result.rows_affected() > 0)
        })
        .await
    }
}
