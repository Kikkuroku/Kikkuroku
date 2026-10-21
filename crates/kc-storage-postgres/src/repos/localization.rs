use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_model::{EntityKind, Locale, LocalizedTexts, RealmContext};
use kc_storage::{LocalizationRepository, StorageResult};
use sea_query::{Condition, Expr, ExprTrait, OnConflict};
use sqlx::postgres::PgRow;

use crate::error::OpResult;
use crate::rows::{id, json, parsed};
use crate::schema::LocalizedTexts as Table;
use crate::sql::{Run, col, insert, json as to_json, scope_fields, scoped, select};
use crate::tx::{PgTenantTransaction, Scope};

const KIND: EntityKind = EntityKind::LocalizedTexts;

const COLUMNS: [Table; 4] = [Table::TenantId, Table::RealmId, Table::Locale, Table::Texts];

fn localized_texts(row: &PgRow) -> OpResult<LocalizedTexts> {
    Ok(LocalizedTexts {
        tenant_id: id(row, Table::TenantId)?,
        realm_id: id(row, Table::RealmId)?,
        locale: parsed(row, Table::Locale)?,
        texts: json(row, Table::Texts)?,
    })
}

fn of_locale(scope: Scope, locale: &Locale) -> Condition {
    scoped::<Table>(scope).add(col(Table::Locale).eq(locale.as_str()))
}

#[async_trait]
impl LocalizationRepository for PgTenantTransaction {
    async fn get(
        &self,
        realm: RealmContext,
        locale: &Locale,
    ) -> StorageResult<Option<LocalizedTexts>> {
        let scope = self.scope(realm, KIND)?;
        self.find_one(
            KIND,
            select(&COLUMNS)
                .cond_where(of_locale(scope, locale))
                .to_owned(),
            localized_texts,
        )
        .await
    }

    async fn locales(&self, realm: RealmContext) -> StorageResult<BTreeSet<Locale>> {
        let scope = self.scope(realm, KIND)?;
        let locales = self
            .find_all(
                KIND,
                select(&[Table::Locale])
                    .cond_where(scoped::<Table>(scope))
                    .to_owned(),
                |row| parsed(row, Table::Locale),
            )
            .await?;
        Ok(locales.into_iter().collect())
    }

    async fn put(&self, texts: LocalizedTexts) -> StorageResult<LocalizedTexts> {
        let scope = self.scope_of(&texts)?;
        self.write(KIND, async move |conn| {
            insert(
                [
                    scope_fields::<Table>(scope),
                    vec![
                        (Table::Locale, Expr::val(texts.locale.as_str())),
                        (Table::Texts, Expr::val(to_json(&texts.texts)?)),
                    ],
                ]
                .concat(),
            )?
            .on_conflict(
                OnConflict::columns([Table::TenantId, Table::RealmId, Table::Locale])
                    .update_column(Table::Texts)
                    .to_owned(),
            )
            .run(conn)
            .await?;
            Ok(texts)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, locale: &Locale) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.delete_rows::<Table>(KIND, of_locale(scope, locale))
            .await
    }
}
