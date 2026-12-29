use async_trait::async_trait;
use kc_model::{EntityKind, RealmContext, SingleUseEntry, Timestamp};
use kc_storage::{SingleUseRepository, StorageResult};
use sea_query::{Condition, Expr, ExprTrait, LockBehavior, LockType, OnConflict, Query};
use sqlx::postgres::PgRow;

use crate::error::OpResult;
use crate::rows::{affected, id, instant, json, value};
use crate::schema::SingleUseEntries as Entries;
use crate::sql::{
    Run, at, col, delete, delete_batch, insert, json as to_json, scope_fields, scoped, select,
    tenant_wide,
};
use crate::tx::{PgTenantTransaction, Scope};

const ENTRY: EntityKind = EntityKind::SingleUseEntry;

const ENTRY_COLUMNS: [Entries; 5] = [
    Entries::TenantId,
    Entries::RealmId,
    Entries::Key,
    Entries::Value,
    Entries::ExpiresAt,
];

fn entry(row: &PgRow) -> OpResult<SingleUseEntry> {
    Ok(SingleUseEntry {
        tenant_id: id(row, Entries::TenantId)?,
        realm_id: id(row, Entries::RealmId)?,
        key: value(row, Entries::Key)?,
        value: json(row, Entries::Value)?,
        expires_at: instant(row, Entries::ExpiresAt)?,
    })
}

fn live_entry(scope: Scope, key: &str, now: Timestamp) -> Condition {
    scoped::<Entries>(scope)
        .add(col(Entries::Key).eq(key))
        .add(col(Entries::ExpiresAt).gt(at(now)))
}

#[async_trait]
impl SingleUseRepository for PgTenantTransaction {
    async fn put_if_absent(&self, entry: SingleUseEntry, now: Timestamp) -> StorageResult<bool> {
        let scope = self.scope_of(&entry)?;
        self.write(ENTRY, async move |conn| {
            let result = insert(
                [
                    scope_fields::<Entries>(scope),
                    vec![
                        (Entries::Key, Expr::val(entry.key.as_str())),
                        (Entries::Value, Expr::val(to_json(&entry.value)?)),
                        (Entries::ExpiresAt, at(entry.expires_at)),
                    ],
                ]
                .concat(),
            )?
            .on_conflict(
                OnConflict::columns([Entries::TenantId, Entries::RealmId, Entries::Key])
                    .update_columns([Entries::Value, Entries::ExpiresAt])
                    .action_and_where(col(Entries::ExpiresAt).lte(at(now)))
                    .to_owned(),
            )
            .run(conn)
            .await?;
            Ok(affected(&result))
        })
        .await
    }

    /// Locks with `NOWAIT`: a concurrent consumer gets a retryable `Conflict` instead of
    /// waiting, and after its retry finds the entry gone (or still there if the other rolled
    /// back).
    async fn take(
        &self,
        realm: RealmContext,
        key: &str,
        now: Timestamp,
    ) -> StorageResult<Option<SingleUseEntry>> {
        let scope = self.scope(realm, ENTRY)?;
        self.write(ENTRY, async |conn| {
            let locked = select(&[Entries::Key])
                .cond_where(live_entry(scope, key, now))
                .lock_with_behavior(LockType::Update, LockBehavior::Nowait)
                .to_owned();
            delete::<Entries>(scoped::<Entries>(scope).add(col(Entries::Key).in_subquery(locked)))
                .returning(Query::returning().columns(ENTRY_COLUMNS))
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(entry)
                .transpose()
        })
        .await
    }

    async fn get(
        &self,
        realm: RealmContext,
        key: &str,
        now: Timestamp,
    ) -> StorageResult<Option<SingleUseEntry>> {
        let scope = self.scope(realm, ENTRY)?;
        self.find_one(
            ENTRY,
            select(&ENTRY_COLUMNS)
                .cond_where(live_entry(scope, key, now))
                .to_owned(),
            entry,
        )
        .await
    }

    async fn purge(&self, now: Timestamp, limit: u64) -> StorageResult<u64> {
        self.remove(ENTRY, async |conn| {
            Ok(delete_batch::<Entries>(
                tenant_wide::<Entries>(self.tenant_uuid())
                    .add(col(Entries::ExpiresAt).lte(at(now))),
                limit,
            )
            .run(conn)
            .await?
            .rows_affected())
        })
        .await
    }
}
