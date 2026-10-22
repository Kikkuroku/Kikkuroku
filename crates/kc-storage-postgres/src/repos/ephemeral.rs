use std::net::IpAddr;

use async_trait::async_trait;
use kc_model::{EntityKind, LoginFailures, RealmContext, SingleUseEntry, Timestamp, UserId};
use kc_storage::{LoginFailureRepository, SingleUseRepository, StorageResult};
use sea_query::{Condition, Expr, ExprTrait, LockBehavior, LockType, OnConflict, Query};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgRow;

use crate::error::OpResult;
use crate::rows::{affected, id, json, uuid, value};
use crate::schema::{LoginFailures as Failures, SingleUseEntries as Entries};
use crate::sql::{
    Run, col, delete, insert, json as to_json, matching, scope_fields, scoped, select, tenant_wide,
};
use crate::tx::{PgTenantTransaction, Scope};

const ENTRY: EntityKind = EntityKind::SingleUseEntry;
const FAILURES: EntityKind = EntityKind::LoginFailures;

const ENTRY_COLUMNS: [Entries; 5] = [
    Entries::TenantId,
    Entries::RealmId,
    Entries::Key,
    Entries::Value,
    Entries::ExpiresAt,
];

const FAILURE_COLUMNS: [Failures; 4] = [
    Failures::TenantId,
    Failures::RealmId,
    Failures::UserId,
    Failures::State,
];

#[derive(Serialize, Deserialize)]
struct FailureState {
    failures: u32,
    second_factor_failures: u32,
    temporary_lockouts: u32,
    last_failure: Option<Timestamp>,
    last_ip: Option<IpAddr>,
    locked_until: Option<Timestamp>,
}

impl From<&LoginFailures> for FailureState {
    fn from(failures: &LoginFailures) -> Self {
        Self {
            failures: failures.failures,
            second_factor_failures: failures.second_factor_failures,
            temporary_lockouts: failures.temporary_lockouts,
            last_failure: failures.last_failure,
            last_ip: failures.last_ip,
            locked_until: failures.locked_until,
        }
    }
}

fn entry(row: &PgRow) -> OpResult<SingleUseEntry> {
    Ok(SingleUseEntry {
        tenant_id: id(row, Entries::TenantId)?,
        realm_id: id(row, Entries::RealmId)?,
        key: value(row, Entries::Key)?,
        value: json(row, Entries::Value)?,
        expires_at: value(row, Entries::ExpiresAt)?,
    })
}

fn live_entry(scope: Scope, key: &str, now: Timestamp) -> Condition {
    scoped::<Entries>(scope)
        .add(col(Entries::Key).eq(key))
        .add(col(Entries::ExpiresAt).gt(now))
}

fn login_failures(row: &PgRow) -> OpResult<LoginFailures> {
    let state: FailureState = json(row, Failures::State)?;
    Ok(LoginFailures {
        tenant_id: id(row, Failures::TenantId)?,
        realm_id: id(row, Failures::RealmId)?,
        user_id: id(row, Failures::UserId)?,
        failures: state.failures,
        second_factor_failures: state.second_factor_failures,
        temporary_lockouts: state.temporary_lockouts,
        last_failure: state.last_failure,
        last_ip: state.last_ip,
        locked_until: state.locked_until,
    })
}

fn failures_of(scope: Scope, user: UserId) -> Condition {
    matching(scope, [(Failures::UserId, uuid(user))])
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
                        (Entries::ExpiresAt, Expr::val(entry.expires_at)),
                    ],
                ]
                .concat(),
            )?
            .on_conflict(
                OnConflict::columns([Entries::TenantId, Entries::RealmId, Entries::Key])
                    .update_columns([Entries::Value, Entries::ExpiresAt])
                    .action_and_where(col(Entries::ExpiresAt).lte(now))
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

    async fn purge(&self, now: Timestamp) -> StorageResult<u64> {
        self.remove(ENTRY, async |conn| {
            Ok(delete::<Entries>(
                tenant_wide::<Entries>(self.tenant_uuid()).add(col(Entries::ExpiresAt).lte(now)),
            )
            .run(conn)
            .await?
            .rows_affected())
        })
        .await
    }
}

#[async_trait]
impl LoginFailureRepository for PgTenantTransaction {
    async fn get(&self, realm: RealmContext, user: UserId) -> StorageResult<Option<LoginFailures>> {
        let scope = self.scope(realm, FAILURES)?;
        self.find_one(
            FAILURES,
            select(&FAILURE_COLUMNS)
                .cond_where(failures_of(scope, user))
                .to_owned(),
            login_failures,
        )
        .await
    }

    async fn put(&self, failures: LoginFailures) -> StorageResult<LoginFailures> {
        let scope = self.scope_of(&failures)?;
        self.write(FAILURES, async move |conn| {
            insert(
                [
                    scope_fields::<Failures>(scope),
                    vec![
                        (Failures::UserId, Expr::val(uuid(failures.user_id))),
                        (
                            Failures::State,
                            Expr::val(to_json(&FailureState::from(&failures))?),
                        ),
                    ],
                ]
                .concat(),
            )?
            .on_conflict(
                OnConflict::columns([Failures::TenantId, Failures::RealmId, Failures::UserId])
                    .update_column(Failures::State)
                    .to_owned(),
            )
            .run(conn)
            .await?;
            Ok(failures)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, user: UserId) -> StorageResult<bool> {
        let scope = self.scope(realm, FAILURES)?;
        self.delete_rows::<Failures>(FAILURES, failures_of(scope, user))
            .await
    }

    async fn delete_all(&self, realm: RealmContext) -> StorageResult<u64> {
        let scope = self.scope(realm, FAILURES)?;
        self.remove(FAILURES, async |conn| {
            Ok(delete::<Failures>(scoped::<Failures>(scope))
                .run(conn)
                .await?
                .rows_affected())
        })
        .await
    }
}
