use std::net::IpAddr;

use async_trait::async_trait;
use kc_model::{EntityKind, LoginFailures, RealmContext, Timestamp, UserId};
use kc_storage::{LoginFailureRepository, StorageResult};
use sea_query::extension::postgres::PgExpr;
use sea_query::{Condition, Expr, ExprTrait, OnConflict};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgRow;

use crate::error::OpResult;
use crate::rows::{id, json, uuid};
use crate::schema::{Cast, LoginFailures as Failures};
use crate::sql::{
    Run, at, col, delete, delete_batch, insert, json as to_json, matching, scope_fields, scoped,
    select,
};
use crate::tx::{PgTenantTransaction, Scope};
use crate::vocabulary::failure_state;

const FAILURES: EntityKind = EntityKind::LoginFailures;

const FAILURE_COLUMNS: [Failures; 4] = [
    Failures::TenantId,
    Failures::RealmId,
    Failures::UserId,
    Failures::State,
];

/// The `state` column; [`failure_state`] names the fields queries read.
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

/// An instant of the `state` column, `NULL` when the field is.
fn state_instant(field: &str) -> Expr {
    col(Failures::State)
        .cast_json_field(field)
        .cast_as(Cast::Timestamptz)
}

/// Records whose last failure came before `failed_before` and that lock nobody at `now`.
fn stale(scope: Scope, failed_before: Timestamp, now: Timestamp) -> Condition {
    let locked_until = || state_instant(failure_state::LOCKED_UNTIL);
    scoped::<Failures>(scope)
        .add(state_instant(failure_state::LAST_FAILURE).lt(at(failed_before)))
        .add(
            Condition::any()
                .add(locked_until().is_null())
                .add(locked_until().lte(at(now))),
        )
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

    async fn purge(
        &self,
        realm: RealmContext,
        failed_before: Timestamp,
        now: Timestamp,
        limit: u64,
    ) -> StorageResult<u64> {
        let scope = self.scope(realm, FAILURES)?;
        self.remove(FAILURES, async |conn| {
            Ok(
                delete_batch::<Failures>(stale(scope, failed_before, now), limit)
                    .run(conn)
                    .await?
                    .rows_affected(),
            )
        })
        .await
    }
}
