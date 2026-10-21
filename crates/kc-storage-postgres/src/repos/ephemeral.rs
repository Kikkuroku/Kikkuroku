use std::net::IpAddr;

use async_trait::async_trait;
use kc_model::{EntityKind, LoginFailures, RealmContext, SingleUseEntry, Timestamp, UserId};
use kc_storage::{LoginFailureRepository, SingleUseRepository, StorageResult};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use sqlx::postgres::PgRow;
use sqlx::types::Json;

use crate::error::OpResult;
use crate::rows::{id, json, uuid};
use crate::tx::PgTenantTransaction;

const ENTRY: EntityKind = EntityKind::SingleUseEntry;
const FAILURES: EntityKind = EntityKind::LoginFailures;

#[derive(Serialize, Deserialize)]
struct FailureState {
    failures: u32,
    second_factor_failures: u32,
    temporary_lockouts: u32,
    last_failure: Option<Timestamp>,
    last_ip: Option<IpAddr>,
    locked_until: Option<Timestamp>,
}

fn entry(row: &PgRow) -> OpResult<SingleUseEntry> {
    Ok(SingleUseEntry {
        tenant_id: id(row, "tenant_id")?,
        realm_id: id(row, "realm_id")?,
        key: row.try_get("key")?,
        value: json(row, "value")?,
        expires_at: row.try_get("expires_at")?,
    })
}

fn login_failures(row: &PgRow) -> OpResult<LoginFailures> {
    let state: FailureState = json(row, "state")?;
    Ok(LoginFailures {
        tenant_id: id(row, "tenant_id")?,
        realm_id: id(row, "realm_id")?,
        user_id: id(row, "user_id")?,
        failures: state.failures,
        second_factor_failures: state.second_factor_failures,
        temporary_lockouts: state.temporary_lockouts,
        last_failure: state.last_failure,
        last_ip: state.last_ip,
        locked_until: state.locked_until,
    })
}

#[async_trait]
impl SingleUseRepository for PgTenantTransaction {
    async fn put_if_absent(&self, entry: SingleUseEntry, now: Timestamp) -> StorageResult<bool> {
        let scope = self.scope_of(&entry)?;
        self.write(ENTRY, async move |conn| {
            let result = sqlx::query(
                "INSERT INTO single_use_entries (tenant_id, realm_id, key, value, expires_at) \
                 VALUES ($1, $2, $3, $4, $5) \
                 ON CONFLICT (tenant_id, realm_id, key) DO UPDATE \
                 SET value = EXCLUDED.value, expires_at = EXCLUDED.expires_at \
                 WHERE single_use_entries.expires_at <= $6",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(entry.key.as_str())
            .bind(Json(&entry.value))
            .bind(entry.expires_at)
            .bind(now)
            .execute(conn)
            .await?;
            Ok(result.rows_affected() > 0)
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
            sqlx::query(
                "DELETE FROM single_use_entries \
                 WHERE (tenant_id, realm_id, key) IN ( \
                     SELECT tenant_id, realm_id, key FROM single_use_entries \
                     WHERE tenant_id = $1 AND realm_id = $2 AND key = $3 AND expires_at > $4 \
                     FOR UPDATE NOWAIT) \
                 RETURNING tenant_id, realm_id, key, value, expires_at",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(key)
            .bind(now)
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
        self.read(ENTRY, async |conn| {
            sqlx::query(
                "SELECT tenant_id, realm_id, key, value, expires_at FROM single_use_entries \
                 WHERE tenant_id = $1 AND realm_id = $2 AND key = $3 AND expires_at > $4",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(key)
            .bind(now)
            .fetch_optional(conn)
            .await?
            .as_ref()
            .map(entry)
            .transpose()
        })
        .await
    }

    async fn purge(&self, now: Timestamp) -> StorageResult<u64> {
        self.remove(ENTRY, async |conn| {
            let result = sqlx::query(
                "DELETE FROM single_use_entries WHERE tenant_id = $1 AND expires_at <= $2",
            )
            .bind(self.tenant_uuid())
            .bind(now)
            .execute(conn)
            .await?;
            Ok(result.rows_affected())
        })
        .await
    }
}

#[async_trait]
impl LoginFailureRepository for PgTenantTransaction {
    async fn get(&self, realm: RealmContext, user: UserId) -> StorageResult<Option<LoginFailures>> {
        let scope = self.scope(realm, FAILURES)?;
        self.read(FAILURES, async |conn| {
            sqlx::query(
                "SELECT tenant_id, realm_id, user_id, state FROM login_failures \
                 WHERE tenant_id = $1 AND realm_id = $2 AND user_id = $3",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(user))
            .fetch_optional(conn)
            .await?
            .as_ref()
            .map(login_failures)
            .transpose()
        })
        .await
    }

    async fn put(&self, failures: LoginFailures) -> StorageResult<LoginFailures> {
        let scope = self.scope_of(&failures)?;
        self.write(FAILURES, async move |conn| {
            sqlx::query(
                "INSERT INTO login_failures (tenant_id, realm_id, user_id, state) VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (tenant_id, realm_id, user_id) DO UPDATE SET state = EXCLUDED.state",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(failures.user_id))
            .bind(Json(FailureState {
                failures: failures.failures,
                second_factor_failures: failures.second_factor_failures,
                temporary_lockouts: failures.temporary_lockouts,
                last_failure: failures.last_failure,
                last_ip: failures.last_ip,
                locked_until: failures.locked_until,
            }))
            .execute(conn)
            .await?;
            Ok(failures)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, user: UserId) -> StorageResult<bool> {
        let scope = self.scope(realm, FAILURES)?;
        self.remove(FAILURES, async |conn| {
            let result =
                sqlx::query("DELETE FROM login_failures WHERE tenant_id = $1 AND realm_id = $2 AND user_id = $3")
                    .bind(scope.tenant)
                    .bind(scope.realm)
                    .bind(uuid(user))
                    .execute(conn)
                    .await?;
            Ok(result.rows_affected() > 0)
        })
        .await
    }
}
