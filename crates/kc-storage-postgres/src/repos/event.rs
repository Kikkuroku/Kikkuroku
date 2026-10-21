use std::net::IpAddr;

use async_trait::async_trait;
use kc_model::{
    AdminActor, AdminEvent, ClientIdentifier, EntityKind, LoginEvent, RealmContext, StringMap,
    Timestamp, UserSessionId,
};
use kc_storage::{AdminEventQuery, EventRepository, LoginEventQuery, Page, StorageResult};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use sqlx::postgres::PgRow;
use sqlx::types::Json;

use crate::error::OpResult;
use crate::rows::{id, json, limit, offset, optional_id, uuid};
use crate::tx::PgTenantTransaction;

const LOGIN: EntityKind = EntityKind::LoginEvent;
const ADMIN: EntityKind = EntityKind::AdminEvent;

#[derive(Serialize, Deserialize)]
struct LoginData {
    session_id: Option<UserSessionId>,
    ip_address: Option<IpAddr>,
    error: Option<String>,
    details: StringMap,
}

#[derive(Serialize, Deserialize)]
struct AdminData {
    resource_path: String,
    representation: Option<String>,
    actor: AdminActor,
    error: Option<String>,
}

fn login_event(row: &PgRow) -> OpResult<LoginEvent> {
    let data: LoginData = json(row, "data")?;
    Ok(LoginEvent {
        id: id(row, "id")?,
        tenant_id: id(row, "tenant_id")?,
        realm_id: id(row, "realm_id")?,
        time: row.try_get("time")?,
        kind: json(row, "kind")?,
        client_id: row
            .try_get::<Option<String>, _>("client_id")?
            .map(|client| client.parse())
            .transpose()
            .map_err(|error| sqlx::Error::ColumnDecode {
                index: "client_id".into(),
                source: Box::new(error),
            })?,
        user_id: optional_id(row, "user_id")?,
        session_id: data.session_id,
        ip_address: data.ip_address,
        error: data.error,
        details: data.details,
    })
}

fn admin_event(row: &PgRow) -> OpResult<AdminEvent> {
    let data: AdminData = json(row, "data")?;
    Ok(AdminEvent {
        id: id(row, "id")?,
        tenant_id: id(row, "tenant_id")?,
        realm_id: id(row, "realm_id")?,
        time: row.try_get("time")?,
        operation: json(row, "operation")?,
        resource: json(row, "resource")?,
        resource_path: data.resource_path,
        representation: data.representation,
        actor: data.actor,
        error: data.error,
    })
}

#[async_trait]
impl EventRepository for PgTenantTransaction {
    async fn store_login(&self, event: LoginEvent) -> StorageResult<()> {
        let scope = self.scope_of(&event)?;
        self.write(LOGIN, async move |conn| {
            sqlx::query(
                "INSERT INTO login_events (tenant_id, realm_id, id, time, kind, user_id, client_id, data) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(event.id))
            .bind(event.time)
            .bind(Json(event.kind))
            .bind(event.user_id.map(uuid))
            .bind(event.client_id.as_ref().map(ClientIdentifier::as_str))
            .bind(Json(LoginData {
                session_id: event.session_id,
                ip_address: event.ip_address,
                error: event.error.clone(),
                details: event.details.clone(),
            }))
            .execute(conn)
            .await?;
            Ok(())
        })
        .await
    }

    async fn store_admin(&self, event: AdminEvent) -> StorageResult<()> {
        let scope = self.scope_of(&event)?;
        self.write(ADMIN, async move |conn| {
            sqlx::query(
                "INSERT INTO admin_events \
                 (tenant_id, realm_id, id, time, operation, resource, actor_user_id, data) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(event.id))
            .bind(event.time)
            .bind(Json(event.operation))
            .bind(Json(event.resource))
            .bind(event.actor.user_id.map(uuid))
            .bind(Json(AdminData {
                resource_path: event.resource_path.clone(),
                representation: event.representation.clone(),
                actor: event.actor.clone(),
                error: event.error.clone(),
            }))
            .execute(conn)
            .await?;
            Ok(())
        })
        .await
    }

    async fn login_events(
        &self,
        realm: RealmContext,
        query: &LoginEventQuery,
        page: Page,
    ) -> StorageResult<Vec<LoginEvent>> {
        let scope = self.scope(realm, LOGIN)?;
        self.read(LOGIN, async |conn| {
            sqlx::query(
                "SELECT tenant_id, realm_id, id, time, kind, user_id, client_id, data FROM login_events \
                 WHERE tenant_id = $1 AND realm_id = $2 \
                   AND (jsonb_array_length($3) = 0 OR $3 @> jsonb_build_array(kind)) \
                   AND ($4::uuid IS NULL OR user_id = $4) \
                   AND ($5::text IS NULL OR client_id = $5) \
                   AND ($6::timestamptz IS NULL OR time >= $6) \
                   AND ($7::timestamptz IS NULL OR time <= $7) \
                 ORDER BY time DESC, id DESC LIMIT $8 OFFSET $9",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(Json(&query.kinds))
            .bind(query.user.map(uuid))
            .bind(query.client.as_ref().map(ClientIdentifier::as_str))
            .bind(query.from)
            .bind(query.to)
            .bind(limit(page))
            .bind(offset(page))
            .fetch_all(conn)
            .await?
            .iter()
            .map(login_event)
            .collect()
        })
        .await
    }

    async fn admin_events(
        &self,
        realm: RealmContext,
        query: &AdminEventQuery,
        page: Page,
    ) -> StorageResult<Vec<AdminEvent>> {
        let scope = self.scope(realm, ADMIN)?;
        self.read(ADMIN, async |conn| {
            sqlx::query(
                "SELECT tenant_id, realm_id, id, time, operation, resource, data FROM admin_events \
                 WHERE tenant_id = $1 AND realm_id = $2 \
                   AND (jsonb_array_length($3) = 0 OR $3 @> jsonb_build_array(operation)) \
                   AND (jsonb_array_length($4) = 0 OR $4 @> jsonb_build_array(resource)) \
                   AND ($5::uuid IS NULL OR actor_user_id = $5) \
                   AND ($6::timestamptz IS NULL OR time >= $6) \
                   AND ($7::timestamptz IS NULL OR time <= $7) \
                 ORDER BY time DESC, id DESC LIMIT $8 OFFSET $9",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(Json(&query.operations))
            .bind(Json(&query.resources))
            .bind(query.actor.map(uuid))
            .bind(query.from)
            .bind(query.to)
            .bind(limit(page))
            .bind(offset(page))
            .fetch_all(conn)
            .await?
            .iter()
            .map(admin_event)
            .collect()
        })
        .await
    }

    async fn purge_login(&self, realm: RealmContext, before: Timestamp) -> StorageResult<u64> {
        let scope = self.scope(realm, LOGIN)?;
        self.remove(LOGIN, async |conn| {
            let result = sqlx::query(
                "DELETE FROM login_events WHERE tenant_id = $1 AND realm_id = $2 AND time < $3",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(before)
            .execute(conn)
            .await?;
            Ok(result.rows_affected())
        })
        .await
    }

    async fn purge_admin(&self, realm: RealmContext, before: Timestamp) -> StorageResult<u64> {
        let scope = self.scope(realm, ADMIN)?;
        self.remove(ADMIN, async |conn| {
            let result = sqlx::query(
                "DELETE FROM admin_events WHERE tenant_id = $1 AND realm_id = $2 AND time < $3",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(before)
            .execute(conn)
            .await?;
            Ok(result.rows_affected())
        })
        .await
    }
}
