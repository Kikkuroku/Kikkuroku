use std::collections::BTreeSet;
use std::net::IpAddr;

use async_trait::async_trait;
use kc_model::{
    BrokerSession, ClientId, ClientScopeId, ClientSession, EntityKind, RealmContext, SessionKind,
    StringMap, Timestamp, UserId, UserSession, UserSessionId,
};
use kc_storage::{ClientSessionRepository, StorageError, StorageResult, UserSessionRepository};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use sqlx::postgres::PgRow;
use sqlx::types::Json;
use url::Url;
use uuid::Uuid;

use crate::error::OpResult;
use crate::rows::{ensure, id, json, uuid};
use crate::tx::PgTenantTransaction;

const USER_SESSION: EntityKind = EntityKind::UserSession;
const CLIENT_SESSION: EntityKind = EntityKind::ClientSession;

macro_rules! select_user_session {
    ($tail:literal) => {
        concat!(
            "SELECT tenant_id, realm_id, id, user_id, kind, started_at, expires_at, state \
             FROM user_sessions WHERE tenant_id = $1 AND realm_id = $2 ",
            $tail
        )
    };
}

macro_rules! select_client_session {
    ($tail:literal) => {
        concat!(
            "SELECT tenant_id, realm_id, user_session_id, client_id, started_at, expires_at, state \
             FROM client_sessions WHERE tenant_id = $1 AND realm_id = $2 AND user_session_id = $3 ",
            $tail
        )
    };
}

#[derive(Serialize, Deserialize)]
struct UserSessionState {
    remember_me: bool,
    last_refresh: Timestamp,
    ip_address: Option<IpAddr>,
    broker: Option<BrokerSession>,
    notes: StringMap,
}

#[derive(Serialize, Deserialize)]
struct ClientSessionState {
    last_refresh: Timestamp,
    redirect_uri: Option<Url>,
    scopes: BTreeSet<ClientScopeId>,
    refresh_token_id: Option<String>,
    refresh_token_uses: u32,
    notes: StringMap,
}

fn user_session(row: &PgRow) -> OpResult<UserSession> {
    let state: UserSessionState = json(row, "state")?;
    Ok(UserSession {
        id: id(row, "id")?,
        tenant_id: id(row, "tenant_id")?,
        realm_id: id(row, "realm_id")?,
        user_id: id(row, "user_id")?,
        kind: json(row, "kind")?,
        remember_me: state.remember_me,
        started_at: row.try_get("started_at")?,
        last_refresh: state.last_refresh,
        expires_at: row.try_get("expires_at")?,
        ip_address: state.ip_address,
        broker: state.broker,
        notes: state.notes,
    })
}

fn user_session_state(session: &UserSession) -> Json<UserSessionState> {
    Json(UserSessionState {
        remember_me: session.remember_me,
        last_refresh: session.last_refresh,
        ip_address: session.ip_address,
        broker: session.broker.clone(),
        notes: session.notes.clone(),
    })
}

fn client_session(row: &PgRow) -> OpResult<ClientSession> {
    let state: ClientSessionState = json(row, "state")?;
    Ok(ClientSession {
        tenant_id: id(row, "tenant_id")?,
        realm_id: id(row, "realm_id")?,
        user_session_id: id(row, "user_session_id")?,
        client_id: id(row, "client_id")?,
        started_at: row.try_get("started_at")?,
        last_refresh: state.last_refresh,
        expires_at: row.try_get("expires_at")?,
        redirect_uri: state.redirect_uri,
        scopes: state.scopes,
        refresh_token_id: state.refresh_token_id,
        refresh_token_uses: state.refresh_token_uses,
        notes: state.notes,
    })
}

fn client_session_state(session: &ClientSession) -> Json<ClientSessionState> {
    Json(ClientSessionState {
        last_refresh: session.last_refresh,
        redirect_uri: session.redirect_uri.clone(),
        scopes: session.scopes.clone(),
        refresh_token_id: session.refresh_token_id.clone(),
        refresh_token_uses: session.refresh_token_uses,
        notes: session.notes.clone(),
    })
}

#[async_trait]
impl UserSessionRepository for PgTenantTransaction {
    async fn create(&self, session: UserSession) -> StorageResult<UserSession> {
        let scope = self.scope_of(&session)?;
        self.write(USER_SESSION, async move |conn| {
            sqlx::query(
                "INSERT INTO user_sessions (tenant_id, realm_id, id, user_id, kind, started_at, expires_at, state) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(session.id))
            .bind(uuid(session.user_id))
            .bind(Json(session.kind))
            .bind(session.started_at)
            .bind(session.expires_at)
            .bind(user_session_state(&session))
            .execute(conn)
            .await?;
            Ok(session)
        })
        .await
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: UserSessionId,
        now: Timestamp,
    ) -> StorageResult<Option<UserSession>> {
        let scope = self.scope(realm, USER_SESSION)?;
        self.read(USER_SESSION, async |conn| {
            sqlx::query(select_user_session!("AND id = $3 AND expires_at > $4"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(uuid(id))
                .bind(now)
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(user_session)
                .transpose()
        })
        .await
    }

    async fn list_for_user(
        &self,
        realm: RealmContext,
        user: UserId,
        now: Timestamp,
    ) -> StorageResult<Vec<UserSession>> {
        let scope = self.scope(realm, USER_SESSION)?;
        self.read(USER_SESSION, async |conn| {
            sqlx::query(select_user_session!(
                "AND user_id = $3 AND expires_at > $4 ORDER BY started_at, id"
            ))
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(user))
            .bind(now)
            .fetch_all(conn)
            .await?
            .iter()
            .map(user_session)
            .collect()
        })
        .await
    }

    async fn update(&self, session: UserSession) -> StorageResult<UserSession> {
        let scope = self.scope_of(&session)?;
        self.write(USER_SESSION, async move |conn| {
            let stored: Uuid = sqlx::query_scalar(
                "SELECT user_id FROM user_sessions WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(session.id))
            .fetch_optional(&mut *conn)
            .await?
            .ok_or_else(|| StorageError::not_found(USER_SESSION, session.id))?;
            ensure(stored == uuid(session.user_id), || {
                StorageError::constraint(USER_SESSION, "the user of a session cannot change")
            })?;
            sqlx::query(
                "UPDATE user_sessions SET kind = $4, started_at = $5, expires_at = $6, state = $7 \
                 WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(session.id))
            .bind(Json(session.kind))
            .bind(session.started_at)
            .bind(session.expires_at)
            .bind(user_session_state(&session))
            .execute(&mut *conn)
            .await?;
            Ok(session)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: UserSessionId) -> StorageResult<bool> {
        let scope = self.scope(realm, USER_SESSION)?;
        self.remove(USER_SESSION, async |conn| {
            let result = sqlx::query(
                "DELETE FROM user_sessions WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(id))
            .execute(conn)
            .await?;
            Ok(result.rows_affected() > 0)
        })
        .await
    }

    async fn delete_for_user(
        &self,
        realm: RealmContext,
        user: UserId,
        kind: Option<SessionKind>,
    ) -> StorageResult<u64> {
        let scope = self.scope(realm, USER_SESSION)?;
        self.remove(USER_SESSION, async |conn| {
            let result = sqlx::query(
                "DELETE FROM user_sessions WHERE tenant_id = $1 AND realm_id = $2 AND user_id = $3 \
                 AND ($4::jsonb IS NULL OR kind = $4)",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(user))
            .bind(kind.map(Json))
            .execute(conn)
            .await?;
            Ok(result.rows_affected())
        })
        .await
    }

    async fn purge(&self, now: Timestamp) -> StorageResult<u64> {
        self.remove(USER_SESSION, async |conn| {
            sqlx::query("DELETE FROM client_sessions WHERE tenant_id = $1 AND expires_at <= $2")
                .bind(self.tenant_uuid())
                .bind(now)
                .execute(&mut *conn)
                .await?;
            let result =
                sqlx::query("DELETE FROM user_sessions WHERE tenant_id = $1 AND expires_at <= $2")
                    .bind(self.tenant_uuid())
                    .bind(now)
                    .execute(&mut *conn)
                    .await?;
            Ok(result.rows_affected())
        })
        .await
    }
}

#[async_trait]
impl ClientSessionRepository for PgTenantTransaction {
    async fn put(&self, session: ClientSession) -> StorageResult<ClientSession> {
        let scope = self.scope_of(&session)?;
        self.write(CLIENT_SESSION, async move |conn| {
            sqlx::query(
                "INSERT INTO client_sessions \
                 (tenant_id, realm_id, user_session_id, client_id, started_at, expires_at, state) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7) \
                 ON CONFLICT (tenant_id, realm_id, user_session_id, client_id) DO UPDATE \
                 SET started_at = EXCLUDED.started_at, expires_at = EXCLUDED.expires_at, state = EXCLUDED.state",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(session.user_session_id))
            .bind(uuid(session.client_id))
            .bind(session.started_at)
            .bind(session.expires_at)
            .bind(client_session_state(&session))
            .execute(conn)
            .await?;
            Ok(session)
        })
        .await
    }

    async fn get(
        &self,
        realm: RealmContext,
        user_session: UserSessionId,
        client: ClientId,
        now: Timestamp,
    ) -> StorageResult<Option<ClientSession>> {
        let scope = self.scope(realm, CLIENT_SESSION)?;
        self.read(CLIENT_SESSION, async |conn| {
            sqlx::query(select_client_session!(
                "AND client_id = $4 AND expires_at > $5"
            ))
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(user_session))
            .bind(uuid(client))
            .bind(now)
            .fetch_optional(conn)
            .await?
            .as_ref()
            .map(client_session)
            .transpose()
        })
        .await
    }

    async fn list_for_session(
        &self,
        realm: RealmContext,
        user_session: UserSessionId,
        now: Timestamp,
    ) -> StorageResult<Vec<ClientSession>> {
        let scope = self.scope(realm, CLIENT_SESSION)?;
        self.read(CLIENT_SESSION, async |conn| {
            sqlx::query(select_client_session!(
                "AND expires_at > $4 ORDER BY client_id"
            ))
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(user_session))
            .bind(now)
            .fetch_all(conn)
            .await?
            .iter()
            .map(client_session)
            .collect()
        })
        .await
    }

    async fn delete(
        &self,
        realm: RealmContext,
        user_session: UserSessionId,
        client: ClientId,
    ) -> StorageResult<bool> {
        let scope = self.scope(realm, CLIENT_SESSION)?;
        self.remove(CLIENT_SESSION, async |conn| {
            let result = sqlx::query(
                "DELETE FROM client_sessions \
                 WHERE tenant_id = $1 AND realm_id = $2 AND user_session_id = $3 AND client_id = $4",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(user_session))
            .bind(uuid(client))
            .execute(conn)
            .await?;
            Ok(result.rows_affected() > 0)
        })
        .await
    }
}
