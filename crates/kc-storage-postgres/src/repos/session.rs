use std::collections::BTreeSet;
use std::net::IpAddr;

use async_trait::async_trait;
use kc_model::{
    Alias, Assurance, BrokerSession, ClientId, ClientScopeId, ClientSession, EntityKind,
    Impersonation, RealmContext, RefreshTokenState, SecretHash, SessionKind, SessionOrigin,
    StringMap, Timestamp, UserAgent, UserId, UserSession, UserSessionId,
};
use kc_storage::{
    BrokerMatch, BrokerSessions, ClientSessionRepository, Page, SessionQuery, StorageError,
    StorageResult, UserSessionRepository,
};
use sea_query::{Condition, Expr, ExprTrait, OnConflict, Order, SelectStatement};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgRow;
use url::Url;

use crate::error::OpResult;
use crate::rows::{affected, id, json, optional_parsed, uuid, value};
use crate::schema::{ClientSessions, UserSessions};
use crate::sql::{
    Fields, Paged, Run, by_id, col, delete, delete_batch, insert, json as to_json, matching,
    position, position_of, scope_fields, scoped, select, tenant_wide, update,
};
use crate::tx::{PgTenantTransaction, Scope};
use crate::vocabulary::message;

const USER_SESSION: EntityKind = EntityKind::UserSession;
const CLIENT_SESSION: EntityKind = EntityKind::ClientSession;

const USER_SESSION_COLUMNS: [UserSessions; 12] = [
    UserSessions::TenantId,
    UserSessions::RealmId,
    UserSessions::Id,
    UserSessions::UserId,
    UserSessions::Kind,
    UserSessions::StartedAt,
    UserSessions::AuthenticatedAt,
    UserSessions::ExpiresAt,
    UserSessions::State,
    UserSessions::BrokerProvider,
    UserSessions::BrokerSessionId,
    UserSessions::BrokerSubject,
];

const CLIENT_SESSION_COLUMNS: [ClientSessions; 7] = [
    ClientSessions::TenantId,
    ClientSessions::RealmId,
    ClientSessions::UserSessionId,
    ClientSessions::ClientId,
    ClientSessions::StartedAt,
    ClientSessions::ExpiresAt,
    ClientSessions::State,
];

#[derive(Serialize, Deserialize)]
struct UserSessionState {
    remember_me: bool,
    assurance: Assurance,
    last_refresh: Timestamp,
    ip_address: Option<IpAddr>,
    #[serde(default)]
    user_agent: Option<UserAgent>,
    notes: StringMap,
    #[serde(default)]
    impersonated_by: Option<Impersonation>,
    #[serde(default)]
    impersonating: Option<UserSessionId>,
    #[serde(default)]
    impersonating_in: Option<RealmContext>,
    #[serde(default)]
    browser: Option<SecretHash>,
    #[serde(default)]
    origin: SessionOrigin,
}

impl From<&UserSession> for UserSessionState {
    fn from(session: &UserSession) -> Self {
        Self {
            remember_me: session.remember_me,
            assurance: session.assurance.clone(),
            last_refresh: session.last_refresh,
            ip_address: session.ip_address,
            user_agent: session.user_agent.clone(),
            notes: session.notes.clone(),
            impersonated_by: session.impersonated_by.clone(),
            impersonating: session.impersonating,
            impersonating_in: session.impersonating_in,
            browser: session.browser.clone(),
            origin: session.origin,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct ClientSessionState {
    last_refresh: Timestamp,
    redirect_uri: Option<Url>,
    scopes: BTreeSet<ClientScopeId>,
    refresh_tokens: RefreshTokenState,
    notes: StringMap,
}

impl From<&ClientSession> for ClientSessionState {
    fn from(session: &ClientSession) -> Self {
        Self {
            last_refresh: session.last_refresh,
            redirect_uri: session.redirect_uri.clone(),
            scopes: session.scopes.clone(),
            refresh_tokens: session.refresh_tokens.clone(),
            notes: session.notes.clone(),
        }
    }
}

fn user_session(row: &PgRow) -> OpResult<UserSession> {
    let state: UserSessionState = json(row, UserSessions::State)?;
    Ok(UserSession {
        id: id(row, UserSessions::Id)?,
        tenant_id: id(row, UserSessions::TenantId)?,
        realm_id: id(row, UserSessions::RealmId)?,
        user_id: id(row, UserSessions::UserId)?,
        kind: json(row, UserSessions::Kind)?,
        remember_me: state.remember_me,
        started_at: value(row, UserSessions::StartedAt)?,
        authenticated_at: value(row, UserSessions::AuthenticatedAt)?,
        assurance: state.assurance,
        last_refresh: state.last_refresh,
        expires_at: value(row, UserSessions::ExpiresAt)?,
        ip_address: state.ip_address,
        user_agent: state.user_agent,
        broker: broker_session(row)?,
        notes: state.notes,
        impersonated_by: state.impersonated_by,
        impersonating: state.impersonating,
        impersonating_in: state.impersonating_in,
        browser: state.browser,
        origin: state.origin,
    })
}

fn user_session_fields(session: &UserSession) -> OpResult<Fields<UserSessions>> {
    Ok(vec![
        (UserSessions::Kind, Expr::val(to_json(&session.kind)?)),
        (UserSessions::StartedAt, Expr::val(session.started_at)),
        (
            UserSessions::AuthenticatedAt,
            Expr::val(session.authenticated_at),
        ),
        (UserSessions::ExpiresAt, Expr::val(session.expires_at)),
        (
            UserSessions::State,
            Expr::val(to_json(&UserSessionState::from(session))?),
        ),
        (
            UserSessions::BrokerProvider,
            Expr::val(
                session
                    .broker
                    .as_ref()
                    .map(|broker| broker.identity_provider.to_string()),
            ),
        ),
        (
            UserSessions::BrokerSessionId,
            Expr::val(
                session
                    .broker
                    .as_ref()
                    .and_then(|broker| broker.session_id.clone()),
            ),
        ),
        (
            UserSessions::BrokerSubject,
            Expr::val(session.broker.as_ref().map(|broker| broker.subject.clone())),
        ),
    ])
}

/// The provider session of the session `row` holds.
fn broker_session(row: &PgRow) -> OpResult<Option<BrokerSession>> {
    let provider: Option<Alias> = optional_parsed(row, UserSessions::BrokerProvider)?;
    let subject: Option<String> = value(row, UserSessions::BrokerSubject)?;
    Ok(match (provider, subject) {
        (Some(identity_provider), Some(subject)) => Some(BrokerSession {
            identity_provider,
            session_id: value(row, UserSessions::BrokerSessionId)?,
            subject,
        }),
        _ => None,
    })
}

/// Sessions `broker` matches.
fn brokered(broker: &BrokerSessions) -> Condition {
    let provider = col(UserSessions::BrokerProvider).eq(broker.provider.to_string());
    let of = match &broker.of {
        BrokerMatch::Session(sid) => col(UserSessions::BrokerSessionId).eq(sid.clone()),
        BrokerMatch::Subject(sub) => col(UserSessions::BrokerSubject).eq(sub.clone()),
    };
    Condition::all().add(provider).add(of)
}

/// Sessions with a live client session of `client`.
fn taking_part(scope: Scope, client: ClientId, now: Timestamp) -> Expr {
    col(UserSessions::Id).in_subquery(
        select(&[ClientSessions::UserSessionId])
            .cond_where(
                scoped::<ClientSessions>(scope)
                    .add(col(ClientSessions::ClientId).eq(uuid(client)))
                    .add(col(ClientSessions::ExpiresAt).gt(now)),
            )
            .to_owned(),
    )
}

fn session_filter(scope: Scope, query: &SessionQuery, now: Timestamp) -> OpResult<Condition> {
    let kind = query.kind.as_ref().map(to_json).transpose()?;
    Ok(scoped::<UserSessions>(scope)
        .add_option(
            query
                .user
                .map(|user| col(UserSessions::UserId).eq(uuid(user))),
        )
        .add_option(kind.map(|kind| col(UserSessions::Kind).eq(kind)))
        .add_option(query.client.map(|client| taking_part(scope, client, now)))
        .add_option(query.after.map(|after| {
            position(UserSessions::StartedAt, UserSessions::Id)
                .gt(position_of(after.time, uuid(after.id)))
        }))
        .add_option(query.broker.as_ref().map(brokered)))
}

fn live_user_sessions(condition: Condition, now: Timestamp) -> SelectStatement {
    select(&USER_SESSION_COLUMNS)
        .cond_where(condition.add(col(UserSessions::ExpiresAt).gt(now)))
        .to_owned()
}

fn client_session(row: &PgRow) -> OpResult<ClientSession> {
    let state: ClientSessionState = json(row, ClientSessions::State)?;
    Ok(ClientSession {
        tenant_id: id(row, ClientSessions::TenantId)?,
        realm_id: id(row, ClientSessions::RealmId)?,
        user_session_id: id(row, ClientSessions::UserSessionId)?,
        client_id: id(row, ClientSessions::ClientId)?,
        started_at: value(row, ClientSessions::StartedAt)?,
        last_refresh: state.last_refresh,
        expires_at: value(row, ClientSessions::ExpiresAt)?,
        redirect_uri: state.redirect_uri,
        scopes: state.scopes,
        refresh_tokens: state.refresh_tokens,
        notes: state.notes,
    })
}

fn live_client_sessions(
    scope: Scope,
    user_session: UserSessionId,
    now: Timestamp,
) -> SelectStatement {
    select(&CLIENT_SESSION_COLUMNS)
        .cond_where(
            matching(scope, [(ClientSessions::UserSessionId, uuid(user_session))])
                .add(col(ClientSessions::ExpiresAt).gt(now)),
        )
        .to_owned()
}

fn client_session_key(scope: Scope, user_session: UserSessionId, client: ClientId) -> Condition {
    matching(
        scope,
        [
            (ClientSessions::UserSessionId, uuid(user_session)),
            (ClientSessions::ClientId, uuid(client)),
        ],
    )
}

#[async_trait]
impl UserSessionRepository for PgTenantTransaction {
    async fn create(&self, session: UserSession) -> StorageResult<UserSession> {
        let scope = self.scope_of(&session)?;
        self.write(USER_SESSION, async move |conn| {
            insert(
                [
                    scope_fields::<UserSessions>(scope),
                    vec![
                        (UserSessions::Id, Expr::val(uuid(session.id))),
                        (UserSessions::UserId, Expr::val(uuid(session.user_id))),
                    ],
                    user_session_fields(&session)?,
                ]
                .concat(),
            )?
            .run(conn)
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
        self.find_one(
            USER_SESSION,
            live_user_sessions(by_id::<UserSessions>(scope, uuid(id)), now),
            user_session,
        )
        .await
    }

    async fn list_for_user(
        &self,
        realm: RealmContext,
        user: UserId,
        now: Timestamp,
    ) -> StorageResult<Vec<UserSession>> {
        let scope = self.scope(realm, USER_SESSION)?;
        self.find_all(
            USER_SESSION,
            live_user_sessions(matching(scope, [(UserSessions::UserId, uuid(user))]), now)
                .order_by((UserSessions::Table, UserSessions::StartedAt), Order::Asc)
                .order_by((UserSessions::Table, UserSessions::Id), Order::Asc)
                .to_owned(),
            user_session,
        )
        .await
    }

    async fn count(
        &self,
        realm: RealmContext,
        query: &SessionQuery,
        now: Timestamp,
    ) -> StorageResult<u64> {
        let scope = self.scope(realm, USER_SESSION)?;
        let query = SessionQuery {
            after: None,
            ..query.clone()
        };
        self.read(USER_SESSION, async |conn| {
            let condition =
                session_filter(scope, &query, now)?.add(col(UserSessions::ExpiresAt).gt(now));
            crate::rows::count(
                &crate::sql::count::<UserSessions>(condition)
                    .fetch_one(conn)
                    .await?,
            )
        })
        .await
    }

    async fn list(
        &self,
        realm: RealmContext,
        query: &SessionQuery,
        page: Page,
        now: Timestamp,
    ) -> StorageResult<Vec<UserSession>> {
        let scope = self.scope(realm, USER_SESSION)?;
        self.read(USER_SESSION, async |conn| {
            live_user_sessions(session_filter(scope, query, now)?, now)
                .order_by((UserSessions::Table, UserSessions::StartedAt), Order::Asc)
                .order_by((UserSessions::Table, UserSessions::Id), Order::Asc)
                .paged(page)
                .to_owned()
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
            let target = by_id::<UserSessions>(scope, uuid(session.id));
            let owned = target
                .clone()
                .add(col(UserSessions::UserId).eq(uuid(session.user_id)));
            let result = update(user_session_fields(&session)?, owned)
                .run(&mut *conn)
                .await?;
            if affected(&result) {
                return Ok(session);
            }
            let stored = select(&[UserSessions::UserId])
                .cond_where(target)
                .to_owned()
                .fetch_optional(conn)
                .await?;
            Err(match stored {
                Some(_) => StorageError::constraint(USER_SESSION, message::USER_IMMUTABLE),
                None => StorageError::not_found(USER_SESSION, session.id),
            }
            .into())
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: UserSessionId) -> StorageResult<bool> {
        let scope = self.scope(realm, USER_SESSION)?;
        self.delete_rows::<UserSessions>(USER_SESSION, by_id::<UserSessions>(scope, uuid(id)))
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
            let kind = kind.as_ref().map(to_json).transpose()?;
            let target = matching(scope, [(UserSessions::UserId, uuid(user))])
                .add_option(kind.map(|kind| col(UserSessions::Kind).eq(kind)));
            Ok(delete::<UserSessions>(target)
                .run(conn)
                .await?
                .rows_affected())
        })
        .await
    }

    async fn purge(&self, now: Timestamp, limit: u64) -> StorageResult<u64> {
        self.remove(USER_SESSION, async |conn| {
            let of_clients = delete_batch::<ClientSessions>(
                tenant_wide::<ClientSessions>(self.tenant_uuid())
                    .add(col(ClientSessions::ExpiresAt).lte(now)),
                limit,
            )
            .run(&mut *conn)
            .await?
            .rows_affected();
            let of_users = delete_batch::<UserSessions>(
                tenant_wide::<UserSessions>(self.tenant_uuid())
                    .add(col(UserSessions::ExpiresAt).lte(now)),
                limit,
            )
            .run(conn)
            .await?
            .rows_affected();
            Ok(of_clients.saturating_add(of_users))
        })
        .await
    }
}

#[async_trait]
impl ClientSessionRepository for PgTenantTransaction {
    async fn put(&self, session: ClientSession) -> StorageResult<ClientSession> {
        let scope = self.scope_of(&session)?;
        self.write(CLIENT_SESSION, async move |conn| {
            insert(
                [
                    scope_fields::<ClientSessions>(scope),
                    vec![
                        (
                            ClientSessions::UserSessionId,
                            Expr::val(uuid(session.user_session_id)),
                        ),
                        (ClientSessions::ClientId, Expr::val(uuid(session.client_id))),
                        (ClientSessions::StartedAt, Expr::val(session.started_at)),
                        (ClientSessions::ExpiresAt, Expr::val(session.expires_at)),
                        (
                            ClientSessions::State,
                            Expr::val(to_json(&ClientSessionState::from(&session))?),
                        ),
                    ],
                ]
                .concat(),
            )?
            .on_conflict(
                OnConflict::columns([
                    ClientSessions::TenantId,
                    ClientSessions::RealmId,
                    ClientSessions::UserSessionId,
                    ClientSessions::ClientId,
                ])
                .update_columns([
                    ClientSessions::StartedAt,
                    ClientSessions::ExpiresAt,
                    ClientSessions::State,
                ])
                .to_owned(),
            )
            .run(conn)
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
        self.find_one(
            CLIENT_SESSION,
            live_client_sessions(scope, user_session, now)
                .and_where(col(ClientSessions::ClientId).eq(uuid(client)))
                .to_owned(),
            client_session,
        )
        .await
    }

    async fn list_for_session(
        &self,
        realm: RealmContext,
        user_session: UserSessionId,
        now: Timestamp,
    ) -> StorageResult<Vec<ClientSession>> {
        let scope = self.scope(realm, CLIENT_SESSION)?;
        self.find_all(
            CLIENT_SESSION,
            live_client_sessions(scope, user_session, now)
                .order_by(
                    (ClientSessions::Table, ClientSessions::ClientId),
                    Order::Asc,
                )
                .to_owned(),
            client_session,
        )
        .await
    }

    async fn delete(
        &self,
        realm: RealmContext,
        user_session: UserSessionId,
        client: ClientId,
    ) -> StorageResult<bool> {
        let scope = self.scope(realm, CLIENT_SESSION)?;
        self.delete_rows::<ClientSessions>(
            CLIENT_SESSION,
            client_session_key(scope, user_session, client),
        )
        .await
    }
}
