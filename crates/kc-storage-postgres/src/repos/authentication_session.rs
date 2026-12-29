use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_model::{
    Alias, Assurance, AuthenticationSession, AuthenticationSessionId, AuthorizationRequest,
    EntityKind, FlowProgress, RealmContext, RequestedLevel, SecretMap, StringMap, Timestamp,
};
use kc_storage::{AuthenticationSessionRepository, StorageError, StorageResult};
use sea_query::{Expr, ExprTrait, SelectStatement};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgRow;
use uuid::Uuid;

use crate::error::OpResult;
use crate::rows::{
    affected, converted, ensure, id, instant, next_version, optional_id, secret_json, signed,
    touched, unsigned, uuid, value,
};
use crate::schema::AuthenticationSessions as Table;
use crate::sealing::{JsonColumn, RowKey, SecretColumn};
use crate::sql::{
    Fields, Run, at, by_id, col, delete, delete_batch, insert, scope_fields,
    secret_json as secret_to_json, select, tenant_wide, update,
};
use crate::tx::{PgTenantTransaction, Scope};
use crate::vocabulary::message;

const KIND: EntityKind = EntityKind::AuthenticationSession;

pub(super) fn secret_columns() -> Vec<Box<dyn SecretColumn>> {
    vec![Box::new(JsonColumn::<_, State>::new(Table::State))]
}

const COLUMNS: [Table; 10] = [
    Table::TenantId,
    Table::RealmId,
    Table::Id,
    Table::Browser,
    Table::ClientId,
    Table::UserId,
    Table::State,
    Table::CreatedAt,
    Table::ExpiresAt,
    Table::Version,
];

#[derive(Serialize, Deserialize)]
struct State {
    request: AuthorizationRequest,
    requested_level: Option<RequestedLevel>,
    progress: FlowProgress,
    assurance: Assurance,
    required_actions: BTreeSet<Alias>,
    notes: StringMap,
    #[serde(default)]
    secret_notes: SecretMap,
    #[serde(default)]
    user_session_notes: StringMap,
}

fn session(row: &PgRow) -> OpResult<AuthenticationSession> {
    let state: State = secret_json(row, Table::State)?;
    Ok(AuthenticationSession {
        id: id(row, Table::Id)?,
        tenant_id: id(row, Table::TenantId)?,
        realm_id: id(row, Table::RealmId)?,
        browser: converted(row, Table::Browser)?,
        client_id: id(row, Table::ClientId)?,
        request: state.request,
        requested_level: state.requested_level,
        progress: state.progress,
        assurance: state.assurance,
        user_id: optional_id(row, Table::UserId)?,
        required_actions: state.required_actions,
        notes: state.notes,
        secret_notes: state.secret_notes,
        user_session_notes: state.user_session_notes,
        created_at: instant(row, Table::CreatedAt)?,
        expires_at: instant(row, Table::ExpiresAt)?,
        version: unsigned(row, Table::Version)?,
    })
}

fn fields(session: &AuthenticationSession) -> OpResult<Fields<Table>> {
    Ok(vec![
        (Table::Browser, Expr::val(session.browser.as_phc())),
        (Table::ClientId, Expr::val(uuid(session.client_id))),
        (Table::UserId, Expr::val(session.user_id.map(uuid))),
        (
            Table::State,
            Expr::val(secret_to_json(
                Table::State,
                &RowKey::of(&[&uuid(session.id)]),
                &State {
                    request: session.request.clone(),
                    requested_level: session.requested_level,
                    progress: session.progress.clone(),
                    assurance: session.assurance.clone(),
                    required_actions: session.required_actions.clone(),
                    notes: session.notes.clone(),
                    secret_notes: session.secret_notes.clone(),
                    user_session_notes: session.user_session_notes.clone(),
                },
            )?),
        ),
        (Table::CreatedAt, at(session.created_at)),
        (Table::ExpiresAt, at(session.expires_at)),
    ])
}

fn live(scope: Scope, id: Uuid, now: Timestamp) -> SelectStatement {
    select(&COLUMNS)
        .cond_where(by_id::<Table>(scope, id).add(col(Table::ExpiresAt).gt(at(now))))
        .to_owned()
}

#[async_trait]
impl AuthenticationSessionRepository for PgTenantTransaction {
    async fn create(&self, session: AuthenticationSession) -> StorageResult<AuthenticationSession> {
        let scope = self.scope_of(&session)?;
        self.write(KIND, async move |conn| {
            insert(
                [
                    scope_fields::<Table>(scope),
                    vec![
                        (Table::Id, Expr::val(uuid(session.id))),
                        (Table::Version, Expr::val(signed(session.version)?)),
                    ],
                    fields(&session)?,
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
        id: AuthenticationSessionId,
        now: Timestamp,
    ) -> StorageResult<Option<AuthenticationSession>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            live(scope, uuid(id), now)
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(session)
                .transpose()
        })
        .await
    }

    async fn update(&self, session: AuthenticationSession) -> StorageResult<AuthenticationSession> {
        let scope = self.scope_of(&session)?;
        self.write(KIND, async move |conn| {
            let target = by_id::<Table>(scope, uuid(session.id));
            let stored = select(&[Table::ClientId, Table::Version])
                .cond_where(target.clone())
                .to_owned()
                .fetch_optional(&mut *conn)
                .await?
                .ok_or_else(|| StorageError::not_found(KIND, session.id))?;
            ensure(
                id::<Uuid>(&stored, Table::ClientId)? == uuid(session.client_id),
                || StorageError::constraint(KIND, message::CLIENT_IMMUTABLE),
            )?;
            let expected = signed(session.version)?;
            let stale = || StorageError::stale_version(KIND, session.id);
            ensure(value::<i64>(&stored, Table::Version)? == expected, stale)?;
            let result = update::<Table>(
                [
                    fields(&session)?,
                    vec![(
                        Table::Version,
                        Expr::val(signed(next_version(session.version))?),
                    )],
                ]
                .concat(),
                target.add(col(Table::Version).eq(expected)),
            )
            .run(conn)
            .await?;
            touched(&result, stale)?;
            Ok(AuthenticationSession {
                version: next_version(session.version),
                ..session
            })
        })
        .await
    }

    async fn delete(
        &self,
        realm: RealmContext,
        id: AuthenticationSessionId,
    ) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.remove(KIND, async |conn| {
            Ok(affected(
                &delete::<Table>(by_id::<Table>(scope, uuid(id)))
                    .run(conn)
                    .await?,
            ))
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
