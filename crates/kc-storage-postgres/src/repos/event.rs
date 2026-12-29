use std::net::IpAddr;

use async_trait::async_trait;
use kc_model::{
    AdminActor, AdminEvent, EntityKind, EventId, LoginEvent, RealmContext, StringMap, Timestamp,
    UserSessionId,
};
use kc_storage::{
    AdminEventQuery, EventRepository, LoginEventQuery, Page, Position, StorageResult,
};
use sea_query::extension::postgres::PgExpr;
use sea_query::{Condition, Expr, ExprTrait, Order, SelectStatement};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgRow;

use crate::error::OpResult;
use crate::rows::{id, instant, json, optional_id, optional_parsed, uuid};
use crate::schema::{AdminEvents, LoginEvents, RealmTable};
use crate::sql::{
    Paged, Run, at, col, delete_batch, insert, json as to_json, json_in, position, position_of,
    scope_fields, scoped, select, starting_with,
};
use crate::tx::{PgTenantTransaction, Scope};
use crate::vocabulary::admin_event_data;

const LOGIN: EntityKind = EntityKind::LoginEvent;
const ADMIN: EntityKind = EntityKind::AdminEvent;

const LOGIN_COLUMNS: [LoginEvents; 8] = [
    LoginEvents::TenantId,
    LoginEvents::RealmId,
    LoginEvents::Id,
    LoginEvents::Time,
    LoginEvents::Kind,
    LoginEvents::UserId,
    LoginEvents::ClientId,
    LoginEvents::Data,
];

const ADMIN_COLUMNS: [AdminEvents; 7] = [
    AdminEvents::TenantId,
    AdminEvents::RealmId,
    AdminEvents::Id,
    AdminEvents::Time,
    AdminEvents::Operation,
    AdminEvents::Resource,
    AdminEvents::Data,
];

#[derive(Serialize, Deserialize)]
struct LoginData {
    session_id: Option<UserSessionId>,
    ip_address: Option<IpAddr>,
    error: Option<String>,
    details: StringMap,
}

impl From<&LoginEvent> for LoginData {
    fn from(event: &LoginEvent) -> Self {
        Self {
            session_id: event.session_id,
            ip_address: event.ip_address,
            error: event.error.clone(),
            details: event.details.clone(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct AdminData {
    resource_path: String,
    representation: Option<String>,
    actor: AdminActor,
    error: Option<String>,
}

impl From<&AdminEvent> for AdminData {
    fn from(event: &AdminEvent) -> Self {
        Self {
            resource_path: event.resource_path.clone(),
            representation: event.representation.clone(),
            actor: event.actor.clone(),
            error: event.error.clone(),
        }
    }
}

fn login_event(row: &PgRow) -> OpResult<LoginEvent> {
    let data: LoginData = json(row, LoginEvents::Data)?;
    Ok(LoginEvent {
        id: id(row, LoginEvents::Id)?,
        tenant_id: id(row, LoginEvents::TenantId)?,
        realm_id: id(row, LoginEvents::RealmId)?,
        time: instant(row, LoginEvents::Time)?,
        kind: json(row, LoginEvents::Kind)?,
        client_id: optional_parsed(row, LoginEvents::ClientId)?,
        user_id: optional_id(row, LoginEvents::UserId)?,
        session_id: data.session_id,
        ip_address: data.ip_address,
        error: data.error,
        details: data.details,
    })
}

fn admin_event(row: &PgRow) -> OpResult<AdminEvent> {
    let data: AdminData = json(row, AdminEvents::Data)?;
    Ok(AdminEvent {
        id: id(row, AdminEvents::Id)?,
        tenant_id: id(row, AdminEvents::TenantId)?,
        realm_id: id(row, AdminEvents::RealmId)?,
        time: instant(row, AdminEvents::Time)?,
        operation: json(row, AdminEvents::Operation)?,
        resource: json(row, AdminEvents::Resource)?,
        resource_path: data.resource_path,
        representation: data.representation,
        actor: data.actor,
        error: data.error,
    })
}

/// Events of `T` in the scope's realm between `from` and `to` (inclusive).
fn window<T: RealmTable>(
    scope: Scope,
    time: T,
    from: Option<Timestamp>,
    to: Option<Timestamp>,
) -> Condition {
    scoped::<T>(scope)
        .add_option(from.map(|from| col(time).gte(at(from))))
        .add_option(to.map(|to| col(time).lte(at(to))))
}

/// Events listed after `after` newest first: older, or as old with a smaller id.
fn listed_after<T: RealmTable>(time: T, id: T, after: Option<Position<EventId>>) -> Option<Expr> {
    after.map(|after| position(time, id).lt(position_of(after.time, uuid(after.id))))
}

/// Newest first.
fn chronological<T: RealmTable>(
    mut select: SelectStatement,
    time: T,
    id: T,
    page: Page,
) -> SelectStatement {
    select
        .order_by((T::TABLE, time), Order::Desc)
        .order_by((T::TABLE, id), Order::Desc)
        .paged(page);
    select
}

fn login_filter(scope: Scope, query: &LoginEventQuery) -> OpResult<Condition> {
    Ok(window(scope, LoginEvents::Time, query.from, query.to)
        .add_option(json_in(col(LoginEvents::Kind), &query.kinds)?)
        .add_option(
            query
                .user
                .map(|user| col(LoginEvents::UserId).eq(uuid(user))),
        )
        .add_option(
            query
                .client
                .as_ref()
                .map(|client| col(LoginEvents::ClientId).eq(client.as_str())),
        )
        .add_option(listed_after(
            LoginEvents::Time,
            LoginEvents::Id,
            query.after,
        )))
}

fn admin_filter(scope: Scope, query: &AdminEventQuery) -> OpResult<Condition> {
    Ok(window(scope, AdminEvents::Time, query.from, query.to)
        .add_option(json_in(col(AdminEvents::Operation), &query.operations)?)
        .add_option(json_in(col(AdminEvents::Resource), &query.resources)?)
        .add_option(query.resource_path.as_ref().map(|prefix| {
            let path = || col(AdminEvents::Data).cast_json_field(admin_event_data::RESOURCE_PATH);
            Condition::any()
                .add(path().eq(prefix.as_str()))
                .add(path().like(starting_with(&prefix.below())))
        }))
        .add_option(
            query
                .actor
                .map(|actor| col(AdminEvents::ActorUserId).eq(uuid(actor))),
        )
        .add_option(listed_after(
            AdminEvents::Time,
            AdminEvents::Id,
            query.after,
        )))
}

#[async_trait]
impl EventRepository for PgTenantTransaction {
    async fn store_login(&self, event: LoginEvent) -> StorageResult<()> {
        let scope = self.scope_of(&event)?;
        self.write(LOGIN, async move |conn| {
            insert(
                [
                    scope_fields::<LoginEvents>(scope),
                    vec![
                        (LoginEvents::Id, Expr::val(uuid(event.id))),
                        (LoginEvents::Time, at(event.time)),
                        (LoginEvents::Kind, Expr::val(to_json(&event.kind)?)),
                        (LoginEvents::UserId, Expr::val(event.user_id.map(uuid))),
                        (
                            LoginEvents::ClientId,
                            Expr::val(
                                event
                                    .client_id
                                    .as_ref()
                                    .map(|client| client.as_str().to_owned()),
                            ),
                        ),
                        (
                            LoginEvents::Data,
                            Expr::val(to_json(&LoginData::from(&event))?),
                        ),
                    ],
                ]
                .concat(),
            )?
            .run(conn)
            .await?;
            Ok(())
        })
        .await
    }

    async fn store_admin(&self, event: AdminEvent) -> StorageResult<()> {
        let scope = self.scope_of(&event)?;
        self.write(ADMIN, async move |conn| {
            insert(
                [
                    scope_fields::<AdminEvents>(scope),
                    vec![
                        (AdminEvents::Id, Expr::val(uuid(event.id))),
                        (AdminEvents::Time, at(event.time)),
                        (
                            AdminEvents::Operation,
                            Expr::val(to_json(&event.operation)?),
                        ),
                        (AdminEvents::Resource, Expr::val(to_json(&event.resource)?)),
                        (
                            AdminEvents::ActorUserId,
                            Expr::val(event.actor.user_id.map(uuid)),
                        ),
                        (
                            AdminEvents::Data,
                            Expr::val(to_json(&AdminData::from(&event))?),
                        ),
                    ],
                ]
                .concat(),
            )?
            .run(conn)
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
            chronological(
                select(&LOGIN_COLUMNS)
                    .cond_where(login_filter(scope, query)?)
                    .to_owned(),
                LoginEvents::Time,
                LoginEvents::Id,
                page,
            )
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
            chronological(
                select(&ADMIN_COLUMNS)
                    .cond_where(admin_filter(scope, query)?)
                    .to_owned(),
                AdminEvents::Time,
                AdminEvents::Id,
                page,
            )
            .fetch_all(conn)
            .await?
            .iter()
            .map(admin_event)
            .collect()
        })
        .await
    }

    async fn purge_login(
        &self,
        realm: RealmContext,
        before: Timestamp,
        limit: u64,
    ) -> StorageResult<u64> {
        let scope = self.scope(realm, LOGIN)?;
        self.remove(LOGIN, async |conn| {
            Ok(delete_batch::<LoginEvents>(
                scoped::<LoginEvents>(scope).add(col(LoginEvents::Time).lt(at(before))),
                limit,
            )
            .run(conn)
            .await?
            .rows_affected())
        })
        .await
    }

    async fn purge_admin(
        &self,
        realm: RealmContext,
        before: Timestamp,
        limit: u64,
    ) -> StorageResult<u64> {
        let scope = self.scope(realm, ADMIN)?;
        self.remove(ADMIN, async |conn| {
            Ok(delete_batch::<AdminEvents>(
                scoped::<AdminEvents>(scope).add(col(AdminEvents::Time).lt(at(before))),
                limit,
            )
            .run(conn)
            .await?
            .rows_affected())
        })
        .await
    }
}
