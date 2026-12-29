use async_trait::async_trait;
use kc_model::{
    EntityKind, OutgoingEmail, OutgoingEmailId, OutgoingEvent, OutgoingEventId, RealmContext,
    Timestamp,
};
use kc_storage::{OutgoingEmailRepository, OutgoingEventRepository, StorageError, StorageResult};
use sea_query::{Expr, ExprTrait, Func, LockBehavior, LockType, Order, Query};
use sqlx::postgres::PgRow;

use crate::error::OpResult;
use crate::instant::StoredInstant;
use crate::rows::{
    affected, ensure, id, instant, json, next_version, parsed, result, signed, touched, unsigned,
    uuid, value,
};
use crate::schema::{Derived, OutgoingEmails as Table, OutgoingEvents as Events};
use crate::sealing::{Purpose, RowKey, SecretColumn, TextColumn, opened_text, sealed_text};
use crate::sql::{
    Run, at, by_id, col, delete, insert, json as to_json, scope_fields, select, tenant_wide, update,
};
use crate::tx::PgTenantTransaction;

const KIND: EntityKind = EntityKind::OutgoingEmail;

pub(super) fn secret_columns() -> Vec<Box<dyn SecretColumn>> {
    [Table::Subject, Table::TextBody, Table::HtmlBody]
        .into_iter()
        .map(|column| Box::new(TextColumn(column)) as Box<dyn SecretColumn>)
        .collect()
}
const EVENT_KIND: EntityKind = EntityKind::OutgoingEvent;

const COLUMNS: [Table; 12] = [
    Table::TenantId,
    Table::RealmId,
    Table::Id,
    Table::Recipient,
    Table::Subject,
    Table::TextBody,
    Table::HtmlBody,
    Table::Attempts,
    Table::NextAttemptAt,
    Table::LastError,
    Table::CreatedAt,
    Table::Version,
];

fn email(row: &PgRow) -> OpResult<OutgoingEmail> {
    let place = RowKey::read::<Table>(row)?;
    Ok(OutgoingEmail {
        id: id(row, Table::Id)?,
        tenant_id: id(row, Table::TenantId)?,
        realm_id: id(row, Table::RealmId)?,
        to: parsed(row, Table::Recipient)?,
        subject: opened_text(
            Purpose::of(Table::Subject, &place),
            value(row, Table::Subject)?,
        )?,
        text: opened_text(
            Purpose::of(Table::TextBody, &place),
            value(row, Table::TextBody)?,
        )?,
        html: opened_text(
            Purpose::of(Table::HtmlBody, &place),
            value(row, Table::HtmlBody)?,
        )?,
        attempts: unsigned(row, Table::Attempts)?,
        next_attempt_at: instant(row, Table::NextAttemptAt)?,
        last_error: value(row, Table::LastError)?,
        created_at: instant(row, Table::CreatedAt)?,
        version: unsigned(row, Table::Version)?,
    })
}

#[async_trait]
impl OutgoingEmailRepository for PgTenantTransaction {
    async fn enqueue(&self, email: OutgoingEmail) -> StorageResult<OutgoingEmail> {
        let scope = self.scope_of(&email)?;
        self.write(KIND, async move |conn| {
            let place = RowKey::of(&[&uuid(email.id)]);
            insert(
                [
                    scope_fields::<Table>(scope),
                    vec![
                        (Table::Id, Expr::val(uuid(email.id))),
                        (Table::Recipient, Expr::val(email.to.as_str())),
                        (
                            Table::Subject,
                            Expr::val(sealed_text(
                                Purpose::of(Table::Subject, &place),
                                &email.subject,
                            )?),
                        ),
                        (
                            Table::TextBody,
                            Expr::val(sealed_text(
                                Purpose::of(Table::TextBody, &place),
                                &email.text,
                            )?),
                        ),
                        (
                            Table::HtmlBody,
                            Expr::val(sealed_text(
                                Purpose::of(Table::HtmlBody, &place),
                                &email.html,
                            )?),
                        ),
                        (Table::Attempts, Expr::val(signed(email.attempts)?)),
                        (Table::NextAttemptAt, at(email.next_attempt_at)),
                        (Table::LastError, Expr::val(email.last_error.clone())),
                        (Table::CreatedAt, at(email.created_at)),
                        (Table::Version, Expr::val(signed(email.version)?)),
                    ],
                ]
                .concat(),
            )?
            .run(conn)
            .await?;
            Ok(email)
        })
        .await
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: OutgoingEmailId,
    ) -> StorageResult<Option<OutgoingEmail>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            select(&COLUMNS)
                .cond_where(by_id::<Table>(scope, uuid(id)))
                .to_owned()
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(email)
                .transpose()
        })
        .await
    }

    async fn due(&self, now: Timestamp, limit: usize) -> StorageResult<Vec<OutgoingEmail>> {
        let limit = u64::try_from(limit).unwrap_or(u64::MAX);
        self.read(KIND, async |conn| {
            select(&COLUMNS)
                .cond_where(
                    tenant_wide::<Table>(self.tenant_uuid())
                        .add(col(Table::NextAttemptAt).lte(at(now))),
                )
                .order_by(Table::NextAttemptAt, Order::Asc)
                .order_by(Table::Id, Order::Asc)
                .limit(limit)
                .lock_with_behavior(LockType::Update, LockBehavior::SkipLocked)
                .to_owned()
                .fetch_all(conn)
                .await?
                .iter()
                .map(email)
                .collect()
        })
        .await
    }

    async fn update(&self, email: OutgoingEmail) -> StorageResult<OutgoingEmail> {
        let scope = self.scope_of(&email)?;
        self.write(KIND, async move |conn| {
            let target = by_id::<Table>(scope, uuid(email.id));
            let stored = select(&COLUMNS)
                .cond_where(target.clone())
                .to_owned()
                .fetch_optional(&mut *conn)
                .await?
                .ok_or_else(|| StorageError::not_found(KIND, email.id))?;
            let stored = self::email(&stored)?;
            let stale = || StorageError::stale_version(KIND, email.id);
            ensure(stored.version == email.version, stale)?;
            let expected = signed(email.version)?;
            let updated = OutgoingEmail {
                attempts: email.attempts,
                next_attempt_at: email.next_attempt_at,
                last_error: email.last_error,
                version: next_version(email.version),
                ..stored
            };
            let result = update::<Table>(
                vec![
                    (Table::Attempts, Expr::val(signed(updated.attempts)?)),
                    (Table::NextAttemptAt, at(updated.next_attempt_at)),
                    (Table::LastError, Expr::val(updated.last_error.clone())),
                    (Table::Version, Expr::val(signed(updated.version)?)),
                ],
                target.add(col(Table::Version).eq(expected)),
            )
            .run(conn)
            .await?;
            touched(&result, stale)?;
            Ok(updated)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: OutgoingEmailId) -> StorageResult<bool> {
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
}

const EVENT_COLUMNS: [Events; 10] = [
    Events::TenantId,
    Events::RealmId,
    Events::Id,
    Events::Sink,
    Events::Event,
    Events::Attempts,
    Events::NextAttemptAt,
    Events::LastError,
    Events::CreatedAt,
    Events::Version,
];

fn event(row: &PgRow) -> OpResult<OutgoingEvent> {
    Ok(OutgoingEvent {
        id: id(row, Events::Id)?,
        tenant_id: id(row, Events::TenantId)?,
        realm_id: id(row, Events::RealmId)?,
        sink: parsed(row, Events::Sink)?,
        event: json(row, Events::Event)?,
        attempts: unsigned(row, Events::Attempts)?,
        next_attempt_at: instant(row, Events::NextAttemptAt)?,
        last_error: value(row, Events::LastError)?,
        created_at: instant(row, Events::CreatedAt)?,
        version: unsigned(row, Events::Version)?,
    })
}

#[async_trait]
impl OutgoingEventRepository for PgTenantTransaction {
    async fn enqueue(&self, event: OutgoingEvent) -> StorageResult<OutgoingEvent> {
        let scope = self.scope_of(&event)?;
        self.write(EVENT_KIND, async move |conn| {
            insert(
                [
                    scope_fields::<Events>(scope),
                    vec![
                        (Events::Id, Expr::val(uuid(event.id))),
                        (Events::Sink, Expr::val(event.sink.as_str())),
                        (Events::Event, Expr::val(to_json(&event.event)?)),
                        (Events::Attempts, Expr::val(signed(event.attempts)?)),
                        (Events::NextAttemptAt, at(event.next_attempt_at)),
                        (Events::LastError, Expr::val(event.last_error.clone())),
                        (Events::CreatedAt, at(event.created_at)),
                        (Events::Version, Expr::val(signed(event.version)?)),
                    ],
                ]
                .concat(),
            )?
            .run(conn)
            .await?;
            Ok(event)
        })
        .await
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: OutgoingEventId,
    ) -> StorageResult<Option<OutgoingEvent>> {
        let scope = self.scope(realm, EVENT_KIND)?;
        self.find_one(
            EVENT_KIND,
            select(&EVENT_COLUMNS)
                .cond_where(by_id::<Events>(scope, uuid(id)))
                .to_owned(),
            event,
        )
        .await
    }

    async fn due(&self, now: Timestamp, limit: usize) -> StorageResult<Vec<OutgoingEvent>> {
        let limit = u64::try_from(limit).unwrap_or(u64::MAX);
        self.find_all(
            EVENT_KIND,
            select(&EVENT_COLUMNS)
                .cond_where(
                    tenant_wide::<Events>(self.tenant_uuid())
                        .add(col(Events::NextAttemptAt).lte(at(now))),
                )
                .order_by(Events::NextAttemptAt, Order::Asc)
                .order_by(Events::Id, Order::Asc)
                .limit(limit)
                .lock_with_behavior(LockType::Update, LockBehavior::SkipLocked)
                .to_owned(),
            event,
        )
        .await
    }

    async fn update(&self, event: OutgoingEvent) -> StorageResult<OutgoingEvent> {
        let scope = self.scope_of(&event)?;
        self.write(EVENT_KIND, async move |conn| {
            let target = by_id::<Events>(scope, uuid(event.id));
            let stored = select(&EVENT_COLUMNS)
                .cond_where(target.clone())
                .to_owned()
                .fetch_optional(&mut *conn)
                .await?
                .ok_or_else(|| StorageError::not_found(EVENT_KIND, event.id))?;
            let stored = self::event(&stored)?;
            let stale = || StorageError::stale_version(EVENT_KIND, event.id);
            ensure(stored.version == event.version, stale)?;
            let expected = signed(event.version)?;
            let updated = OutgoingEvent {
                attempts: event.attempts,
                next_attempt_at: event.next_attempt_at,
                last_error: event.last_error,
                version: next_version(event.version),
                ..stored
            };
            let result = update::<Events>(
                vec![
                    (Events::Attempts, Expr::val(signed(updated.attempts)?)),
                    (Events::NextAttemptAt, at(updated.next_attempt_at)),
                    (Events::LastError, Expr::val(updated.last_error.clone())),
                    (Events::Version, Expr::val(signed(updated.version)?)),
                ],
                target.add(col(Events::Version).eq(expected)),
            )
            .run(conn)
            .await?;
            touched(&result, stale)?;
            Ok(updated)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: OutgoingEventId) -> StorageResult<bool> {
        let scope = self.scope(realm, EVENT_KIND)?;
        self.delete_rows::<Events>(EVENT_KIND, by_id::<Events>(scope, uuid(id)))
            .await
    }

    async fn oldest(&self) -> StorageResult<Option<Timestamp>> {
        let query = Query::select()
            .expr_as(Func::min(col(Events::CreatedAt)), Derived::Result)
            .from(Events::Table)
            .cond_where(tenant_wide::<Events>(self.tenant_uuid()))
            .to_owned();
        self.read(EVENT_KIND, async |conn| {
            let oldest: Option<StoredInstant> = result(&query.fetch_one(conn).await?)?;
            Ok(oldest.map(Timestamp::from))
        })
        .await
    }
}
