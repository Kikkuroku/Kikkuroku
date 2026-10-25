use async_trait::async_trait;
use kc_model::{EntityKind, OutgoingEmail, OutgoingEmailId, RealmContext, Timestamp};
use kc_storage::{OutgoingEmailRepository, StorageError, StorageResult};
use sea_query::{Expr, ExprTrait, Order};
use sqlx::postgres::PgRow;

use crate::error::OpResult;
use crate::rows::{
    affected, ensure, id, next_version, parsed, signed, touched, unsigned, uuid, value,
};
use crate::schema::OutgoingEmails as Table;
use crate::sql::{Run, by_id, col, delete, insert, scope_fields, select, tenant_wide, update};
use crate::tx::PgTenantTransaction;

const KIND: EntityKind = EntityKind::OutgoingEmail;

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
    Ok(OutgoingEmail {
        id: id(row, Table::Id)?,
        tenant_id: id(row, Table::TenantId)?,
        realm_id: id(row, Table::RealmId)?,
        to: parsed(row, Table::Recipient)?,
        subject: value(row, Table::Subject)?,
        text: value(row, Table::TextBody)?,
        html: value(row, Table::HtmlBody)?,
        attempts: unsigned(row, Table::Attempts)?,
        next_attempt_at: value(row, Table::NextAttemptAt)?,
        last_error: value(row, Table::LastError)?,
        created_at: value(row, Table::CreatedAt)?,
        version: unsigned(row, Table::Version)?,
    })
}

#[async_trait]
impl OutgoingEmailRepository for PgTenantTransaction {
    async fn enqueue(&self, email: OutgoingEmail) -> StorageResult<OutgoingEmail> {
        let scope = self.scope_of(&email)?;
        self.write(KIND, async move |conn| {
            insert(
                [
                    scope_fields::<Table>(scope),
                    vec![
                        (Table::Id, Expr::val(uuid(email.id))),
                        (Table::Recipient, Expr::val(email.to.as_str())),
                        (Table::Subject, Expr::val(email.subject.as_str())),
                        (Table::TextBody, Expr::val(email.text.as_str())),
                        (Table::HtmlBody, Expr::val(email.html.as_str())),
                        (Table::Attempts, Expr::val(signed(email.attempts)?)),
                        (Table::NextAttemptAt, Expr::val(email.next_attempt_at)),
                        (Table::LastError, Expr::val(email.last_error.clone())),
                        (Table::CreatedAt, Expr::val(email.created_at)),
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
                        .add(col(Table::NextAttemptAt).lte(now)),
                )
                .order_by(Table::NextAttemptAt, Order::Asc)
                .order_by(Table::Id, Order::Asc)
                .limit(limit)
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
                    (Table::NextAttemptAt, Expr::val(updated.next_attempt_at)),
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
