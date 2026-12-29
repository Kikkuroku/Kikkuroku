use async_trait::async_trait;
use kc_model::{EntityKind, InstanceId, JobLease, JobName, Timestamp};
use kc_storage::{Access, JobLeaseRepository, StorageResult};
use sea_query::{Condition, Expr, ExprTrait, OnConflict, Order};
use sqlx::postgres::PgRow;

use crate::error::OpResult;
use crate::rows::{affected, id, instant, parsed, uuid};
use crate::schema::JobLeases as Table;
use crate::sql::{Run, at, col, delete, insert, select};
use crate::tx::PgSystemTransaction;

const KIND: EntityKind = EntityKind::JobLease;

const COLUMNS: [Table; 3] = [Table::Job, Table::Holder, Table::ExpiresAt];

fn lease(row: &PgRow) -> OpResult<JobLease> {
    Ok(JobLease {
        job: parsed(row, Table::Job)?,
        holder: id(row, Table::Holder)?,
        expires_at: instant(row, Table::ExpiresAt)?,
    })
}

fn of(job: &JobName) -> Condition {
    Condition::all().add(col(Table::Job).eq(job.as_str()))
}

#[async_trait]
impl JobLeaseRepository for PgSystemTransaction {
    /// One statement: the insert takes a free lease, and on conflict the update takes it only
    /// where the stored lease yields to the holder; a row comes back when it did.
    async fn acquire(&self, lease: JobLease, now: Timestamp) -> StorageResult<bool> {
        self.session
            .write(KIND, Access::Write, async move |conn| {
                let yields = Expr::col((Table::Table, Table::Holder))
                    .eq(uuid(lease.holder))
                    .or(Expr::col((Table::Table, Table::ExpiresAt)).lte(at(now)));
                let taken = insert([
                    (Table::Job, Expr::val(lease.job.as_str())),
                    (Table::Holder, Expr::val(uuid(lease.holder))),
                    (Table::ExpiresAt, at(lease.expires_at)),
                ])?
                .on_conflict(
                    OnConflict::column(Table::Job)
                        .update_columns([Table::Holder, Table::ExpiresAt])
                        .action_and_where(yields)
                        .to_owned(),
                )
                .returning_col(Table::Job)
                .to_owned()
                .fetch_optional(conn)
                .await?;
                Ok(taken.is_some())
            })
            .await
    }

    async fn get(&self, job: &JobName) -> StorageResult<Option<JobLease>> {
        self.session
            .read(KIND, async |conn| {
                select(&COLUMNS)
                    .cond_where(of(job))
                    .to_owned()
                    .fetch_optional(conn)
                    .await?
                    .as_ref()
                    .map(lease)
                    .transpose()
            })
            .await
    }

    async fn list(&self) -> StorageResult<Vec<JobLease>> {
        self.session
            .read(KIND, async |conn| {
                select(&COLUMNS)
                    .order_by(Table::Job, Order::Asc)
                    .to_owned()
                    .fetch_all(conn)
                    .await?
                    .iter()
                    .map(lease)
                    .collect()
            })
            .await
    }

    async fn release(&self, job: &JobName, holder: InstanceId) -> StorageResult<bool> {
        self.session
            .write(KIND, Access::Delete, async move |conn| {
                Ok(affected(
                    &delete::<Table>(of(job).add(col(Table::Holder).eq(uuid(holder))))
                        .run(conn)
                        .await?,
                ))
            })
            .await
    }
}
