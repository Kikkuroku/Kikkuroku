use async_trait::async_trait;
use kc_model::{CheckStatus, EntityKind, InstanceCheck, InstanceReport, Timestamp};
use kc_storage::{Access, InstanceReportRepository, StorageResult};
use sea_query::{Condition, Expr, ExprTrait, OnConflict, Order};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgRow;

use crate::error::OpResult;
use crate::rows::{id, instant, json, uuid};
use crate::schema::InstanceReports as Table;
use crate::sql::{Run, at, col, delete, insert, json as to_json, select};
use crate::tx::PgSystemTransaction;

const KIND: EntityKind = EntityKind::InstanceReport;

const COLUMNS: [Table; 3] = [Table::Instance, Table::ReportedAt, Table::Data];

/// What the `data` column holds of a report.
#[derive(Serialize, Deserialize)]
struct ReportData {
    version: String,
    started_at: Timestamp,
    checks: Vec<CheckData>,
}

#[derive(Serialize, Deserialize)]
struct CheckData {
    name: String,
    status: CheckStatus,
    detail: Option<String>,
}

impl From<&InstanceReport> for ReportData {
    fn from(report: &InstanceReport) -> Self {
        Self {
            version: report.version.clone(),
            started_at: report.started_at,
            checks: report
                .checks
                .iter()
                .map(|check| CheckData {
                    name: check.name.clone(),
                    status: check.status,
                    detail: check.detail.clone(),
                })
                .collect(),
        }
    }
}

fn report(row: &PgRow) -> OpResult<InstanceReport> {
    let data: ReportData = json(row, Table::Data)?;
    Ok(InstanceReport {
        instance: id(row, Table::Instance)?,
        version: data.version,
        started_at: data.started_at,
        reported_at: instant(row, Table::ReportedAt)?,
        checks: data
            .checks
            .into_iter()
            .map(|check| InstanceCheck {
                name: check.name,
                status: check.status,
                detail: check.detail,
            })
            .collect(),
    })
}

#[async_trait]
impl InstanceReportRepository for PgSystemTransaction {
    async fn put(&self, report: InstanceReport) -> StorageResult<()> {
        self.session
            .write(KIND, Access::Write, async move |conn| {
                insert([
                    (Table::Instance, Expr::val(uuid(report.instance))),
                    (Table::ReportedAt, at(report.reported_at)),
                    (Table::Data, Expr::val(to_json(&ReportData::from(&report))?)),
                ])?
                .on_conflict(
                    OnConflict::column(Table::Instance)
                        .update_columns([Table::ReportedAt, Table::Data])
                        .to_owned(),
                )
                .to_owned()
                .run(conn)
                .await?;
                Ok(())
            })
            .await
    }

    async fn list(&self, since: Timestamp) -> StorageResult<Vec<InstanceReport>> {
        self.session
            .read(KIND, async |conn| {
                select(&COLUMNS)
                    .cond_where(Condition::all().add(col(Table::ReportedAt).gte(at(since))))
                    .order_by(Table::Instance, Order::Asc)
                    .to_owned()
                    .fetch_all(conn)
                    .await?
                    .iter()
                    .map(report)
                    .collect()
            })
            .await
    }

    async fn purge(&self, before: Timestamp) -> StorageResult<u64> {
        self.session
            .write(KIND, Access::Delete, async move |conn| {
                Ok(
                    delete::<Table>(Condition::all().add(col(Table::ReportedAt).lt(at(before))))
                        .run(conn)
                        .await?
                        .rows_affected(),
                )
            })
            .await
    }
}
