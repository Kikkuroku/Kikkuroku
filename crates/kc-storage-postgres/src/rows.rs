use std::str::FromStr;

use kc_model::ValidationError;
use kc_storage::{Page, StorageError};
use serde::de::DeserializeOwned;
use sqlx::Row;
use sqlx::postgres::{PgQueryResult, PgRow};
use sqlx::types::Json;
use uuid::Uuid;

use crate::error::{Failure, OpResult};

pub(crate) fn id<T: From<Uuid>>(row: &PgRow, column: &str) -> OpResult<T> {
    Ok(row.try_get::<Uuid, _>(column)?.into())
}

pub(crate) fn optional_id<T: From<Uuid>>(row: &PgRow, column: &str) -> OpResult<Option<T>> {
    Ok(row.try_get::<Option<Uuid>, _>(column)?.map(T::from))
}

pub(crate) fn parsed<T: FromStr<Err = ValidationError>>(row: &PgRow, column: &str) -> OpResult<T> {
    row.try_get::<String, _>(column)?
        .parse()
        .map_err(|error: ValidationError| {
            Failure::Sql(sqlx::Error::ColumnDecode {
                index: column.to_owned(),
                source: Box::new(error),
            })
        })
}

pub(crate) fn json<T: DeserializeOwned>(row: &PgRow, column: &str) -> OpResult<T> {
    Ok(row.try_get::<Json<T>, _>(column)?.0)
}

pub(crate) fn uuid(id: impl Into<Uuid>) -> Uuid {
    id.into()
}

pub(crate) fn limit(page: Page) -> Option<i64> {
    page.limit.map(i64::from)
}

pub(crate) fn offset(page: Page) -> i64 {
    i64::from(page.offset)
}

/// `Ok` if the statement touched a row, `missing()` otherwise.
pub(crate) fn touched(
    result: &PgQueryResult,
    missing: impl FnOnce() -> StorageError,
) -> OpResult<()> {
    (result.rows_affected() > 0)
        .then_some(())
        .ok_or_else(|| missing().into())
}

pub(crate) fn count(row: &PgRow) -> OpResult<u64> {
    u64::try_from(row.try_get::<i64, _>(0)?)
        .map_err(|error| Failure::Sql(sqlx::Error::Decode(Box::new(error))))
}

pub(crate) fn ensure(condition: bool, violation: impl FnOnce() -> StorageError) -> OpResult<()> {
    condition.then_some(()).ok_or_else(|| violation().into())
}
