use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::str::FromStr;

use kc_model::{Timestamp, ValidationError};
use kc_storage::StorageError;
use sea_query::Iden;
use serde::de::DeserializeOwned;
use sqlx::postgres::{PgQueryResult, PgRow};
use sqlx::types::Json;
use sqlx::{Decode, Postgres, Row, Type};
use url::Url;
use uuid::Uuid;

use crate::error::{Failure, OpResult};
use crate::instant::StoredInstant;
use crate::schema::{Derived, SecretTable};
use crate::sealing::{Purpose, RowKey, sealed_serde, sealed_serde_for};
use crate::vocabulary::VERSION_INCREMENT;

pub(crate) fn value<T>(row: &PgRow, column: impl Iden + Copy) -> OpResult<T>
where
    T: for<'r> Decode<'r, Postgres> + Type<Postgres>,
{
    Ok(row.try_get(column.to_string().as_str())?)
}

pub(crate) fn instant(row: &PgRow, column: impl Iden + Copy) -> OpResult<Timestamp> {
    value::<StoredInstant>(row, column).map(Timestamp::from)
}

pub(crate) fn optional_instant(
    row: &PgRow,
    column: impl Iden + Copy,
) -> OpResult<Option<Timestamp>> {
    value::<Option<StoredInstant>>(row, column).map(|stored| stored.map(Timestamp::from))
}

pub(crate) fn id<T: From<Uuid>>(row: &PgRow, column: impl Iden + Copy) -> OpResult<T> {
    value::<Uuid>(row, column).map(T::from)
}

pub(crate) fn optional_id<T: From<Uuid>>(
    row: &PgRow,
    column: impl Iden + Copy,
) -> OpResult<Option<T>> {
    value::<Option<Uuid>>(row, column).map(|id| id.map(T::from))
}

pub(crate) fn ids<T: From<Uuid> + Ord>(
    rows: &[PgRow],
    column: impl Iden + Copy,
) -> OpResult<BTreeSet<T>> {
    rows.iter().map(|row| id(row, column)).collect()
}

/// The ids of `value` in `rows`, grouped by the ids of `key`.
pub(crate) fn grouped_ids<K, V>(
    rows: &[PgRow],
    key: impl Iden + Copy,
    value: impl Iden + Copy,
) -> OpResult<BTreeMap<K, BTreeSet<V>>>
where
    K: From<Uuid> + Ord + Copy,
    V: From<Uuid> + Ord + Copy,
{
    let pairs: BTreeSet<(K, V)> = rows
        .iter()
        .map(|row| Ok((id(row, key)?, id(row, value)?)))
        .collect::<OpResult<_>>()?;
    let pairs: Vec<(K, V)> = pairs.into_iter().collect();
    Ok(pairs
        .chunk_by(|first, second| first.0 == second.0)
        .filter_map(|chunk| {
            chunk
                .first()
                .map(|(key, _)| (*key, chunk.iter().map(|(_, value)| *value).collect()))
        })
        .collect())
}

pub(crate) fn parsed<T: FromStr<Err = ValidationError>>(
    row: &PgRow,
    column: impl Iden + Copy,
) -> OpResult<T> {
    value::<String>(row, column)?
        .parse()
        .map_err(|error| decode_error(column, error))
}

pub(crate) fn optional_parsed<T: FromStr<Err = ValidationError>>(
    row: &PgRow,
    column: impl Iden + Copy,
) -> OpResult<Option<T>> {
    value::<Option<String>>(row, column)?
        .map(|raw| raw.parse())
        .transpose()
        .map_err(|error| decode_error(column, error))
}

pub(crate) fn converted<T>(row: &PgRow, column: impl Iden + Copy) -> OpResult<T>
where
    T: TryFrom<String>,
    T::Error: std::error::Error + Send + Sync + 'static,
{
    T::try_from(value::<String>(row, column)?).map_err(|error| decode_error(column, error))
}

pub(crate) fn url(row: &PgRow, column: impl Iden + Copy) -> OpResult<Url> {
    Url::parse(&value::<String>(row, column)?).map_err(|error| decode_error(column, error))
}

/// The JSON of `column`, its secrets opened for the storage operation running.
pub(crate) fn json<T: DeserializeOwned>(row: &PgRow, column: impl Iden + Copy) -> OpResult<T> {
    let stored = row
        .try_get::<Json<serde_json::Value>, _>(column.to_string().as_str())?
        .0;
    sealed_serde(sqlx::Error::Decode, || serde_json::from_value(stored))
}

/// The JSON of `column`, opening the secrets sealed for that column of `row`, which must hold
/// the columns of its key.
pub(crate) fn secret_json<C: SecretTable, T: DeserializeOwned>(
    row: &PgRow,
    column: C,
) -> OpResult<T> {
    let stored = row
        .try_get::<Json<serde_json::Value>, _>(column.to_string().as_str())?
        .0;
    let purpose = Purpose::of(column, &RowKey::read::<C>(row)?);
    sealed_serde_for(purpose, sqlx::Error::Decode, || {
        serde_json::from_value(stored)
    })
}

pub(crate) fn unsigned<T: TryFrom<i64>>(row: &PgRow, column: impl Iden + Copy) -> OpResult<T>
where
    T::Error: std::error::Error + Send + Sync + 'static,
{
    T::try_from(value::<i64>(row, column)?).map_err(|error| decode_error(column, error))
}

pub(crate) fn positive(row: &PgRow, column: impl Iden + Copy) -> OpResult<NonZeroU32> {
    NonZeroU32::try_from(unsigned::<u32>(row, column)?).map_err(|error| decode_error(column, error))
}

pub(crate) fn signed(value: impl Into<u64>) -> OpResult<i64> {
    i64::try_from(value.into()).map_err(|error| Failure::Sql(sqlx::Error::Encode(Box::new(error))))
}

/// The `result` column of a computed single-row query.
pub(crate) fn result<T>(row: &PgRow) -> OpResult<T>
where
    T: for<'r> Decode<'r, Postgres> + Type<Postgres>,
{
    value(row, Derived::Result)
}

pub(crate) fn count(row: &PgRow) -> OpResult<u64> {
    unsigned(row, Derived::Result)
}

/// The version after an optimistic-locking update.
pub(crate) const fn next_version(version: u64) -> u64 {
    version.saturating_add(VERSION_INCREMENT)
}

pub(crate) fn uuid(id: impl Into<Uuid>) -> Uuid {
    id.into()
}

/// `Ok` if the statement touched a row, `missing()` otherwise.
pub(crate) fn touched(
    result: &PgQueryResult,
    missing: impl FnOnce() -> StorageError,
) -> OpResult<()> {
    ensure(result.rows_affected() > 0, missing)
}

pub(crate) fn affected(result: &PgQueryResult) -> bool {
    result.rows_affected() > 0
}

pub(crate) fn ensure(condition: bool, violation: impl FnOnce() -> StorageError) -> OpResult<()> {
    condition.then_some(()).ok_or_else(|| violation().into())
}

pub(crate) fn decode_error(
    column: impl Iden + Copy,
    error: impl std::error::Error + Send + Sync + 'static,
) -> Failure {
    Failure::Sql(sqlx::Error::ColumnDecode {
        index: column.to_string(),
        source: Box::new(error),
    })
}
