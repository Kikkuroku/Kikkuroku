use std::marker::PhantomData;

use async_trait::async_trait;
use sea_query::{Condition, Expr, ExprTrait, Order, Query};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sqlx::PgConnection;
use sqlx::postgres::PgRow;

use super::Surveying;
use crate::error::OpResult;
use crate::rows::{secret_json, value};
use crate::schema::{Cast, Derived, SecretTable, System};
use crate::sealing::{Purpose, RowKey, opened_text, sealed_text};
use crate::sql::{Run, secret_json as secret_to_json, update};

/// A column whose values hold secrets.
#[async_trait]
pub(crate) trait SecretColumn: Send + Sync {
    /// The rows after `after` in the order of their place in the table, at most `limit`, with
    /// their [`position`] and the column's value.
    async fn page(
        &self,
        tx: &mut PgConnection,
        after: Option<&str>,
        limit: u64,
    ) -> OpResult<Vec<PgRow>>;

    /// The value of `row` sealed anew, when `survey` finds a secret in it stored in the open or
    /// sealed with an older data key. Runs with `survey` as the operation's sealing.
    fn resealed(&self, row: &PgRow, survey: &Surveying) -> OpResult<Option<Expr>>;

    /// Stores `value` in the row at `position`.
    async fn write(&self, tx: &mut PgConnection, position: &str, value: Expr) -> OpResult<()>;
}

/// The place of a row [`SecretColumn::page`] read.
pub(crate) fn position(row: &PgRow) -> OpResult<String> {
    value(row, Derived::Position)
}

/// A JSON column of `T`, whose secrets seal as it serializes.
pub(crate) struct JsonColumn<C, T> {
    column: C,
    value: PhantomData<fn() -> T>,
}

impl<C, T> JsonColumn<C, T> {
    pub(crate) fn new(column: C) -> Self {
        Self {
            column,
            value: PhantomData,
        }
    }
}

#[async_trait]
impl<C: SecretTable, T: Serialize + DeserializeOwned + 'static> SecretColumn for JsonColumn<C, T> {
    async fn page(
        &self,
        tx: &mut PgConnection,
        after: Option<&str>,
        limit: u64,
    ) -> OpResult<Vec<PgRow>> {
        page(tx, self.column, after, limit).await
    }

    fn resealed(&self, row: &PgRow, survey: &Surveying) -> OpResult<Option<Expr>> {
        let stored: T = secret_json(row, self.column)?;
        survey
            .found_stale()
            .then(|| secret_to_json(self.column, &RowKey::read::<C>(row)?, &stored).map(Expr::val))
            .transpose()
    }

    async fn write(&self, tx: &mut PgConnection, position: &str, value: Expr) -> OpResult<()> {
        write(tx, self.column, position, value).await
    }
}

/// A text column holding one secret, or none.
pub(crate) struct TextColumn<C>(pub(crate) C);

#[async_trait]
impl<C: SecretTable> SecretColumn for TextColumn<C> {
    async fn page(
        &self,
        tx: &mut PgConnection,
        after: Option<&str>,
        limit: u64,
    ) -> OpResult<Vec<PgRow>> {
        page(tx, self.0, after, limit).await
    }

    fn resealed(&self, row: &PgRow, survey: &Surveying) -> OpResult<Option<Expr>> {
        let Some(stored) = value::<Option<String>>(row, self.0)? else {
            return Ok(None);
        };
        let place = RowKey::read::<C>(row)?;
        let secret = opened_text(Purpose::of(self.0, &place), stored)?;
        survey
            .found_stale()
            .then(|| sealed_text(Purpose::of(self.0, &place), &secret).map(Expr::val))
            .transpose()
    }

    async fn write(&self, tx: &mut PgConnection, position: &str, value: Expr) -> OpResult<()> {
        write(tx, self.0, position, value).await
    }
}

async fn page<C: SecretTable>(
    tx: &mut PgConnection,
    column: C,
    after: Option<&str>,
    limit: u64,
) -> OpResult<Vec<PgRow>> {
    let place = Expr::col((C::TABLE, System::Ctid));
    let query = Query::select()
        .expr_as(place.clone().cast_as(Cast::Text), Derived::Position)
        .column((C::TABLE, column))
        .columns(C::ROW_KEY.iter().map(|key| (C::TABLE, *key)))
        .from(C::TABLE)
        .and_where_option(after.map(|after| place.clone().gt(Expr::val(after).cast_as(Cast::Tid))))
        .order_by_expr(place, Order::Asc)
        .limit(limit)
        .to_owned();
    Ok(query.fetch_all(tx).await?)
}

async fn write<C: SecretTable>(
    tx: &mut PgConnection,
    column: C,
    position: &str,
    value: Expr,
) -> OpResult<()> {
    update(
        vec![(column, value)],
        Condition::all()
            .add(Expr::col((C::TABLE, System::Ctid)).eq(Expr::val(position).cast_as(Cast::Tid))),
    )
    .run(tx)
    .await?;
    Ok(())
}
