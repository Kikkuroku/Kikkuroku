//! Building and running `sea-query` statements.

use std::collections::BTreeMap;
use std::future::Future;

use kc_model::Timestamp;
use kc_storage::Page;
use sea_query::{
    Asterisk, CommonTableExpression, Condition, DeleteStatement, Expr, ExprTrait, Func,
    FunctionCall, InsertStatement, LikeExpr, OnConflict, Order, PostgresQueryBuilder, Query,
    SelectStatement, UnionType, UpdateStatement, WithClause, WithQuery,
};
use sea_query_sqlx::SqlxBinder;
use serde::Serialize;
use sqlx::postgres::{PgQueryResult, PgRow};
use sqlx::{AssertSqlSafe, PgConnection, PgPool};
use uuid::Uuid;

use crate::error::{Failure, OpResult};
use crate::rows::result;
use crate::schema::{Derived, Function, Keyed, RealmTable, Table, Tree};
use crate::sealing::sealed_serde;
use crate::tx::Scope;
use crate::vocabulary::{depth, encoding, pattern, search};

/// Executes statements on a connection. The SQL is rendered before the returned future runs,
/// so the future only borrows the connection.
pub(crate) trait Run: SqlxBinder {
    fn run<'c>(
        &self,
        conn: &'c mut PgConnection,
    ) -> impl Future<Output = Result<PgQueryResult, sqlx::Error>> + Send + 'c {
        let (sql, values) = self.build_sqlx(PostgresQueryBuilder);
        sqlx::query_with(AssertSqlSafe(sql), values).execute(conn)
    }

    fn fetch_one<'c>(
        &self,
        conn: &'c mut PgConnection,
    ) -> impl Future<Output = Result<PgRow, sqlx::Error>> + Send + 'c {
        let (sql, values) = self.build_sqlx(PostgresQueryBuilder);
        sqlx::query_with(AssertSqlSafe(sql), values).fetch_one(conn)
    }

    fn fetch_optional<'c>(
        &self,
        conn: &'c mut PgConnection,
    ) -> impl Future<Output = Result<Option<PgRow>, sqlx::Error>> + Send + 'c {
        let (sql, values) = self.build_sqlx(PostgresQueryBuilder);
        sqlx::query_with(AssertSqlSafe(sql), values).fetch_optional(conn)
    }

    fn fetch_all<'c>(
        &self,
        conn: &'c mut PgConnection,
    ) -> impl Future<Output = Result<Vec<PgRow>, sqlx::Error>> + Send + 'c {
        let (sql, values) = self.build_sqlx(PostgresQueryBuilder);
        sqlx::query_with(AssertSqlSafe(sql), values).fetch_all(conn)
    }

    /// Runs the statement on its own connection of `pool`, outside any transaction.
    fn run_on_pool<'p>(
        &self,
        pool: &'p PgPool,
    ) -> impl Future<Output = Result<PgQueryResult, sqlx::Error>> + Send + 'p {
        let (sql, values) = self.build_sqlx(PostgresQueryBuilder);
        sqlx::query_with(AssertSqlSafe(sql), values).execute(pool)
    }
}

impl<S: SqlxBinder> Run for S {}

pub(crate) trait Paged {
    fn paged(&mut self, page: Page) -> &mut Self;
}

impl Paged for SelectStatement {
    fn paged(&mut self, page: Page) -> &mut Self {
        self.offset(u64::from(page.offset))
            .apply_if(page.limit, |select, limit| {
                select.limit(u64::from(limit));
            })
    }
}

/// A column qualified with its table.
pub(crate) fn col<T: Table>(column: T) -> Expr {
    Expr::col((T::TABLE, column))
}

/// The row value `(time, id)` keyset listings are ordered by.
pub(crate) fn position<T: Table>(time: T, id: T) -> Expr {
    Expr::tuple([col(time), col(id)])
}

/// A position as a row value, to compare with [`position`].
pub(crate) fn position_of(time: Timestamp, id: Uuid) -> Expr {
    Expr::tuple([Expr::val(time), Expr::val(id)])
}

/// `SELECT columns FROM T`.
pub(crate) fn select<T: Table>(columns: &[T]) -> SelectStatement {
    Query::select()
        .columns(columns.iter().map(|column| (T::TABLE, *column)))
        .from(T::TABLE)
        .to_owned()
}

/// `SELECT count(*) AS result FROM T WHERE condition`.
pub(crate) fn count<T: Table>(condition: Condition) -> SelectStatement {
    Query::select()
        .expr_as(Expr::col(Asterisk).count(), Derived::Result)
        .from(T::TABLE)
        .cond_where(condition)
        .to_owned()
}

/// Rows of `T` in the scope's realm.
pub(crate) fn scoped<T: RealmTable>(scope: Scope) -> Condition {
    Condition::all()
        .add(Expr::col((T::TABLE, T::TENANT_ID)).eq(scope.tenant))
        .add(Expr::col((T::TABLE, T::REALM_ID)).eq(scope.realm))
}

/// Rows of `T` in any realm of `tenant`.
pub(crate) fn tenant_wide<T: RealmTable>(tenant: Uuid) -> Condition {
    Condition::all().add(Expr::col((T::TABLE, T::TENANT_ID)).eq(tenant))
}

/// Column values of a row of `T`.
pub(crate) type Fields<T> = Vec<(T, Expr)>;

/// The tenant and realm columns of a new row of `T`.
pub(crate) fn scope_fields<T: RealmTable>(scope: Scope) -> Fields<T> {
    vec![
        (T::TENANT_ID, Expr::val(scope.tenant)),
        (T::REALM_ID, Expr::val(scope.realm)),
    ]
}

pub(crate) fn insert<T: Table>(
    fields: impl IntoIterator<Item = (T, Expr)>,
) -> OpResult<InsertStatement> {
    let (columns, values): (Vec<T>, Vec<Expr>) = fields.into_iter().unzip();
    Ok(Query::insert()
        .into_table(T::TABLE)
        .columns(columns)
        .values(values)?
        .to_owned())
}

pub(crate) fn update<T: Table>(fields: Fields<T>, target: Condition) -> UpdateStatement {
    Query::update()
        .table(T::TABLE)
        .values(fields)
        .cond_where(target)
        .to_owned()
}

pub(crate) fn delete<T: Table>(target: Condition) -> DeleteStatement {
    Query::delete()
        .from_table(T::TABLE)
        .cond_where(target)
        .to_owned()
}

/// Replaces the rows of the relation `T` whose `owner` columns hold the given ids; every row
/// lists the values of `columns`.
pub(crate) async fn replace_relation<T: RealmTable>(
    conn: &mut PgConnection,
    scope: Scope,
    owner: &[(T, Uuid)],
    columns: &[T],
    rows: impl IntoIterator<Item = Vec<Expr>>,
) -> OpResult<()> {
    replace_rows(
        conn,
        matching(scope, owner.iter().copied()),
        scope_fields::<T>(scope)
            .into_iter()
            .chain(owner.iter().map(|(column, id)| (*column, Expr::val(*id))))
            .collect(),
        columns,
        rows,
    )
    .await
}

/// Replaces the rows of the relation `T` owned by the scope's realm.
pub(crate) async fn replace_realm_relation<T: RealmTable>(
    conn: &mut PgConnection,
    scope: Scope,
    columns: &[T],
    rows: impl IntoIterator<Item = Vec<Expr>>,
) -> OpResult<()> {
    replace_rows(
        conn,
        scoped::<T>(scope),
        scope_fields::<T>(scope),
        columns,
        rows,
    )
    .await
}

async fn replace_rows<T: RealmTable>(
    conn: &mut PgConnection,
    target: Condition,
    keys: Fields<T>,
    columns: &[T],
    rows: impl IntoIterator<Item = Vec<Expr>>,
) -> OpResult<()> {
    delete::<T>(target).run(&mut *conn).await?;
    let (key_columns, key_values): (Vec<T>, Vec<Expr>) = keys.into_iter().unzip();
    let rows: Vec<Vec<Expr>> = rows.into_iter().collect();
    if rows.is_empty() {
        return Ok(());
    }
    rows.into_iter()
        .try_fold(
            Query::insert()
                .into_table(T::TABLE)
                .columns(key_columns.into_iter().chain(columns.iter().copied()))
                .to_owned(),
            |mut insert, row| {
                insert.values(key_values.iter().cloned().chain(row))?;
                Ok::<_, Failure>(insert)
            },
        )?
        .run(conn)
        .await?;
    Ok(())
}

/// Rows of `T` in the scope's realm with the given key values.
pub(crate) fn matching<T: RealmTable>(
    scope: Scope,
    keys: impl IntoIterator<Item = (T, Uuid)>,
) -> Condition {
    keys.into_iter()
        .fold(scoped::<T>(scope), |condition, (column, id)| {
            condition.add(col(column).eq(id))
        })
}

/// Inserts a row unless it conflicts with an existing one.
pub(crate) fn insert_new<T: Table>(
    fields: impl IntoIterator<Item = (T, Expr)>,
) -> OpResult<InsertStatement> {
    Ok(insert(fields)?
        .on_conflict(OnConflict::new().do_nothing().to_owned())
        .to_owned())
}

/// One-column relation rows holding the given ids.
pub(crate) fn id_rows<'a, K: Into<Uuid> + Copy + 'a>(
    ids: impl IntoIterator<Item = &'a K>,
) -> Vec<Vec<Expr>> {
    ids.into_iter()
        .map(|id| vec![Expr::val((*id).into())])
        .collect()
}

/// Two-column relation rows: the id and its value as JSON.
pub(crate) fn json_rows<K: Into<Uuid> + Copy, V: Serialize>(
    entries: &BTreeMap<K, V>,
) -> OpResult<Vec<Vec<Expr>>> {
    entries
        .iter()
        .map(|(id, value)| Ok(vec![Expr::val((*id).into()), Expr::val(json(value)?)]))
        .collect()
}

/// The row of `T` with `id` in the scope's realm.
pub(crate) fn by_id<T: Keyed>(scope: Scope, id: Uuid) -> Condition {
    scoped::<T>(scope).add(Expr::col((T::TABLE, T::ID)).eq(id))
}

/// Rows of `Inner` in the realm of the current `Outer` row whose columns equal the paired
/// `Outer` columns.
pub(crate) fn correlated<Inner: RealmTable, Outer: RealmTable>(
    pairs: impl IntoIterator<Item = (Inner, Outer)>,
) -> Condition {
    pairs.into_iter().fold(
        Condition::all()
            .add(
                Expr::col((Inner::TABLE, Inner::TENANT_ID))
                    .equals((Outer::TABLE, Outer::TENANT_ID)),
            )
            .add(
                Expr::col((Inner::TABLE, Inner::REALM_ID)).equals((Outer::TABLE, Outer::REALM_ID)),
            ),
        |condition, (inner, outer)| {
            condition.add(Expr::col((Inner::TABLE, inner)).equals((Outer::TABLE, outer)))
        },
    )
}

fn related<Inner: Table>(
    aggregate: FunctionCall,
    rows: Condition,
    empty: serde_json::Value,
) -> Expr {
    Func::coalesce([
        Expr::SubQuery(
            None,
            Box::new(
                Query::select()
                    .expr(aggregate)
                    .from(Inner::TABLE)
                    .cond_where(rows)
                    .to_owned()
                    .into(),
            ),
        ),
        Expr::val(empty),
    ])
    .into()
}

/// `key → value` of the `Inner` rows matching `rows`, as a JSON object.
pub(crate) fn map_where<Inner: Table>(key: Inner, value: impl Into<Expr>, rows: Condition) -> Expr {
    related::<Inner>(
        Func::cust(Function::JsonbObjectAgg)
            .arg(Expr::col((Inner::TABLE, key)))
            .arg(value),
        rows,
        serde_json::Value::Object(serde_json::Map::new()),
    )
}

/// The `member` column of the `Inner` rows matching `rows`, as a JSON array.
pub(crate) fn set_where<Inner: RealmTable>(member: Inner, rows: Condition) -> Expr {
    related::<Inner>(
        Func::cust(Function::JsonbAgg).arg(Expr::col((Inner::TABLE, member))),
        rows,
        serde_json::Value::Array(Vec::new()),
    )
}

/// The `member` column of `Inner` rows owned by the current `Outer` row, as a JSON array.
pub(crate) fn set_of<Inner: RealmTable, Outer: Keyed>(member: Inner, owner: Inner) -> Expr {
    set_where(member, correlated::<Inner, Outer>([(owner, Outer::ID)]))
}

/// `key → value` of `Inner` rows owned by the current `Outer` row, as a JSON object.
pub(crate) fn map_of<Inner: RealmTable, Outer: Keyed>(
    key: Inner,
    value: impl Into<Expr>,
    owner: Inner,
) -> Expr {
    related::<Inner>(
        Func::cust(Function::JsonbObjectAgg)
            .arg(Expr::col((Inner::TABLE, key)))
            .arg(value),
        correlated::<Inner, Outer>([(owner, Outer::ID)]),
        serde_json::Value::Object(serde_json::Map::new()),
    )
}

/// A JSON object of the given columns, keyed by column name.
pub(crate) fn row_object<T: RealmTable>(columns: impl IntoIterator<Item = T>) -> Expr {
    Func::cust(Function::JsonbBuildObject)
        .args(
            columns
                .into_iter()
                .flat_map(|column| [Expr::val(column.to_string()), Expr::col((T::TABLE, column))]),
        )
        .into()
}

/// Byte-wise ordering of a text column, independent of the database collation.
pub(crate) fn byte_order(column: impl Into<Expr>) -> Expr {
    Func::cust(Function::ConvertTo)
        .arg(column)
        .arg(encoding::UTF8)
        .into()
}

pub(crate) fn contains_ignoring_case(haystack: impl Into<Expr>, needle: &str) -> Expr {
    Expr::from(
        Func::cust(Function::Strpos)
            .arg(Func::lower(haystack.into()))
            .arg(Func::lower(Expr::val(needle))),
    )
    .gt(search::NOT_FOUND)
}

/// `LIKE` matching the texts that start with `prefix`.
pub(crate) fn starting_with(prefix: &str) -> LikeExpr {
    let escaped: String = prefix
        .chars()
        .flat_map(|c| {
            pattern::SPECIAL
                .contains(&c)
                .then_some(pattern::ESCAPE)
                .into_iter()
                .chain([c])
        })
        .collect();
    LikeExpr::new([escaped.as_str(), pattern::REST].concat()).escape(pattern::ESCAPE)
}

pub(crate) fn equals_ignoring_case(column: impl Into<Expr>, value: &str) -> Expr {
    Expr::from(Func::lower(column.into())).eq(Func::lower(Expr::val(value)))
}

/// `value` as JSON, its secrets sealed for the storage operation running.
pub(crate) fn json<T: Serialize>(value: &T) -> OpResult<sea_query::Value> {
    sealed_serde(sqlx::Error::Encode, || serde_json::to_value(value)).map(sea_query::Value::from)
}

/// `column = value`, where no value matches NULL.
pub(crate) fn equals_optional(column: Expr, value: Option<Uuid>) -> Expr {
    match value {
        None => column.is_null(),
        Some(value) => column.eq(value),
    }
}

/// The negation of [`equals_optional`] (`IS DISTINCT FROM`).
pub(crate) fn differs_optional(column: Expr, value: Option<Uuid>) -> Expr {
    match value {
        None => column.is_not_null(),
        Some(value) => column.clone().is_null().or(column.ne(value)),
    }
}

/// Whether a row of `T` matches `condition`.
pub(crate) async fn has_rows<T: Table>(
    conn: &mut PgConnection,
    condition: Condition,
) -> OpResult<bool> {
    result(
        &exists(
            Query::select()
                .column(Asterisk)
                .from(T::TABLE)
                .cond_where(condition)
                .to_owned(),
        )
        .fetch_one(conn)
        .await?,
    )
}

/// `column IN (values as JSON)`; `None` for no values, which restrict nothing.
pub(crate) fn json_in<'a, T: Serialize + 'a>(
    column: Expr,
    values: impl IntoIterator<Item = &'a T>,
) -> OpResult<Option<Expr>> {
    let values = values.into_iter().map(json).collect::<OpResult<Vec<_>>>()?;
    Ok((!values.is_empty()).then(|| column.is_in(values)))
}

/// `SELECT EXISTS (query) AS result`.
pub(crate) fn exists(query: SelectStatement) -> SelectStatement {
    Query::select()
        .expr_as(Expr::exists(query), Derived::Result)
        .to_owned()
}

/// Whether making `parent` the parent of `node` closes a cycle in the tree `T`.
pub(crate) async fn closes_cycle<T: Tree>(
    conn: &mut PgConnection,
    scope: Scope,
    parent: Option<Uuid>,
    node: Uuid,
) -> OpResult<bool> {
    match parent {
        None => Ok(false),
        Some(parent) => result(
            &is_ancestor_or_self::<T>(scope, parent, node)
                .fetch_one(conn)
                .await?,
        ),
    }
}

/// `start` and its ancestors with their distance from it, as the table [`Derived::Ancestors`].
fn ancestry<T: Tree>(scope: Scope, start: Uuid) -> WithClause {
    let ancestors = Query::select()
        .column((T::TABLE, T::ID))
        .column((T::TABLE, T::PARENT_ID))
        .expr_as(Expr::val(depth::START), Derived::Depth)
        .from(T::TABLE)
        .cond_where(by_id::<T>(scope, start))
        .union(
            UnionType::All,
            Query::select()
                .column((T::TABLE, T::ID))
                .column((T::TABLE, T::PARENT_ID))
                .expr_as(
                    Expr::col((Derived::Ancestors, Derived::Depth)).add(depth::STEP),
                    Derived::Depth,
                )
                .from(T::TABLE)
                .inner_join(
                    Derived::Ancestors,
                    Expr::col((T::TABLE, T::ID)).equals((Derived::Ancestors, T::PARENT_ID)),
                )
                .cond_where(scoped::<T>(scope))
                .to_owned(),
        )
        .to_owned();
    WithClause::new()
        .recursive(true)
        .cte(
            CommonTableExpression::new()
                .query(ancestors)
                .column(T::ID)
                .column(T::PARENT_ID)
                .column(Derived::Depth)
                .table_name(Derived::Ancestors)
                .to_owned(),
        )
        .to_owned()
}

/// Whether `node` is `start` or one of its ancestors.
fn is_ancestor_or_self<T: Tree>(scope: Scope, start: Uuid, node: Uuid) -> WithQuery {
    ancestry::<T>(scope, start).query(exists(
        Query::select()
            .column((Derived::Ancestors, T::ID))
            .from(Derived::Ancestors)
            .and_where(Expr::col((Derived::Ancestors, T::ID)).eq(node))
            .to_owned(),
    ))
}

/// The ids of the ancestors of `start`, nearest first.
pub(crate) fn ancestors<T: Tree>(scope: Scope, start: Uuid) -> WithQuery {
    ancestry::<T>(scope, start).query(
        Query::select()
            .column((Derived::Ancestors, T::ID))
            .from(Derived::Ancestors)
            .and_where(Expr::col((Derived::Ancestors, Derived::Depth)).gt(depth::START))
            .order_by((Derived::Ancestors, Derived::Depth), Order::Asc)
            .to_owned(),
    )
}
