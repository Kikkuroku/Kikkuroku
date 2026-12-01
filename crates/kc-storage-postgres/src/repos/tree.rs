//! Walks up tables forming a tree through `parent_id`, and the turn their moves take.

use kc_storage::GuardKey;
use sea_query::{
    CommonTableExpression, Cycle, Expr, ExprTrait, Order, Query, UnionType, WithClause, WithQuery,
};
use sqlx::PgConnection;
use uuid::Uuid;

use super::guard::take_turn_on;
use crate::error::OpResult;
use crate::rows::{result, value};
use crate::schema::{Derived, Tree};
use crate::sql::{Run, by_id, exists, scoped, select};
use crate::tx::Scope;
use crate::vocabulary::depth;

/// Whether making `parent` the parent of `node` closes a cycle in the tree `T`. A node given
/// another parent first takes the turn of `key`, so of two concurrent moves in a tree the one
/// finishing second fails with a serialization failure instead of checking a tree the first
/// has changed.
pub(crate) async fn closes_cycle<T: Tree>(
    conn: &mut PgConnection,
    scope: Scope,
    key: GuardKey,
    parent: Option<Uuid>,
    node: Uuid,
) -> OpResult<bool> {
    let Some(parent) = parent else {
        return Ok(false);
    };
    if moves::<T>(&mut *conn, scope, parent, node).await? {
        take_turn_on(&mut *conn, scope.tenant, key).await?;
    }
    result(
        &is_ancestor_or_self::<T>(scope, parent, node)
            .fetch_one(conn)
            .await?,
    )
}

/// Whether the stored `node` has another parent than `parent`.
async fn moves<T: Tree>(
    conn: &mut PgConnection,
    scope: Scope,
    parent: Uuid,
    node: Uuid,
) -> OpResult<bool> {
    select(&[T::PARENT_ID])
        .cond_where(by_id::<T>(scope, node))
        .to_owned()
        .fetch_optional(conn)
        .await?
        .map(|stored| value::<Option<Uuid>>(&stored, T::PARENT_ID))
        .transpose()
        .map(|stored| stored.is_some_and(|stored| stored != Some(parent)))
}

/// `start` and its ancestors with their distance from it, as the table [`Derived::Ancestors`].
/// A walk that meets a node again marks that row as [`Derived::Looped`] and ends there.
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
        .cycle(Cycle::new_from_expr_set_using(
            Expr::col(T::ID),
            Derived::Looped,
            Derived::Walked,
        ))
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

/// The ids of the ancestors of `start`, nearest first, each once.
pub(crate) fn ancestors<T: Tree>(scope: Scope, start: Uuid) -> WithQuery {
    ancestry::<T>(scope, start).query(
        Query::select()
            .column((Derived::Ancestors, T::ID))
            .from(Derived::Ancestors)
            .and_where(Expr::col((Derived::Ancestors, Derived::Depth)).gt(depth::START))
            .and_where(Expr::col((Derived::Ancestors, Derived::Looped)).not())
            .order_by((Derived::Ancestors, Derived::Depth), Order::Asc)
            .to_owned(),
    )
}

#[cfg(test)]
mod tests {
    use sea_query::PostgresQueryBuilder;

    use super::*;
    use crate::schema::Groups;

    const CYCLE: &str = r#"CYCLE "id" SET "looped" USING "walked""#;

    #[test]
    fn walks_end_where_they_meet_a_node_again() {
        let scope = Scope {
            tenant: Uuid::nil(),
            realm: Uuid::nil(),
        };
        let walks = [
            ancestors::<Groups>(scope, Uuid::nil()).to_string(PostgresQueryBuilder),
            is_ancestor_or_self::<Groups>(scope, Uuid::nil(), Uuid::nil())
                .to_string(PostgresQueryBuilder),
        ];
        assert!(walks.iter().all(|sql| sql.contains(CYCLE)), "{walks:?}");
    }
}
