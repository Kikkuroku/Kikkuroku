//! Whether row-level security holds for the role the store connects as.

use std::error::Error;
use std::fmt;

use kc_storage::{StorageError, StorageResult};
use sea_query::{Func, Iden, Query};
use sqlx::{PgPool, Row};

use crate::error::backend;
use crate::schema::{Derived, Function, Realms};
use crate::sql::Run;

/// The connected role is a superuser or has `BYPASSRLS`: PostgreSQL applies no row-level
/// security policy to it, so tenants are kept apart by the queries' predicates alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IsolationBypassed;

impl fmt::Display for IsolationBypassed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "the database role bypasses row-level security (it is a superuser or has \
             BYPASSRLS), so the database would not keep tenants apart",
        )
    }
}

impl Error for IsolationBypassed {}

/// Fails unless the policies of a tenant table apply to the connected role.
pub(crate) async fn verify(pool: &PgPool) -> StorageResult<()> {
    let mut conn = pool.acquire().await.map_err(backend)?;
    let active: bool = Query::select()
        .expr_as(
            Func::cust(Function::RowSecurityActive).arg(Realms::Table.to_string()),
            Derived::Result,
        )
        .to_owned()
        .fetch_one(&mut conn)
        .await
        .and_then(|row| row.try_get(Derived::Result.to_string().as_str()))
        .map_err(backend)?;
    if active {
        Ok(())
    } else {
        Err(StorageError::backend(IsolationBypassed))
    }
}
