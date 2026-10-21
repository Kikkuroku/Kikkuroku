mod authentication;
mod client;
mod client_scope;
mod component;
mod consent;
mod credential;
mod ephemeral;
mod event;
mod federated_identity;
mod group;
mod identity_provider;
mod invitation;
mod key;
mod localization;
mod organization;
mod realm;
mod registration;
mod revocation;
mod role;
mod session;
mod tenant;
mod user;

use serde::Serialize;
use sqlx::PgConnection;
use sqlx::types::Json;
use uuid::Uuid;

use crate::error::OpResult;
use crate::tx::Scope;

/// Replaces the rows of a relation owned by `owner`. Both statements bind `$1` tenant, `$2`
/// realm and `$3` owner; `insert` also binds `$4`, the new rows as JSON.
async fn replace_relation(
    conn: &mut PgConnection,
    (delete, insert): (&'static str, &'static str),
    scope: Scope,
    owner: Uuid,
    rows: impl Serialize + Send + Sync,
) -> OpResult<()> {
    sqlx::query(delete)
        .bind(scope.tenant)
        .bind(scope.realm)
        .bind(owner)
        .execute(&mut *conn)
        .await?;
    sqlx::query(insert)
        .bind(scope.tenant)
        .bind(scope.realm)
        .bind(owner)
        .bind(Json(rows))
        .execute(&mut *conn)
        .await?;
    Ok(())
}
