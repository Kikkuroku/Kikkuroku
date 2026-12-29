use async_trait::async_trait;
use kc_model::{
    ClientInitialAccess, ClientInitialAccessId, EntityKind, RealmContext, SecretHash, Timestamp,
};
use kc_storage::{ClientInitialAccessRepository, StorageError, StorageResult};
use sea_query::{Condition, Expr, ExprTrait, Order};
use sqlx::postgres::PgRow;

use crate::error::OpResult;
use crate::rows::{
    decode_error, id, instant, optional_instant, positive, touched, unsigned, uuid, value,
};
use crate::schema::ClientInitialAccess as Table;
use crate::sql::{
    Fields, Run, at, by_id, col, delete_batch, insert, scope_fields, scoped, select, tenant_wide,
    update,
};
use crate::tx::PgTenantTransaction;

const KIND: EntityKind = EntityKind::ClientInitialAccess;

/// `remaining` of an access that allows no further registrations.
const EXHAUSTED: i64 = 0;

const COLUMNS: [Table; 8] = [
    Table::TenantId,
    Table::RealmId,
    Table::Id,
    Table::Secret,
    Table::CreatedAt,
    Table::ExpiresAt,
    Table::Count,
    Table::Remaining,
];

fn access(row: &PgRow) -> OpResult<ClientInitialAccess> {
    Ok(ClientInitialAccess {
        id: id(row, Table::Id)?,
        tenant_id: id(row, Table::TenantId)?,
        realm_id: id(row, Table::RealmId)?,
        secret: SecretHash::from_phc(value::<String>(row, Table::Secret)?)
            .map_err(|error| decode_error(Table::Secret, error))?,
        created_at: instant(row, Table::CreatedAt)?,
        expires_at: optional_instant(row, Table::ExpiresAt)?,
        count: positive(row, Table::Count)?,
        remaining: unsigned(row, Table::Remaining)?,
    })
}

fn fields(access: &ClientInitialAccess) -> Fields<Table> {
    vec![
        (Table::Secret, Expr::val(access.secret.as_phc())),
        (Table::CreatedAt, at(access.created_at)),
        (Table::ExpiresAt, at(access.expires_at)),
        (Table::Count, Expr::val(i64::from(access.count.get()))),
        (Table::Remaining, Expr::val(i64::from(access.remaining))),
    ]
}

fn query(condition: Condition) -> sea_query::SelectStatement {
    select(&COLUMNS).cond_where(condition).to_owned()
}

#[async_trait]
impl ClientInitialAccessRepository for PgTenantTransaction {
    async fn create(&self, access: ClientInitialAccess) -> StorageResult<ClientInitialAccess> {
        let scope = self.scope_of(&access)?;
        self.write(KIND, async move |conn| {
            insert(
                [
                    scope_fields::<Table>(scope),
                    vec![(Table::Id, Expr::val(uuid(access.id)))],
                    fields(&access),
                ]
                .concat(),
            )?
            .run(conn)
            .await?;
            Ok(access)
        })
        .await
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: ClientInitialAccessId,
    ) -> StorageResult<Option<ClientInitialAccess>> {
        let scope = self.scope(realm, KIND)?;
        self.find_one(KIND, query(by_id::<Table>(scope, uuid(id))), access)
            .await
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<ClientInitialAccess>> {
        let scope = self.scope(realm, KIND)?;
        self.find_all(
            KIND,
            query(scoped::<Table>(scope))
                .order_by((Table::Table, Table::CreatedAt), Order::Asc)
                .order_by((Table::Table, Table::Id), Order::Asc)
                .to_owned(),
            access,
        )
        .await
    }

    async fn update(&self, access: ClientInitialAccess) -> StorageResult<ClientInitialAccess> {
        let scope = self.scope_of(&access)?;
        self.write(KIND, async move |conn| {
            let result = update(fields(&access), by_id::<Table>(scope, uuid(access.id)))
                .run(conn)
                .await?;
            touched(&result, || StorageError::not_found(KIND, access.id))?;
            Ok(access)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: ClientInitialAccessId) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.delete_rows::<Table>(KIND, by_id::<Table>(scope, uuid(id)))
            .await
    }

    async fn purge(&self, now: Timestamp, limit: u64) -> StorageResult<u64> {
        self.remove(KIND, async |conn| {
            let spent = Condition::any()
                .add(col(Table::ExpiresAt).lte(at(now)))
                .add(col(Table::Remaining).eq(EXHAUSTED));
            Ok(
                delete_batch::<Table>(tenant_wide::<Table>(self.tenant_uuid()).add(spent), limit)
                    .run(conn)
                    .await?
                    .rows_affected(),
            )
        })
        .await
    }
}
