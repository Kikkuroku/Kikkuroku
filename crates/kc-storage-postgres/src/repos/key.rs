use async_trait::async_trait;
use kc_model::{
    EntityKind, KeyMaterial, RealmContext, RealmKey, RealmKeyAlgorithm, RealmKeyId, X509Certificate,
};
use kc_storage::{KeyRepository, StorageError, StorageResult};
use sea_query::{Condition, Expr, ExprTrait, Order, SelectStatement};
use sqlx::postgres::PgRow;

use crate::error::OpResult;
use crate::rows::{ensure, id, instant, json, secret_json, uuid, value};
use crate::schema::RealmKeys as Table;
use crate::sealing::{JsonColumn, RowKey, SecretColumn};
use crate::sql::{
    Fields, Run, at, by_id, col, insert, json as to_json, scope_fields, scoped,
    secret_json as secret_to_json, select, update,
};
use crate::tx::PgTenantTransaction;
use crate::vocabulary::message;

const KIND: EntityKind = EntityKind::RealmKey;

pub(super) fn secret_columns() -> Vec<Box<dyn SecretColumn>> {
    vec![Box::new(JsonColumn::<_, KeyMaterial>::new(Table::Material))]
}

const COLUMNS: [Table; 10] = [
    Table::TenantId,
    Table::RealmId,
    Table::Id,
    Table::Kid,
    Table::Algorithm,
    Table::Status,
    Table::Priority,
    Table::Material,
    Table::Certificate,
    Table::CreatedAt,
];

fn key(row: &PgRow) -> OpResult<RealmKey> {
    Ok(RealmKey {
        id: id(row, Table::Id)?,
        tenant_id: id(row, Table::TenantId)?,
        realm_id: id(row, Table::RealmId)?,
        kid: value(row, Table::Kid)?,
        algorithm: json(row, Table::Algorithm)?,
        status: json(row, Table::Status)?,
        priority: value(row, Table::Priority)?,
        material: secret_json(row, Table::Material)?,
        certificate: value::<Option<String>>(row, Table::Certificate)?.map(X509Certificate::new),
        created_at: instant(row, Table::CreatedAt)?,
    })
}

/// The columns an update may change.
fn mutable_fields(key: &RealmKey) -> OpResult<Fields<Table>> {
    Ok(vec![
        (Table::Status, Expr::val(to_json(&key.status)?)),
        (Table::Priority, Expr::val(key.priority)),
        (Table::CreatedAt, at(key.created_at)),
    ])
}

fn certificate(key: &RealmKey) -> Option<&str> {
    key.certificate.as_ref().map(X509Certificate::as_str)
}

fn query(condition: Condition) -> SelectStatement {
    select(&COLUMNS).cond_where(condition).to_owned()
}

#[async_trait]
impl KeyRepository for PgTenantTransaction {
    async fn create(&self, key: RealmKey) -> StorageResult<RealmKey> {
        let scope = self.scope_of(&key)?;
        self.write(KIND, async move |conn| {
            insert(
                [
                    scope_fields::<Table>(scope),
                    vec![
                        (Table::Id, Expr::val(uuid(key.id))),
                        (Table::Kid, Expr::val(key.kid.as_str())),
                        (Table::Algorithm, Expr::val(to_json(&key.algorithm)?)),
                        (
                            Table::Material,
                            Expr::val(secret_to_json(
                                Table::Material,
                                &RowKey::of(&[&uuid(key.id)]),
                                &key.material,
                            )?),
                        ),
                        (Table::Certificate, Expr::val(certificate(&key))),
                    ],
                    mutable_fields(&key)?,
                ]
                .concat(),
            )?
            .run(conn)
            .await?;
            Ok(key)
        })
        .await
    }

    async fn get(&self, realm: RealmContext, id: RealmKeyId) -> StorageResult<Option<RealmKey>> {
        let scope = self.scope(realm, KIND)?;
        self.find_one(KIND, query(by_id::<Table>(scope, uuid(id))), key)
            .await
    }

    async fn get_by_kid(&self, realm: RealmContext, kid: &str) -> StorageResult<Option<RealmKey>> {
        let scope = self.scope(realm, KIND)?;
        self.find_one(
            KIND,
            query(scoped::<Table>(scope).add(col(Table::Kid).eq(kid))),
            key,
        )
        .await
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<RealmKey>> {
        let scope = self.scope(realm, KIND)?;
        self.find_all(
            KIND,
            query(scoped::<Table>(scope))
                .order_by((Table::Table, Table::Priority), Order::Desc)
                .order_by((Table::Table, Table::CreatedAt), Order::Desc)
                .order_by((Table::Table, Table::Id), Order::Asc)
                .to_owned(),
            key,
        )
        .await
    }

    async fn update(&self, key: RealmKey) -> StorageResult<RealmKey> {
        let scope = self.scope_of(&key)?;
        self.write(KIND, async move |conn| {
            let target = by_id::<Table>(scope, uuid(key.id));
            let stored = select(&[
                Table::Id,
                Table::Kid,
                Table::Algorithm,
                Table::Material,
                Table::Certificate,
            ])
            .cond_where(target.clone())
            .to_owned()
            .fetch_optional(&mut *conn)
            .await?
            .ok_or_else(|| StorageError::not_found(KIND, key.id))?;
            let unchanged = value::<String>(&stored, Table::Kid)? == key.kid
                && json::<RealmKeyAlgorithm>(&stored, Table::Algorithm)? == key.algorithm
                && secret_json::<_, KeyMaterial>(&stored, Table::Material)? == key.material
                && value::<Option<String>>(&stored, Table::Certificate)?.as_deref()
                    == certificate(&key);
            ensure(unchanged, || {
                StorageError::constraint(KIND, message::KEY_IMMUTABLE)
            })?;
            update(mutable_fields(&key)?, target).run(conn).await?;
            Ok(key)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: RealmKeyId) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.delete_rows::<Table>(KIND, by_id::<Table>(scope, uuid(id)))
            .await
    }
}
