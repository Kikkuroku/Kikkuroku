use async_trait::async_trait;
use kc_model::{
    EntityKind, ExtensionModule, ExtensionSettings, ModuleHash, ProviderId, RealmContext,
    RealmExtension, Timestamp,
};
use kc_storage::{ExtensionRepository, StorageError, StorageResult};
use sea_query::{Expr, ExprTrait, Func, Order, Query, SelectStatement};
use sqlx::PgConnection;
use sqlx::postgres::PgRow;

use crate::error::OpResult;
use crate::rows::{affected, id, instant, parsed, secret_json, touched, uuid, value};
use crate::schema::{Derived, ExtensionModules, Extensions, Function};
use crate::sealing::{JsonColumn, RowKey, SecretColumn};
use crate::sql::{
    Fields, Run, at, by_id, byte_order, col, count, delete, insert, insert_new, scope_fields,
    scoped, secret_json as secret_to_json, select, update,
};
use crate::tx::{PgTenantTransaction, Scope};

const KIND: EntityKind = EntityKind::Extension;
const MODULE: EntityKind = EntityKind::ExtensionModule;

pub(super) fn secret_columns() -> Vec<Box<dyn SecretColumn>> {
    vec![Box::new(JsonColumn::<_, ExtensionSettings>::new(
        Extensions::Settings,
    ))]
}

const COLUMNS: [Extensions; 9] = [
    Extensions::TenantId,
    Extensions::RealmId,
    Extensions::Id,
    Extensions::Name,
    Extensions::Module,
    Extensions::Enabled,
    Extensions::Settings,
    Extensions::CreatedAt,
    Extensions::UpdatedAt,
];

const MODULE_COLUMNS: [ExtensionModules; 5] = [
    ExtensionModules::TenantId,
    ExtensionModules::RealmId,
    ExtensionModules::Hash,
    ExtensionModules::Bytes,
    ExtensionModules::CreatedAt,
];

fn extension(row: &PgRow) -> OpResult<RealmExtension> {
    Ok(RealmExtension {
        id: id(row, Extensions::Id)?,
        tenant_id: id(row, Extensions::TenantId)?,
        realm_id: id(row, Extensions::RealmId)?,
        name: parsed(row, Extensions::Name)?,
        module: parsed(row, Extensions::Module)?,
        enabled: value(row, Extensions::Enabled)?,
        settings: secret_json(row, Extensions::Settings)?,
        created_at: instant(row, Extensions::CreatedAt)?,
        updated_at: instant(row, Extensions::UpdatedAt)?,
    })
}

fn module(row: &PgRow) -> OpResult<ExtensionModule> {
    Ok(ExtensionModule {
        tenant_id: id(row, ExtensionModules::TenantId)?,
        realm_id: id(row, ExtensionModules::RealmId)?,
        hash: parsed(row, ExtensionModules::Hash)?,
        bytes: value(row, ExtensionModules::Bytes)?,
        created_at: instant(row, ExtensionModules::CreatedAt)?,
    })
}

fn fields(extension: &RealmExtension) -> OpResult<Fields<Extensions>> {
    Ok(vec![
        (Extensions::Name, Expr::val(extension.name.as_str())),
        (Extensions::Module, Expr::val(extension.module.as_str())),
        (Extensions::Enabled, Expr::val(extension.enabled)),
        (
            Extensions::Settings,
            Expr::val(secret_to_json(
                Extensions::Settings,
                &RowKey::of(&[&uuid(extension.id)]),
                &extension.settings,
            )?),
        ),
        (Extensions::CreatedAt, at(extension.created_at)),
        (Extensions::UpdatedAt, at(extension.updated_at)),
    ])
}

fn named(scope: Scope, name: &ProviderId) -> sea_query::Condition {
    scoped::<Extensions>(scope).add(col(Extensions::Name).eq(name.as_str()))
}

/// The modules of `scope` no installation runs.
fn unused(scope: Scope) -> sea_query::Condition {
    let running = Query::select()
        .column((Extensions::Table, Extensions::Module))
        .from(Extensions::Table)
        .cond_where(scoped::<Extensions>(scope))
        .to_owned();
    scoped::<ExtensionModules>(scope).add(col(ExtensionModules::Hash).not_in_subquery(running))
}

/// The total length of the modules of `scope`, as `result`.
fn total_bytes(scope: Scope) -> SelectStatement {
    Query::select()
        .expr_as(
            Func::coalesce([
                Func::sum(Func::cust(Function::OctetLength).arg(col(ExtensionModules::Bytes)))
                    .into(),
                Expr::val(0_i64),
            ]),
            Derived::Result,
        )
        .from(ExtensionModules::Table)
        .cond_where(scoped::<ExtensionModules>(scope))
        .to_owned()
}

/// Deletes the modules of `scope` no installation runs.
async fn pruned(conn: &mut PgConnection, scope: Scope) -> OpResult<()> {
    delete::<ExtensionModules>(unused(scope)).run(conn).await?;
    Ok(())
}

#[async_trait]
impl ExtensionRepository for PgTenantTransaction {
    async fn create(&self, extension: RealmExtension) -> StorageResult<RealmExtension> {
        let scope = self.scope_of(&extension)?;
        self.write(KIND, async move |conn| {
            insert(
                [
                    scope_fields::<Extensions>(scope),
                    vec![(Extensions::Id, Expr::val(uuid(extension.id)))],
                    fields(&extension)?,
                ]
                .concat(),
            )?
            .run(conn)
            .await?;
            Ok(extension)
        })
        .await
    }

    async fn get_by_name(
        &self,
        realm: RealmContext,
        name: &ProviderId,
    ) -> StorageResult<Option<RealmExtension>> {
        let scope = self.scope(realm, KIND)?;
        self.find_one(
            KIND,
            select(&COLUMNS).cond_where(named(scope, name)).to_owned(),
            extension,
        )
        .await
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<RealmExtension>> {
        let scope = self.scope(realm, KIND)?;
        self.find_all(
            KIND,
            select(&COLUMNS)
                .cond_where(scoped::<Extensions>(scope))
                .order_by_expr(byte_order(col(Extensions::Name)), Order::Asc)
                .to_owned(),
            extension,
        )
        .await
    }

    async fn count(&self, realm: RealmContext) -> StorageResult<u64> {
        let scope = self.scope(realm, KIND)?;
        self.count_rows(KIND, count::<Extensions>(scoped::<Extensions>(scope)))
            .await
    }

    async fn update(&self, extension: RealmExtension) -> StorageResult<RealmExtension> {
        let scope = self.scope_of(&extension)?;
        self.write(KIND, async move |conn| {
            let result = update(
                fields(&extension)?,
                by_id::<Extensions>(scope, uuid(extension.id)),
            )
            .run(&mut *conn)
            .await?;
            touched(&result, || StorageError::not_found(KIND, extension.id))?;
            pruned(conn, scope).await?;
            Ok(extension)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, name: &ProviderId) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        let target = named(scope, name);
        self.write(KIND, async move |conn| {
            let deleted = affected(&delete::<Extensions>(target).run(&mut *conn).await?);
            pruned(conn, scope).await?;
            Ok(deleted)
        })
        .await
    }

    async fn put_module(&self, module: ExtensionModule) -> StorageResult<()> {
        let scope = self.scope_of(&module)?;
        self.write(MODULE, async move |conn| {
            insert_new(
                [
                    scope_fields::<ExtensionModules>(scope),
                    vec![
                        (ExtensionModules::Hash, Expr::val(module.hash.as_str())),
                        (ExtensionModules::Bytes, Expr::val(module.bytes)),
                        (ExtensionModules::CreatedAt, at(module.created_at)),
                    ],
                ]
                .concat(),
            )?
            .run(conn)
            .await?;
            Ok(())
        })
        .await
    }

    async fn get_module(
        &self,
        realm: RealmContext,
        hash: &ModuleHash,
    ) -> StorageResult<Option<ExtensionModule>> {
        let scope = self.scope(realm, MODULE)?;
        self.find_one(
            MODULE,
            select(&MODULE_COLUMNS)
                .cond_where(
                    scoped::<ExtensionModules>(scope)
                        .add(col(ExtensionModules::Hash).eq(hash.as_str())),
                )
                .to_owned(),
            module,
        )
        .await
    }

    async fn module_bytes(&self, realm: RealmContext) -> StorageResult<u64> {
        let scope = self.scope(realm, MODULE)?;
        self.count_rows(MODULE, total_bytes(scope)).await
    }

    async fn delete_unused_modules(
        &self,
        realm: RealmContext,
        stored_before: Timestamp,
    ) -> StorageResult<u64> {
        let scope = self.scope(realm, MODULE)?;
        self.write(MODULE, async move |conn| {
            let result = delete::<ExtensionModules>(
                unused(scope).add(col(ExtensionModules::CreatedAt).lt(at(stored_before))),
            )
            .run(conn)
            .await?;
            Ok(result.rows_affected())
        })
        .await
    }
}
