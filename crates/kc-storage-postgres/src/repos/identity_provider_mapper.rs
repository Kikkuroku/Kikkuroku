use async_trait::async_trait;
use kc_model::{
    Alias, EntityKind, IdentityProviderMapper, IdentityProviderMapperId, IdpMapping, RealmContext,
    SyncMode,
};
use kc_storage::{IdentityProviderMapperRepository, StorageError, StorageResult};
use sea_query::{Condition, Expr, ExprTrait, Order};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgRow;

use crate::error::OpResult;
use crate::rows::{id, json, parsed, touched, uuid};
use crate::schema::IdentityProviderMappers;
use crate::sql::{
    Fields, Run, by_id, byte_order, col, insert, json as to_json, scope_fields, scoped, select,
    update,
};
use crate::tx::PgTenantTransaction;

const MAPPER: EntityKind = EntityKind::IdentityProviderMapper;

const MAPPER_COLUMNS: [IdentityProviderMappers; 6] = [
    IdentityProviderMappers::TenantId,
    IdentityProviderMappers::RealmId,
    IdentityProviderMappers::Id,
    IdentityProviderMappers::IdentityProvider,
    IdentityProviderMappers::Name,
    IdentityProviderMappers::Settings,
];

#[derive(Serialize, Deserialize)]
struct MapperSettings {
    mapping: IdpMapping,
    sync_mode: Option<SyncMode>,
}

impl From<&IdentityProviderMapper> for MapperSettings {
    fn from(mapper: &IdentityProviderMapper) -> Self {
        Self {
            mapping: mapper.mapping.clone(),
            sync_mode: mapper.sync_mode,
        }
    }
}

fn mapper(row: &PgRow) -> OpResult<IdentityProviderMapper> {
    let settings: MapperSettings = json(row, IdentityProviderMappers::Settings)?;
    Ok(IdentityProviderMapper {
        id: id(row, IdentityProviderMappers::Id)?,
        tenant_id: id(row, IdentityProviderMappers::TenantId)?,
        realm_id: id(row, IdentityProviderMappers::RealmId)?,
        identity_provider: parsed(row, IdentityProviderMappers::IdentityProvider)?,
        name: parsed(row, IdentityProviderMappers::Name)?,
        mapping: settings.mapping,
        sync_mode: settings.sync_mode,
    })
}

fn mapper_fields(mapper: &IdentityProviderMapper) -> OpResult<Fields<IdentityProviderMappers>> {
    Ok(vec![
        (
            IdentityProviderMappers::IdentityProvider,
            Expr::val(mapper.identity_provider.as_str()),
        ),
        (
            IdentityProviderMappers::Name,
            Expr::val(mapper.name.as_str()),
        ),
        (
            IdentityProviderMappers::Settings,
            Expr::val(to_json(&MapperSettings::from(mapper))?),
        ),
    ])
}

fn mappers(condition: Condition) -> sea_query::SelectStatement {
    select(&MAPPER_COLUMNS).cond_where(condition).to_owned()
}

#[async_trait]
impl IdentityProviderMapperRepository for PgTenantTransaction {
    async fn create(
        &self,
        mapper: IdentityProviderMapper,
    ) -> StorageResult<IdentityProviderMapper> {
        let scope = self.scope_of(&mapper)?;
        self.write(MAPPER, async move |conn| {
            insert(
                [
                    scope_fields::<IdentityProviderMappers>(scope),
                    vec![(IdentityProviderMappers::Id, Expr::val(uuid(mapper.id)))],
                    mapper_fields(&mapper)?,
                ]
                .concat(),
            )?
            .run(conn)
            .await?;
            Ok(mapper)
        })
        .await
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: IdentityProviderMapperId,
    ) -> StorageResult<Option<IdentityProviderMapper>> {
        let scope = self.scope(realm, MAPPER)?;
        self.find_one(
            MAPPER,
            mappers(by_id::<IdentityProviderMappers>(scope, uuid(id))),
            mapper,
        )
        .await
    }

    async fn list_for_provider(
        &self,
        realm: RealmContext,
        provider: &Alias,
    ) -> StorageResult<Vec<IdentityProviderMapper>> {
        let scope = self.scope(realm, MAPPER)?;
        let condition = scoped::<IdentityProviderMappers>(scope)
            .add(col(IdentityProviderMappers::IdentityProvider).eq(provider.as_str()));
        self.find_all(
            MAPPER,
            mappers(condition)
                .order_by_expr(byte_order(col(IdentityProviderMappers::Name)), Order::Asc)
                .to_owned(),
            mapper,
        )
        .await
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<IdentityProviderMapper>> {
        let scope = self.scope(realm, MAPPER)?;
        self.find_all(
            MAPPER,
            mappers(scoped::<IdentityProviderMappers>(scope))
                .order_by_expr(
                    byte_order(col(IdentityProviderMappers::IdentityProvider)),
                    Order::Asc,
                )
                .order_by_expr(byte_order(col(IdentityProviderMappers::Name)), Order::Asc)
                .to_owned(),
            mapper,
        )
        .await
    }

    async fn update(
        &self,
        mapper: IdentityProviderMapper,
    ) -> StorageResult<IdentityProviderMapper> {
        let scope = self.scope_of(&mapper)?;
        self.write(MAPPER, async move |conn| {
            let result = update(
                mapper_fields(&mapper)?,
                by_id::<IdentityProviderMappers>(scope, uuid(mapper.id)),
            )
            .run(conn)
            .await?;
            touched(&result, || StorageError::not_found(MAPPER, mapper.id))?;
            Ok(mapper)
        })
        .await
    }

    async fn delete(
        &self,
        realm: RealmContext,
        id: IdentityProviderMapperId,
    ) -> StorageResult<bool> {
        let scope = self.scope(realm, MAPPER)?;
        self.delete_rows::<IdentityProviderMappers>(
            MAPPER,
            by_id::<IdentityProviderMappers>(scope, uuid(id)),
        )
        .await
    }
}
