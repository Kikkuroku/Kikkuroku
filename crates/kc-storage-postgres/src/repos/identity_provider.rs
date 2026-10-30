use async_trait::async_trait;
use kc_model::{
    AdminRoleMapping, Alias, EntityKind, IdentityProvider, IdentityProviderConfig,
    IdentityProviderId, IdentityProviderMapper, IdentityProviderMapperId, IdpMapping,
    LoginVisibility, RealmContext, SyncMode,
};
use kc_storage::{
    IdentityProviderMapperRepository, IdentityProviderRepository, Page, StorageError, StorageResult,
};
use sea_query::{Condition, Expr, ExprTrait, Order};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgRow;

use crate::error::OpResult;
use crate::rows::{ensure, id, json, optional_id, parsed, touched, uuid, value};
use crate::schema::{
    FederatedIdentities, IdentityProviderMappers, IdentityProviders, UserGroupMemberships,
    UserRoleMappings,
};
use crate::sealing::{JsonColumn, SecretColumn};
use crate::sql::{
    Fields, Paged, Run, by_id, byte_order, col, contains_ignoring_case, count, has_rows, insert,
    json as to_json, scope_fields, scoped, select, update,
};
use crate::tx::{PgTenantTransaction, Scope};
use crate::vocabulary::message;

const KIND: EntityKind = EntityKind::IdentityProvider;

pub(super) fn secret_columns() -> Vec<Box<dyn SecretColumn>> {
    vec![Box::new(JsonColumn::<_, ProviderSettings>::new(
        IdentityProviders::Settings,
    ))]
}
const MAPPER: EntityKind = EntityKind::IdentityProviderMapper;

const PROVIDER_COLUMNS: [IdentityProviders; 8] = [
    IdentityProviders::TenantId,
    IdentityProviders::RealmId,
    IdentityProviders::Id,
    IdentityProviders::Alias,
    IdentityProviders::DisplayName,
    IdentityProviders::Settings,
    IdentityProviders::FirstBrokerLoginFlow,
    IdentityProviders::PostBrokerLoginFlow,
];

const MAPPER_COLUMNS: [IdentityProviderMappers; 6] = [
    IdentityProviderMappers::TenantId,
    IdentityProviderMappers::RealmId,
    IdentityProviderMappers::Id,
    IdentityProviderMappers::IdentityProvider,
    IdentityProviderMappers::Name,
    IdentityProviderMappers::Settings,
];

#[derive(Serialize, Deserialize)]
struct ProviderSettings {
    enabled: bool,
    trust_email: bool,
    store_token: bool,
    visibility: LoginVisibility,
    sync_mode: SyncMode,
    #[serde(default)]
    admin_roles: AdminRoleMapping,
    config: IdentityProviderConfig,
}

impl From<&IdentityProvider> for ProviderSettings {
    fn from(provider: &IdentityProvider) -> Self {
        Self {
            enabled: provider.enabled,
            trust_email: provider.trust_email,
            store_token: provider.store_token,
            visibility: provider.visibility,
            sync_mode: provider.sync_mode,
            admin_roles: provider.admin_roles,
            config: provider.config.clone(),
        }
    }
}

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

fn provider(row: &PgRow) -> OpResult<IdentityProvider> {
    let settings: ProviderSettings = json(row, IdentityProviders::Settings)?;
    Ok(IdentityProvider {
        id: id(row, IdentityProviders::Id)?,
        tenant_id: id(row, IdentityProviders::TenantId)?,
        realm_id: id(row, IdentityProviders::RealmId)?,
        alias: parsed(row, IdentityProviders::Alias)?,
        display_name: value(row, IdentityProviders::DisplayName)?,
        enabled: settings.enabled,
        trust_email: settings.trust_email,
        store_token: settings.store_token,
        visibility: settings.visibility,
        sync_mode: settings.sync_mode,
        admin_roles: settings.admin_roles,
        first_broker_login_flow: optional_id(row, IdentityProviders::FirstBrokerLoginFlow)?,
        post_broker_login_flow: optional_id(row, IdentityProviders::PostBrokerLoginFlow)?,
        config: settings.config,
    })
}

fn provider_fields(provider: &IdentityProvider) -> OpResult<Fields<IdentityProviders>> {
    Ok(vec![
        (IdentityProviders::Alias, Expr::val(provider.alias.as_str())),
        (
            IdentityProviders::DisplayName,
            Expr::val(provider.display_name.clone()),
        ),
        (
            IdentityProviders::Settings,
            Expr::val(to_json(&ProviderSettings::from(provider))?),
        ),
        (
            IdentityProviders::FirstBrokerLoginFlow,
            Expr::val(provider.first_broker_login_flow.map(uuid)),
        ),
        (
            IdentityProviders::PostBrokerLoginFlow,
            Expr::val(provider.post_broker_login_flow.map(uuid)),
        ),
    ])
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

fn providers(condition: Condition) -> sea_query::SelectStatement {
    select(&PROVIDER_COLUMNS).cond_where(condition).to_owned()
}

fn mappers(condition: Condition) -> sea_query::SelectStatement {
    select(&MAPPER_COLUMNS).cond_where(condition).to_owned()
}

/// Whether mappers or federated identities refer to the provider `alias`.
async fn alias_in_use(conn: &mut sqlx::PgConnection, scope: Scope, alias: &str) -> OpResult<bool> {
    let mapped = has_rows::<IdentityProviderMappers>(
        &mut *conn,
        scoped::<IdentityProviderMappers>(scope)
            .add(col(IdentityProviderMappers::IdentityProvider).eq(alias)),
    )
    .await?;
    let federated = has_rows::<FederatedIdentities>(
        &mut *conn,
        scoped::<FederatedIdentities>(scope)
            .add(col(FederatedIdentities::IdentityProvider).eq(alias)),
    )
    .await?;
    let granted = has_rows::<UserRoleMappings>(
        &mut *conn,
        scoped::<UserRoleMappings>(scope)
            .add(col(UserRoleMappings::OwnerIdentityProvider).eq(alias)),
    )
    .await?;
    let joined = has_rows::<UserGroupMemberships>(
        conn,
        scoped::<UserGroupMemberships>(scope)
            .add(col(UserGroupMemberships::OwnerIdentityProvider).eq(alias)),
    )
    .await?;
    Ok(mapped || federated || granted || joined)
}

#[async_trait]
impl IdentityProviderRepository for PgTenantTransaction {
    async fn create(&self, provider: IdentityProvider) -> StorageResult<IdentityProvider> {
        let scope = self.scope_of(&provider)?;
        self.write(KIND, async move |conn| {
            insert(
                [
                    scope_fields::<IdentityProviders>(scope),
                    vec![(IdentityProviders::Id, Expr::val(uuid(provider.id)))],
                    provider_fields(&provider)?,
                ]
                .concat(),
            )?
            .run(conn)
            .await?;
            Ok(provider)
        })
        .await
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: IdentityProviderId,
    ) -> StorageResult<Option<IdentityProvider>> {
        let scope = self.scope(realm, KIND)?;
        self.find_one(
            KIND,
            providers(by_id::<IdentityProviders>(scope, uuid(id))),
            provider,
        )
        .await
    }

    async fn get_by_alias(
        &self,
        realm: RealmContext,
        alias: &Alias,
    ) -> StorageResult<Option<IdentityProvider>> {
        let scope = self.scope(realm, KIND)?;
        let condition = scoped::<IdentityProviders>(scope)
            .add(col(IdentityProviders::Alias).eq(alias.as_str()));
        self.find_one(KIND, providers(condition), provider).await
    }

    async fn list(
        &self,
        realm: RealmContext,
        search: Option<&str>,
        page: Page,
    ) -> StorageResult<Vec<IdentityProvider>> {
        let scope = self.scope(realm, KIND)?;
        let condition = scoped::<IdentityProviders>(scope).add_option(search.map(|needle| {
            Condition::any()
                .add(contains_ignoring_case(
                    col(IdentityProviders::Alias),
                    needle,
                ))
                .add(contains_ignoring_case(
                    col(IdentityProviders::DisplayName),
                    needle,
                ))
        }));
        self.find_all(
            KIND,
            providers(condition)
                .order_by_expr(byte_order(col(IdentityProviders::Alias)), Order::Asc)
                .paged(page)
                .to_owned(),
            provider,
        )
        .await
    }

    async fn count(&self, realm: RealmContext) -> StorageResult<u64> {
        let scope = self.scope(realm, KIND)?;
        self.count_rows(
            KIND,
            count::<IdentityProviders>(scoped::<IdentityProviders>(scope)),
        )
        .await
    }

    async fn update(&self, provider: IdentityProvider) -> StorageResult<IdentityProvider> {
        let scope = self.scope_of(&provider)?;
        self.write(KIND, async move |conn| {
            let target = by_id::<IdentityProviders>(scope, uuid(provider.id));
            let stored = select(&[IdentityProviders::Alias])
                .cond_where(target.clone())
                .to_owned()
                .fetch_optional(&mut *conn)
                .await?
                .ok_or_else(|| StorageError::not_found(KIND, provider.id))?;
            let stored_alias: String = value(&stored, IdentityProviders::Alias)?;
            let blocked = stored_alias != provider.alias.as_str()
                && alias_in_use(&mut *conn, scope, &stored_alias).await?;
            ensure(!blocked, || {
                StorageError::constraint(KIND, message::ALIAS_IN_USE)
            })?;
            update(provider_fields(&provider)?, target)
                .run(conn)
                .await?;
            Ok(provider)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: IdentityProviderId) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.delete_rows::<IdentityProviders>(KIND, by_id::<IdentityProviders>(scope, uuid(id)))
            .await
    }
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
