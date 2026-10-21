use async_trait::async_trait;
use kc_model::{
    Alias, EntityKind, IdentityProvider, IdentityProviderId, IdentityProviderMapper,
    IdentityProviderMapperId, LoginVisibility, ProviderId, RealmContext, StringMap, SyncMode,
};
use kc_storage::{
    IdentityProviderMapperRepository, IdentityProviderRepository, Page, StorageError, StorageResult,
};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use sqlx::postgres::PgRow;
use sqlx::types::Json;

use crate::error::OpResult;
use crate::rows::{count, ensure, id, json, limit, offset, optional_id, parsed, touched, uuid};
use crate::tx::PgTenantTransaction;

const KIND: EntityKind = EntityKind::IdentityProvider;
const MAPPER: EntityKind = EntityKind::IdentityProviderMapper;

macro_rules! select_provider {
    ($tail:literal) => {
        concat!(
            "SELECT tenant_id, realm_id, id, alias, settings, first_broker_login_flow, post_broker_login_flow \
             FROM identity_providers WHERE tenant_id = $1 AND realm_id = $2 ",
            $tail
        )
    };
}

macro_rules! select_mapper {
    ($tail:literal) => {
        concat!(
            "SELECT tenant_id, realm_id, id, identity_provider, name, settings \
             FROM identity_provider_mappers WHERE tenant_id = $1 AND realm_id = $2 ",
            $tail
        )
    };
}

#[derive(Serialize, Deserialize)]
struct ProviderSettings {
    display_name: Option<String>,
    provider: ProviderId,
    enabled: bool,
    trust_email: bool,
    store_token: bool,
    visibility: LoginVisibility,
    sync_mode: SyncMode,
    config: StringMap,
}

impl From<&IdentityProvider> for ProviderSettings {
    fn from(provider: &IdentityProvider) -> Self {
        Self {
            display_name: provider.display_name.clone(),
            provider: provider.provider.clone(),
            enabled: provider.enabled,
            trust_email: provider.trust_email,
            store_token: provider.store_token,
            visibility: provider.visibility,
            sync_mode: provider.sync_mode,
            config: provider.config.clone(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct MapperSettings {
    mapper: ProviderId,
    sync_mode: Option<SyncMode>,
    config: StringMap,
}

fn provider(row: &PgRow) -> OpResult<IdentityProvider> {
    let settings: ProviderSettings = json(row, "settings")?;
    Ok(IdentityProvider {
        id: id(row, "id")?,
        tenant_id: id(row, "tenant_id")?,
        realm_id: id(row, "realm_id")?,
        alias: parsed(row, "alias")?,
        display_name: settings.display_name,
        provider: settings.provider,
        enabled: settings.enabled,
        trust_email: settings.trust_email,
        store_token: settings.store_token,
        visibility: settings.visibility,
        sync_mode: settings.sync_mode,
        first_broker_login_flow: optional_id(row, "first_broker_login_flow")?,
        post_broker_login_flow: optional_id(row, "post_broker_login_flow")?,
        config: settings.config,
    })
}

fn mapper(row: &PgRow) -> OpResult<IdentityProviderMapper> {
    let settings: MapperSettings = json(row, "settings")?;
    Ok(IdentityProviderMapper {
        id: id(row, "id")?,
        tenant_id: id(row, "tenant_id")?,
        realm_id: id(row, "realm_id")?,
        identity_provider: parsed(row, "identity_provider")?,
        name: row.try_get("name")?,
        mapper: settings.mapper,
        sync_mode: settings.sync_mode,
        config: settings.config,
    })
}

fn mapper_settings(mapper: &IdentityProviderMapper) -> Json<MapperSettings> {
    Json(MapperSettings {
        mapper: mapper.mapper.clone(),
        sync_mode: mapper.sync_mode,
        config: mapper.config.clone(),
    })
}

#[async_trait]
impl IdentityProviderRepository for PgTenantTransaction {
    async fn create(&self, provider: IdentityProvider) -> StorageResult<IdentityProvider> {
        let scope = self.scope_of(&provider)?;
        self.write(KIND, async move |conn| {
            sqlx::query(
                "INSERT INTO identity_providers \
                 (tenant_id, realm_id, id, alias, settings, first_broker_login_flow, post_broker_login_flow) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(provider.id))
            .bind(provider.alias.as_str())
            .bind(Json(ProviderSettings::from(&provider)))
            .bind(provider.first_broker_login_flow.map(uuid))
            .bind(provider.post_broker_login_flow.map(uuid))
            .execute(conn)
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
        self.read(KIND, async |conn| {
            sqlx::query(select_provider!("AND id = $3"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(uuid(id))
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(provider)
                .transpose()
        })
        .await
    }

    async fn get_by_alias(
        &self,
        realm: RealmContext,
        alias: &Alias,
    ) -> StorageResult<Option<IdentityProvider>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select_provider!("AND alias = $3"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(alias.as_str())
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(provider)
                .transpose()
        })
        .await
    }

    async fn list(
        &self,
        realm: RealmContext,
        search: Option<&str>,
        page: Page,
    ) -> StorageResult<Vec<IdentityProvider>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select_provider!(
                r#"AND ($3::text IS NULL
                        OR strpos(lower(alias), lower($3)) > 0
                        OR strpos(lower(coalesce(settings->>'display_name', '')), lower($3)) > 0)
                   ORDER BY alias COLLATE "C" LIMIT $4 OFFSET $5"#
            ))
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(search)
            .bind(limit(page))
            .bind(offset(page))
            .fetch_all(conn)
            .await?
            .iter()
            .map(provider)
            .collect()
        })
        .await
    }

    async fn count(&self, realm: RealmContext) -> StorageResult<u64> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            let row = sqlx::query(
                "SELECT count(*) FROM identity_providers WHERE tenant_id = $1 AND realm_id = $2",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .fetch_one(conn)
            .await?;
            count(&row)
        })
        .await
    }

    async fn update(&self, provider: IdentityProvider) -> StorageResult<IdentityProvider> {
        let scope = self.scope_of(&provider)?;
        self.write(KIND, async move |conn| {
            let stored_alias: String =
                sqlx::query_scalar("SELECT alias FROM identity_providers WHERE tenant_id = $1 AND realm_id = $2 AND id = $3")
                    .bind(scope.tenant)
                    .bind(scope.realm)
                    .bind(uuid(provider.id))
                    .fetch_optional(&mut *conn)
                    .await?
                    .ok_or_else(|| StorageError::not_found(KIND, provider.id))?;
            let referenced: bool = sqlx::query_scalar(
                "SELECT $3 <> $4 AND (
                     EXISTS (SELECT 1 FROM identity_provider_mappers
                             WHERE tenant_id = $1 AND realm_id = $2 AND identity_provider = $3)
                     OR EXISTS (SELECT 1 FROM federated_identities
                                WHERE tenant_id = $1 AND realm_id = $2 AND identity_provider = $3))",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(&stored_alias)
            .bind(provider.alias.as_str())
            .fetch_one(&mut *conn)
            .await?;
            ensure(!referenced, || {
                StorageError::constraint(KIND, "the alias cannot change while mappers or federated identities use it")
            })?;
            sqlx::query(
                "UPDATE identity_providers SET alias = $4, settings = $5, first_broker_login_flow = $6, \
                 post_broker_login_flow = $7 WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(provider.id))
            .bind(provider.alias.as_str())
            .bind(Json(ProviderSettings::from(&provider)))
            .bind(provider.first_broker_login_flow.map(uuid))
            .bind(provider.post_broker_login_flow.map(uuid))
            .execute(&mut *conn)
            .await?;
            Ok(provider)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: IdentityProviderId) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.remove(KIND, async |conn| {
            let result = sqlx::query(
                "DELETE FROM identity_providers WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(id))
            .execute(conn)
            .await?;
            Ok(result.rows_affected() > 0)
        })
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
            sqlx::query(
                "INSERT INTO identity_provider_mappers (tenant_id, realm_id, id, identity_provider, name, settings) \
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(mapper.id))
            .bind(mapper.identity_provider.as_str())
            .bind(mapper.name.as_str())
            .bind(mapper_settings(&mapper))
            .execute(conn)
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
        self.read(MAPPER, async |conn| {
            sqlx::query(select_mapper!("AND id = $3"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(uuid(id))
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(mapper)
                .transpose()
        })
        .await
    }

    async fn list_for_provider(
        &self,
        realm: RealmContext,
        provider: &Alias,
    ) -> StorageResult<Vec<IdentityProviderMapper>> {
        let scope = self.scope(realm, MAPPER)?;
        self.read(MAPPER, async |conn| {
            sqlx::query(select_mapper!(
                r#"AND identity_provider = $3 ORDER BY name COLLATE "C""#
            ))
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(provider.as_str())
            .fetch_all(conn)
            .await?
            .iter()
            .map(mapper)
            .collect()
        })
        .await
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<IdentityProviderMapper>> {
        let scope = self.scope(realm, MAPPER)?;
        self.read(MAPPER, async |conn| {
            sqlx::query(select_mapper!(
                r#"ORDER BY identity_provider COLLATE "C", name COLLATE "C""#
            ))
            .bind(scope.tenant)
            .bind(scope.realm)
            .fetch_all(conn)
            .await?
            .iter()
            .map(mapper)
            .collect()
        })
        .await
    }

    async fn update(
        &self,
        mapper: IdentityProviderMapper,
    ) -> StorageResult<IdentityProviderMapper> {
        let scope = self.scope_of(&mapper)?;
        self.write(MAPPER, async move |conn| {
            let result = sqlx::query(
                "UPDATE identity_provider_mappers SET identity_provider = $4, name = $5, settings = $6 \
                 WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
            )
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(uuid(mapper.id))
            .bind(mapper.identity_provider.as_str())
            .bind(mapper.name.as_str())
            .bind(mapper_settings(&mapper))
            .execute(conn)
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
        self.remove(MAPPER, async |conn| {
            let result =
                sqlx::query("DELETE FROM identity_provider_mappers WHERE tenant_id = $1 AND realm_id = $2 AND id = $3")
                    .bind(scope.tenant)
                    .bind(scope.realm)
                    .bind(uuid(id))
                    .execute(conn)
                    .await?;
            Ok(result.rows_affected() > 0)
        })
        .await
    }
}
