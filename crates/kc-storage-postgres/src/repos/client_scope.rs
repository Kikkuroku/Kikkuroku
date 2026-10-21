use async_trait::async_trait;
use kc_model::{
    ClientScope, ClientScopeId, ConsentScreen, EntityKind, ProtocolMappers, RealmContext, ScopeName,
};
use kc_storage::{ClientScopeRepository, StorageError, StorageResult};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgRow;
use sqlx::types::Json;

use super::replace_relation;
use crate::error::OpResult;
use crate::rows::{id, json, parsed, touched, uuid};
use crate::tx::PgTenantTransaction;

const KIND: EntityKind = EntityKind::ClientScope;

macro_rules! select {
    ($tail:literal) => {
        concat!(
            "SELECT s.tenant_id, s.realm_id, s.id, s.name, s.settings, \
                    COALESCE((SELECT jsonb_agg(m.role_id) FROM scope_role_mappings m \
                              WHERE m.tenant_id = s.tenant_id AND m.realm_id = s.realm_id AND m.scope_id = s.id), \
                             '[]') AS scope_mappings \
             FROM client_scopes s WHERE s.tenant_id = $1 AND s.realm_id = $2 ",
            $tail
        )
    };
}

const SCOPE_MAPPINGS: (&str, &str) = (
    "DELETE FROM scope_role_mappings WHERE tenant_id = $1 AND realm_id = $2 AND scope_id = $3",
    "INSERT INTO scope_role_mappings (tenant_id, realm_id, scope_id, role_id) \
     SELECT $1, $2, $3, value::uuid FROM jsonb_array_elements_text($4)",
);

#[derive(Serialize, Deserialize)]
struct Settings {
    description: Option<String>,
    consent_screen: ConsentScreen,
    include_in_token_scope: bool,
    protocol_mappers: ProtocolMappers,
}

impl From<&ClientScope> for Settings {
    fn from(scope: &ClientScope) -> Self {
        Self {
            description: scope.description.clone(),
            consent_screen: scope.consent_screen.clone(),
            include_in_token_scope: scope.include_in_token_scope,
            protocol_mappers: scope.protocol_mappers.clone(),
        }
    }
}

fn client_scope(row: &PgRow) -> OpResult<ClientScope> {
    let settings: Settings = json(row, "settings")?;
    Ok(ClientScope {
        id: id(row, "id")?,
        tenant_id: id(row, "tenant_id")?,
        realm_id: id(row, "realm_id")?,
        name: parsed(row, "name")?,
        description: settings.description,
        consent_screen: settings.consent_screen,
        include_in_token_scope: settings.include_in_token_scope,
        protocol_mappers: settings.protocol_mappers,
        scope_mappings: json(row, "scope_mappings")?,
    })
}

#[async_trait]
impl ClientScopeRepository for PgTenantTransaction {
    async fn create(&self, scope: ClientScope) -> StorageResult<ClientScope> {
        let realm = self.scope_of(&scope)?;
        self.write(KIND, async move |conn| {
            sqlx::query(
                "INSERT INTO client_scopes (tenant_id, realm_id, id, name, settings) VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(realm.tenant)
            .bind(realm.realm)
            .bind(uuid(scope.id))
            .bind(scope.name.as_str())
            .bind(Json(Settings::from(&scope)))
            .execute(&mut *conn)
            .await?;
            replace_relation(conn, SCOPE_MAPPINGS, realm, uuid(scope.id), &scope.scope_mappings).await?;
            Ok(scope)
        })
        .await
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: ClientScopeId,
    ) -> StorageResult<Option<ClientScope>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!("AND s.id = $3"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(uuid(id))
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(client_scope)
                .transpose()
        })
        .await
    }

    async fn get_by_name(
        &self,
        realm: RealmContext,
        name: &ScopeName,
    ) -> StorageResult<Option<ClientScope>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!("AND s.name = $3"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(name.as_str())
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(client_scope)
                .transpose()
        })
        .await
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<ClientScope>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!(r#"ORDER BY s.name COLLATE "C""#))
                .bind(scope.tenant)
                .bind(scope.realm)
                .fetch_all(conn)
                .await?
                .iter()
                .map(client_scope)
                .collect()
        })
        .await
    }

    async fn update(&self, scope: ClientScope) -> StorageResult<ClientScope> {
        let realm = self.scope_of(&scope)?;
        self.write(KIND, async move |conn| {
            let result = sqlx::query(
                "UPDATE client_scopes SET name = $4, settings = $5 WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
            )
            .bind(realm.tenant)
            .bind(realm.realm)
            .bind(uuid(scope.id))
            .bind(scope.name.as_str())
            .bind(Json(Settings::from(&scope)))
            .execute(&mut *conn)
            .await?;
            touched(&result, || StorageError::not_found(KIND, scope.id))?;
            replace_relation(conn, SCOPE_MAPPINGS, realm, uuid(scope.id), &scope.scope_mappings).await?;
            Ok(scope)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: ClientScopeId) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.remove(KIND, async |conn| {
            let result = sqlx::query(
                "DELETE FROM client_scopes WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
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
