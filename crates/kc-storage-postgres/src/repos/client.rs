use async_trait::async_trait;
use kc_model::{
    Client, ClientAuthentication, ClientId, ClientIdentifier, ClientProtocol, EntityKind,
    ProtocolMappers, RealmContext, Timestamp,
};
use kc_storage::{ClientQuery, ClientRepository, Page, StorageError, StorageResult};
use serde::{Deserialize, Serialize};
use sqlx::postgres::{PgArguments, PgRow};
use sqlx::query::Query;
use sqlx::types::Json;
use sqlx::{PgConnection, Postgres};
use url::Url;

use super::replace_relation;
use crate::error::OpResult;
use crate::rows::{count, id, json, limit, offset, optional_id, parsed, touched, uuid};
use crate::tx::{PgTenantTransaction, Scope};

const KIND: EntityKind = EntityKind::Client;

macro_rules! select {
    ($tail:literal) => {
        concat!(
            "SELECT c.tenant_id, c.realm_id, c.id, c.client_id, c.settings, c.browser_flow, \
                    COALESCE((SELECT jsonb_object_agg(b.scope_id, b.binding) FROM client_scope_bindings b \
                              WHERE b.tenant_id = c.tenant_id AND b.realm_id = c.realm_id AND b.client_id = c.id), \
                             '{}') AS client_scopes, \
                    COALESCE((SELECT jsonb_agg(m.role_id) FROM client_role_scope_mappings m \
                              WHERE m.tenant_id = c.tenant_id AND m.realm_id = c.realm_id AND m.client_id = c.id), \
                             '[]') AS scope_mappings \
             FROM clients c WHERE c.tenant_id = $1 AND c.realm_id = $2 ",
            $tail
        )
    };
}

const SCOPE_BINDINGS: (&str, &str) = (
    "DELETE FROM client_scope_bindings WHERE tenant_id = $1 AND realm_id = $2 AND client_id = $3",
    "INSERT INTO client_scope_bindings (tenant_id, realm_id, client_id, scope_id, binding) \
     SELECT $1, $2, $3, key::uuid, value FROM jsonb_each($4)",
);

const SCOPE_MAPPINGS: (&str, &str) = (
    "DELETE FROM client_role_scope_mappings WHERE tenant_id = $1 AND realm_id = $2 AND client_id = $3",
    "INSERT INTO client_role_scope_mappings (tenant_id, realm_id, client_id, role_id) \
     SELECT $1, $2, $3, value::uuid FROM jsonb_array_elements_text($4)",
);

#[derive(Serialize, Deserialize)]
struct Settings {
    name: Option<String>,
    description: Option<String>,
    enabled: bool,
    authentication: ClientAuthentication,
    protocol: ClientProtocol,
    root_url: Option<Url>,
    home_url: Option<Url>,
    consent_required: bool,
    full_scope_allowed: bool,
    protocol_mappers: ProtocolMappers,
    revoked_before: Option<Timestamp>,
}

impl From<&Client> for Settings {
    fn from(client: &Client) -> Self {
        Self {
            name: client.name.clone(),
            description: client.description.clone(),
            enabled: client.enabled,
            authentication: client.authentication.clone(),
            protocol: client.protocol.clone(),
            root_url: client.root_url.clone(),
            home_url: client.home_url.clone(),
            consent_required: client.consent_required,
            full_scope_allowed: client.full_scope_allowed,
            protocol_mappers: client.protocol_mappers.clone(),
            revoked_before: client.revoked_before,
        }
    }
}

fn client(row: &PgRow) -> OpResult<Client> {
    let settings: Settings = json(row, "settings")?;
    Ok(Client {
        id: id(row, "id")?,
        tenant_id: id(row, "tenant_id")?,
        realm_id: id(row, "realm_id")?,
        client_id: parsed(row, "client_id")?,
        name: settings.name,
        description: settings.description,
        enabled: settings.enabled,
        authentication: settings.authentication,
        protocol: settings.protocol,
        root_url: settings.root_url,
        home_url: settings.home_url,
        consent_required: settings.consent_required,
        full_scope_allowed: settings.full_scope_allowed,
        client_scopes: json(row, "client_scopes")?,
        scope_mappings: json(row, "scope_mappings")?,
        protocol_mappers: settings.protocol_mappers,
        browser_flow: optional_id(row, "browser_flow")?,
        revoked_before: settings.revoked_before,
    })
}

/// Binds `$1`..`$6` in the column order of `clients`.
fn bind_client<'q>(
    query: Query<'q, Postgres, PgArguments>,
    client: &'q Client,
) -> Query<'q, Postgres, PgArguments> {
    query
        .bind(uuid(client.tenant_id))
        .bind(uuid(client.realm_id))
        .bind(uuid(client.id))
        .bind(client.client_id.as_str())
        .bind(Json(Settings::from(client)))
        .bind(client.browser_flow.map(uuid))
}

async fn replace_relations(conn: &mut PgConnection, scope: Scope, client: &Client) -> OpResult<()> {
    replace_relation(
        conn,
        SCOPE_BINDINGS,
        scope,
        uuid(client.id),
        &client.client_scopes,
    )
    .await?;
    replace_relation(
        conn,
        SCOPE_MAPPINGS,
        scope,
        uuid(client.id),
        &client.scope_mappings,
    )
    .await
}

#[async_trait]
impl ClientRepository for PgTenantTransaction {
    async fn create(&self, client: Client) -> StorageResult<Client> {
        let scope = self.scope_of(&client)?;
        self.write(KIND, async move |conn| {
            bind_client(
                sqlx::query(
                    "INSERT INTO clients (tenant_id, realm_id, id, client_id, settings, browser_flow) \
                     VALUES ($1, $2, $3, $4, $5, $6)",
                ),
                &client,
            )
            .execute(&mut *conn)
            .await?;
            replace_relations(conn, scope, &client).await?;
            Ok(client)
        })
        .await
    }

    async fn get(&self, realm: RealmContext, id: ClientId) -> StorageResult<Option<Client>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!("AND c.id = $3"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(uuid(id))
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(client)
                .transpose()
        })
        .await
    }

    async fn get_by_client_id(
        &self,
        realm: RealmContext,
        client_id: &ClientIdentifier,
    ) -> StorageResult<Option<Client>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!("AND c.client_id = $3"))
                .bind(scope.tenant)
                .bind(scope.realm)
                .bind(client_id.as_str())
                .fetch_optional(conn)
                .await?
                .as_ref()
                .map(client)
                .transpose()
        })
        .await
    }

    async fn search(
        &self,
        realm: RealmContext,
        query: &ClientQuery,
        page: Page,
    ) -> StorageResult<Vec<Client>> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            sqlx::query(select!(
                r#"AND ($3::text IS NULL OR strpos(lower(c.client_id), lower($3)) > 0)
                   ORDER BY c.client_id COLLATE "C" LIMIT $4 OFFSET $5"#
            ))
            .bind(scope.tenant)
            .bind(scope.realm)
            .bind(query.client_id.as_deref())
            .bind(limit(page))
            .bind(offset(page))
            .fetch_all(conn)
            .await?
            .iter()
            .map(client)
            .collect()
        })
        .await
    }

    async fn count(&self, realm: RealmContext) -> StorageResult<u64> {
        let scope = self.scope(realm, KIND)?;
        self.read(KIND, async |conn| {
            let row =
                sqlx::query("SELECT count(*) FROM clients WHERE tenant_id = $1 AND realm_id = $2")
                    .bind(scope.tenant)
                    .bind(scope.realm)
                    .fetch_one(conn)
                    .await?;
            count(&row)
        })
        .await
    }

    async fn update(&self, client: Client) -> StorageResult<Client> {
        let scope = self.scope_of(&client)?;
        self.write(KIND, async move |conn| {
            let result = bind_client(
                sqlx::query(
                    "UPDATE clients SET client_id = $4, settings = $5, browser_flow = $6 \
                     WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
                ),
                &client,
            )
            .execute(&mut *conn)
            .await?;
            touched(&result, || StorageError::not_found(KIND, client.id))?;
            replace_relations(conn, scope, &client).await?;
            Ok(client)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: ClientId) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.remove(KIND, async |conn| {
            let result = sqlx::query(
                "DELETE FROM clients WHERE tenant_id = $1 AND realm_id = $2 AND id = $3",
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
