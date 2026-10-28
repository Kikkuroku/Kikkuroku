use async_trait::async_trait;
use kc_model::{
    Client, ClientAuthentication, ClientId, ClientIdentifier, ClientProtocol, ClientRegistration,
    EntityKind, ProtocolMappers, RealmContext, Timestamp,
};
use kc_storage::{ClientQuery, ClientRepository, Page, StorageError, StorageResult};
use sea_query::extension::postgres::PgExpr;
use sea_query::{Condition, Expr, ExprTrait, Iden, Order, SelectStatement};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use sqlx::postgres::PgRow;
use url::Url;

use crate::error::OpResult;
use crate::rows::{id, json, optional_id, parsed, touched, uuid};
use crate::schema::{ClientRoleScopeMappings, ClientScopeBindings, Clients};
use crate::sql::{
    Fields, Paged, Run, by_id, byte_order, col, contains_ignoring_case, count, id_rows, insert,
    json as to_json, json_rows, map_of, replace_relation, scope_fields, scoped, select, set_of,
    update,
};
use crate::tx::{PgTenantTransaction, Scope};
use crate::vocabulary::client_settings;

const KIND: EntityKind = EntityKind::Client;

const COLUMNS: [Clients; 6] = [
    Clients::TenantId,
    Clients::RealmId,
    Clients::Id,
    Clients::ClientId,
    Clients::Settings,
    Clients::BrowserFlow,
];

#[derive(Debug, Clone, Copy, Iden)]
enum Computed {
    ClientScopes,
    ScopeMappings,
}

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
    #[serde(default)]
    registration: Option<ClientRegistration>,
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
            registration: client.registration.clone(),
        }
    }
}

fn client(row: &PgRow) -> OpResult<Client> {
    let settings: Settings = json(row, Clients::Settings)?;
    Ok(Client {
        id: id(row, Clients::Id)?,
        tenant_id: id(row, Clients::TenantId)?,
        realm_id: id(row, Clients::RealmId)?,
        client_id: parsed(row, Clients::ClientId)?,
        name: settings.name,
        description: settings.description,
        enabled: settings.enabled,
        authentication: settings.authentication,
        protocol: settings.protocol,
        root_url: settings.root_url,
        home_url: settings.home_url,
        consent_required: settings.consent_required,
        full_scope_allowed: settings.full_scope_allowed,
        client_scopes: json(row, Computed::ClientScopes)?,
        scope_mappings: json(row, Computed::ScopeMappings)?,
        protocol_mappers: settings.protocol_mappers,
        browser_flow: optional_id(row, Clients::BrowserFlow)?,
        revoked_before: settings.revoked_before,
        registration: settings.registration,
    })
}

fn fields(client: &Client) -> OpResult<Fields<Clients>> {
    Ok(vec![
        (Clients::ClientId, Expr::val(client.client_id.as_str())),
        (
            Clients::Settings,
            Expr::val(to_json(&Settings::from(client))?),
        ),
        (
            Clients::BrowserFlow,
            Expr::val(client.browser_flow.map(uuid)),
        ),
    ])
}

fn query(condition: Condition) -> SelectStatement {
    select(&COLUMNS)
        .expr_as(
            map_of::<ClientScopeBindings, Clients>(
                ClientScopeBindings::ScopeId,
                col(ClientScopeBindings::Binding),
                ClientScopeBindings::ClientId,
            ),
            Computed::ClientScopes,
        )
        .expr_as(
            set_of::<ClientRoleScopeMappings, Clients>(
                ClientRoleScopeMappings::RoleId,
                ClientRoleScopeMappings::ClientId,
            ),
            Computed::ScopeMappings,
        )
        .cond_where(condition)
        .to_owned()
}

async fn replace_relations(conn: &mut PgConnection, scope: Scope, client: &Client) -> OpResult<()> {
    replace_relation(
        &mut *conn,
        scope,
        &[(ClientScopeBindings::ClientId, uuid(client.id))],
        &[ClientScopeBindings::ScopeId, ClientScopeBindings::Binding],
        json_rows(&client.client_scopes)?,
    )
    .await?;
    replace_relation(
        conn,
        scope,
        &[(ClientRoleScopeMappings::ClientId, uuid(client.id))],
        &[ClientRoleScopeMappings::RoleId],
        id_rows(&client.scope_mappings),
    )
    .await
}

#[async_trait]
impl ClientRepository for PgTenantTransaction {
    async fn create(&self, client: Client) -> StorageResult<Client> {
        let scope = self.scope_of(&client)?;
        self.write(KIND, async move |conn| {
            insert(
                [
                    scope_fields::<Clients>(scope),
                    vec![(Clients::Id, Expr::val(uuid(client.id)))],
                    fields(&client)?,
                ]
                .concat(),
            )?
            .run(&mut *conn)
            .await?;
            replace_relations(conn, scope, &client).await?;
            Ok(client)
        })
        .await
    }

    async fn get(&self, realm: RealmContext, id: ClientId) -> StorageResult<Option<Client>> {
        let scope = self.scope(realm, KIND)?;
        self.find_one(KIND, query(by_id::<Clients>(scope, uuid(id))), client)
            .await
    }

    async fn get_by_client_id(
        &self,
        realm: RealmContext,
        client_id: &ClientIdentifier,
    ) -> StorageResult<Option<Client>> {
        let scope = self.scope(realm, KIND)?;
        let condition = scoped::<Clients>(scope).add(col(Clients::ClientId).eq(client_id.as_str()));
        self.find_one(KIND, query(condition), client).await
    }

    async fn search(
        &self,
        realm: RealmContext,
        query: &ClientQuery,
        page: Page,
    ) -> StorageResult<Vec<Client>> {
        let scope = self.scope(realm, KIND)?;
        let condition = scoped::<Clients>(scope)
            .add_option(
                query
                    .client_id
                    .as_deref()
                    .map(|needle| contains_ignoring_case(col(Clients::ClientId), needle)),
            )
            .add_option(query.idp_initiated.as_ref().map(|name| {
                col(Clients::Settings)
                    .get_json_field(client_settings::PROTOCOL)
                    .get_json_field(client_settings::SAML)
                    .get_json_field(client_settings::IDP_INITIATED)
                    .cast_json_field(client_settings::NAME)
                    .eq(name.as_str())
            }));
        self.find_all(
            KIND,
            self::query(condition)
                .order_by_expr(byte_order(col(Clients::ClientId)), Order::Asc)
                .paged(page)
                .to_owned(),
            client,
        )
        .await
    }

    async fn count(&self, realm: RealmContext) -> StorageResult<u64> {
        let scope = self.scope(realm, KIND)?;
        self.count_rows(KIND, count::<Clients>(scoped::<Clients>(scope)))
            .await
    }

    async fn update(&self, client: Client) -> StorageResult<Client> {
        let scope = self.scope_of(&client)?;
        self.write(KIND, async move |conn| {
            let result = update(fields(&client)?, by_id::<Clients>(scope, uuid(client.id)))
                .run(&mut *conn)
                .await?;
            touched(&result, || StorageError::not_found(KIND, client.id))?;
            replace_relations(conn, scope, &client).await?;
            Ok(client)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: ClientId) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.delete_rows::<Clients>(KIND, by_id::<Clients>(scope, uuid(id)))
            .await
    }
}
