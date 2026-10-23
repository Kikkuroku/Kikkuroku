use async_trait::async_trait;
use kc_model::{
    ClientScope, ClientScopeId, ConsentScreen, EntityKind, ProtocolMappers, RealmContext,
    ScopeName, ScopeParameter,
};
use kc_storage::{ClientScopeRepository, StorageError, StorageResult};
use sea_query::{Condition, Expr, ExprTrait, Iden, Order, SelectStatement};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use sqlx::postgres::PgRow;

use crate::error::OpResult;
use crate::rows::{id, json, parsed, touched, uuid};
use crate::schema::{ClientScopes, ScopeRoleMappings};
use crate::sql::{
    Fields, Run, by_id, byte_order, col, id_rows, insert, json as to_json, replace_relation,
    scope_fields, scoped, select, set_of, update,
};
use crate::tx::{PgTenantTransaction, Scope};

const KIND: EntityKind = EntityKind::ClientScope;

const COLUMNS: [ClientScopes; 5] = [
    ClientScopes::TenantId,
    ClientScopes::RealmId,
    ClientScopes::Id,
    ClientScopes::Name,
    ClientScopes::Settings,
];

#[derive(Debug, Clone, Copy, Iden)]
enum Computed {
    ScopeMappings,
}

#[derive(Serialize, Deserialize)]
struct Settings {
    description: Option<String>,
    consent_screen: ConsentScreen,
    include_in_token_scope: bool,
    protocol_mappers: ProtocolMappers,
    #[serde(default)]
    parameter: ScopeParameter,
}

impl From<&ClientScope> for Settings {
    fn from(scope: &ClientScope) -> Self {
        Self {
            description: scope.description.clone(),
            consent_screen: scope.consent_screen.clone(),
            include_in_token_scope: scope.include_in_token_scope,
            protocol_mappers: scope.protocol_mappers.clone(),
            parameter: scope.parameter,
        }
    }
}

fn client_scope(row: &PgRow) -> OpResult<ClientScope> {
    let settings: Settings = json(row, ClientScopes::Settings)?;
    Ok(ClientScope {
        id: id(row, ClientScopes::Id)?,
        tenant_id: id(row, ClientScopes::TenantId)?,
        realm_id: id(row, ClientScopes::RealmId)?,
        name: parsed(row, ClientScopes::Name)?,
        description: settings.description,
        consent_screen: settings.consent_screen,
        include_in_token_scope: settings.include_in_token_scope,
        protocol_mappers: settings.protocol_mappers,
        scope_mappings: json(row, Computed::ScopeMappings)?,
        parameter: settings.parameter,
    })
}

fn fields(scope: &ClientScope) -> OpResult<Fields<ClientScopes>> {
    Ok(vec![
        (ClientScopes::Name, Expr::val(scope.name.as_str())),
        (
            ClientScopes::Settings,
            Expr::val(to_json(&Settings::from(scope))?),
        ),
    ])
}

fn query(condition: Condition) -> SelectStatement {
    select(&COLUMNS)
        .expr_as(
            set_of::<ScopeRoleMappings, ClientScopes>(
                ScopeRoleMappings::RoleId,
                ScopeRoleMappings::ScopeId,
            ),
            Computed::ScopeMappings,
        )
        .cond_where(condition)
        .to_owned()
}

async fn replace_mappings(
    conn: &mut PgConnection,
    realm: Scope,
    scope: &ClientScope,
) -> OpResult<()> {
    replace_relation(
        conn,
        realm,
        &[(ScopeRoleMappings::ScopeId, uuid(scope.id))],
        &[ScopeRoleMappings::RoleId],
        id_rows(&scope.scope_mappings),
    )
    .await
}

#[async_trait]
impl ClientScopeRepository for PgTenantTransaction {
    async fn create(&self, scope: ClientScope) -> StorageResult<ClientScope> {
        let realm = self.scope_of(&scope)?;
        self.write(KIND, async move |conn| {
            insert(
                [
                    scope_fields::<ClientScopes>(realm),
                    vec![(ClientScopes::Id, Expr::val(uuid(scope.id)))],
                    fields(&scope)?,
                ]
                .concat(),
            )?
            .run(&mut *conn)
            .await?;
            replace_mappings(conn, realm, &scope).await?;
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
        self.find_one(
            KIND,
            query(by_id::<ClientScopes>(scope, uuid(id))),
            client_scope,
        )
        .await
    }

    async fn get_by_name(
        &self,
        realm: RealmContext,
        name: &ScopeName,
    ) -> StorageResult<Option<ClientScope>> {
        let scope = self.scope(realm, KIND)?;
        let condition =
            scoped::<ClientScopes>(scope).add(col(ClientScopes::Name).eq(name.as_str()));
        self.find_one(KIND, query(condition), client_scope).await
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<ClientScope>> {
        let scope = self.scope(realm, KIND)?;
        self.find_all(
            KIND,
            query(scoped::<ClientScopes>(scope))
                .order_by_expr(byte_order(col(ClientScopes::Name)), Order::Asc)
                .to_owned(),
            client_scope,
        )
        .await
    }

    async fn update(&self, scope: ClientScope) -> StorageResult<ClientScope> {
        let realm = self.scope_of(&scope)?;
        self.write(KIND, async move |conn| {
            let result = update(
                fields(&scope)?,
                by_id::<ClientScopes>(realm, uuid(scope.id)),
            )
            .run(&mut *conn)
            .await?;
            touched(&result, || StorageError::not_found(KIND, scope.id))?;
            replace_mappings(conn, realm, &scope).await?;
            Ok(scope)
        })
        .await
    }

    async fn delete(&self, realm: RealmContext, id: ClientScopeId) -> StorageResult<bool> {
        let scope = self.scope(realm, KIND)?;
        self.delete_rows::<ClientScopes>(KIND, by_id::<ClientScopes>(scope, uuid(id)))
            .await
    }
}
