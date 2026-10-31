use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use kc_model::authz::DecisionStrategy;
use kc_model::resource_server::{
    Protects, Resource, ResourcePermission, ResourceScope, ServerContext,
};
use kc_model::{
    ClientId, EntityKind, PolicyId, ResourceId, ResourceName, ResourcePermissionId,
    ResourceScopeId, ResourceScopeName, ResourceType, ResourceUri,
};
use kc_storage::{
    ResourcePermissionRepository, ResourceRepository, ResourceScopeRepository, StorageError,
    StorageResult,
};
use sea_query::{Condition, Expr, ExprTrait, Iden, Order, SelectStatement};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use sqlx::postgres::PgRow;
use url::Url;
use uuid::Uuid;

use crate::error::OpResult;
use crate::rows::{id, json, parsed, touched, uuid};
use crate::schema::{
    ResourcePermissionPolicies, ResourcePermissions, ResourceScopeBindings, ResourceScopes,
    Resources, Served,
};
use crate::sql::{
    Fields, Run, byte_order, col, id_rows, insert, json as to_json, replace_relation, scope_fields,
    scoped, select, set_of, update,
};
use crate::tx::{PgTenantTransaction, Scope};

const SCOPE: EntityKind = EntityKind::ResourceScope;
const RESOURCE: EntityKind = EntityKind::Resource;
const PERMISSION: EntityKind = EntityKind::ResourcePermission;

const SCOPE_COLUMNS: [ResourceScopes; 6] = [
    ResourceScopes::TenantId,
    ResourceScopes::RealmId,
    ResourceScopes::ServerId,
    ResourceScopes::Id,
    ResourceScopes::Name,
    ResourceScopes::Data,
];

const RESOURCE_COLUMNS: [Resources; 6] = [
    Resources::TenantId,
    Resources::RealmId,
    Resources::ServerId,
    Resources::Id,
    Resources::Name,
    Resources::Data,
];

const PERMISSION_COLUMNS: [ResourcePermissions; 6] = [
    ResourcePermissions::TenantId,
    ResourcePermissions::RealmId,
    ResourcePermissions::ServerId,
    ResourcePermissions::Id,
    ResourcePermissions::Name,
    ResourcePermissions::Data,
];

#[derive(Debug, Clone, Copy, Iden)]
enum Computed {
    Scopes,
}

#[derive(Serialize, Deserialize)]
struct ScopeData {
    display_name: Option<String>,
    icon_uri: Option<Url>,
}

#[derive(Serialize, Deserialize)]
struct ResourceData {
    display_name: Option<String>,
    kind: Option<ResourceType>,
    uris: BTreeSet<ResourceUri>,
    icon_uri: Option<Url>,
    attributes: BTreeMap<String, Vec<String>>,
}

#[derive(Serialize, Deserialize)]
struct PermissionData {
    description: Option<String>,
    protects: Protects,
    policies: BTreeSet<PolicyId>,
    strategy: DecisionStrategy,
}

/// The rows of `T` that `server` owns in the scope's realm.
pub(crate) fn of_server<T: Served>(scope: Scope, server: ClientId) -> Condition {
    scoped::<T>(scope).add(Expr::col((T::TABLE, T::SERVER_ID)).eq(uuid(server)))
}

/// The row of `T` with `id` that `server` owns in the scope's realm.
pub(crate) fn on_server<T: Served>(scope: Scope, server: ClientId, id: Uuid) -> Condition {
    of_server::<T>(scope, server).add(Expr::col((T::TABLE, T::ID)).eq(id))
}

/// `scope_fields` with the server and the row's id.
pub(crate) fn owned_fields<T: Served>(scope: Scope, server: ClientId, id: Uuid) -> Fields<T> {
    scope_fields::<T>(scope)
        .into_iter()
        .chain([
            (T::SERVER_ID, Expr::val(uuid(server))),
            (T::ID, Expr::val(id)),
        ])
        .collect()
}

fn resource_scope(row: &PgRow) -> OpResult<ResourceScope> {
    let data: ScopeData = json(row, ResourceScopes::Data)?;
    Ok(ResourceScope {
        id: id(row, ResourceScopes::Id)?,
        tenant_id: id(row, ResourceScopes::TenantId)?,
        realm_id: id(row, ResourceScopes::RealmId)?,
        server: id(row, ResourceScopes::ServerId)?,
        name: parsed(row, ResourceScopes::Name)?,
        display_name: data.display_name,
        icon_uri: data.icon_uri,
    })
}

fn scope_values(scope: &ResourceScope) -> OpResult<Fields<ResourceScopes>> {
    let data = ScopeData {
        display_name: scope.display_name.clone(),
        icon_uri: scope.icon_uri.clone(),
    };
    Ok(vec![
        (ResourceScopes::Name, Expr::val(scope.name.as_str())),
        (ResourceScopes::Data, Expr::val(to_json(&data)?)),
    ])
}

fn resource(row: &PgRow) -> OpResult<Resource> {
    let data: ResourceData = json(row, Resources::Data)?;
    Ok(Resource {
        id: id(row, Resources::Id)?,
        tenant_id: id(row, Resources::TenantId)?,
        realm_id: id(row, Resources::RealmId)?,
        server: id(row, Resources::ServerId)?,
        name: parsed(row, Resources::Name)?,
        display_name: data.display_name,
        kind: data.kind,
        uris: data.uris,
        scopes: json(row, Computed::Scopes)?,
        icon_uri: data.icon_uri,
        attributes: data.attributes,
    })
}

fn resource_values(resource: &Resource) -> OpResult<Fields<Resources>> {
    let data = ResourceData {
        display_name: resource.display_name.clone(),
        kind: resource.kind.clone(),
        uris: resource.uris.clone(),
        icon_uri: resource.icon_uri.clone(),
        attributes: resource.attributes.clone(),
    };
    Ok(vec![
        (Resources::Name, Expr::val(resource.name.as_str())),
        (Resources::Data, Expr::val(to_json(&data)?)),
    ])
}

fn resource_query(condition: Condition) -> SelectStatement {
    select(&RESOURCE_COLUMNS)
        .expr_as(
            set_of::<ResourceScopeBindings, Resources>(
                ResourceScopeBindings::ScopeId,
                ResourceScopeBindings::ResourceId,
            ),
            Computed::Scopes,
        )
        .cond_where(condition)
        .to_owned()
}

async fn replace_scopes(
    conn: &mut PgConnection,
    scope: Scope,
    resource: &Resource,
) -> OpResult<()> {
    replace_relation(
        conn,
        scope,
        &[
            (ResourceScopeBindings::ServerId, uuid(resource.server)),
            (ResourceScopeBindings::ResourceId, uuid(resource.id)),
        ],
        &[ResourceScopeBindings::ScopeId],
        id_rows(&resource.scopes),
    )
    .await
}

fn permission(row: &PgRow) -> OpResult<ResourcePermission> {
    let data: PermissionData = json(row, ResourcePermissions::Data)?;
    Ok(ResourcePermission {
        id: id(row, ResourcePermissions::Id)?,
        tenant_id: id(row, ResourcePermissions::TenantId)?,
        realm_id: id(row, ResourcePermissions::RealmId)?,
        server: id(row, ResourcePermissions::ServerId)?,
        name: parsed(row, ResourcePermissions::Name)?,
        description: data.description,
        protects: data.protects,
        policies: data.policies,
        strategy: data.strategy,
    })
}

fn permission_values(permission: &ResourcePermission) -> OpResult<Fields<ResourcePermissions>> {
    let data = PermissionData {
        description: permission.description.clone(),
        protects: permission.protects.clone(),
        policies: permission.policies.clone(),
        strategy: permission.strategy,
    };
    Ok(vec![
        (
            ResourcePermissions::Name,
            Expr::val(permission.name.as_str()),
        ),
        (ResourcePermissions::Data, Expr::val(to_json(&data)?)),
    ])
}

async fn replace_policies(
    conn: &mut PgConnection,
    scope: Scope,
    permission: &ResourcePermission,
) -> OpResult<()> {
    replace_relation(
        conn,
        scope,
        &[
            (
                ResourcePermissionPolicies::ServerId,
                uuid(permission.server),
            ),
            (
                ResourcePermissionPolicies::PermissionId,
                uuid(permission.id),
            ),
        ],
        &[ResourcePermissionPolicies::PolicyId],
        id_rows(&permission.policies),
    )
    .await
}

#[async_trait]
impl ResourceScopeRepository for PgTenantTransaction {
    async fn create(&self, resource_scope: ResourceScope) -> StorageResult<ResourceScope> {
        let scope = self.scope_of(&resource_scope)?;
        self.write(SCOPE, async move |conn| {
            insert(
                [
                    owned_fields::<ResourceScopes>(
                        scope,
                        resource_scope.server,
                        uuid(resource_scope.id),
                    ),
                    scope_values(&resource_scope)?,
                ]
                .concat(),
            )?
            .run(&mut *conn)
            .await?;
            Ok(resource_scope)
        })
        .await
    }

    async fn get(
        &self,
        server: ServerContext,
        id: ResourceScopeId,
    ) -> StorageResult<Option<ResourceScope>> {
        let scope = self.scope(server.realm(), SCOPE)?;
        self.find_one(
            SCOPE,
            select(&SCOPE_COLUMNS)
                .cond_where(on_server::<ResourceScopes>(
                    scope,
                    server.server(),
                    uuid(id),
                ))
                .to_owned(),
            resource_scope,
        )
        .await
    }

    async fn get_by_name(
        &self,
        server: ServerContext,
        name: &ResourceScopeName,
    ) -> StorageResult<Option<ResourceScope>> {
        let scope = self.scope(server.realm(), SCOPE)?;
        self.find_one(
            SCOPE,
            select(&SCOPE_COLUMNS)
                .cond_where(
                    of_server::<ResourceScopes>(scope, server.server())
                        .add(col(ResourceScopes::Name).eq(name.as_str())),
                )
                .to_owned(),
            resource_scope,
        )
        .await
    }

    async fn list(&self, server: ServerContext) -> StorageResult<Vec<ResourceScope>> {
        let scope = self.scope(server.realm(), SCOPE)?;
        self.find_all(
            SCOPE,
            select(&SCOPE_COLUMNS)
                .cond_where(of_server::<ResourceScopes>(scope, server.server()))
                .order_by_expr(byte_order(col(ResourceScopes::Name)), Order::Asc)
                .to_owned(),
            resource_scope,
        )
        .await
    }

    async fn update(&self, resource_scope: ResourceScope) -> StorageResult<ResourceScope> {
        let scope = self.scope_of(&resource_scope)?;
        self.write(SCOPE, async move |conn| {
            let result = update(
                scope_values(&resource_scope)?,
                on_server::<ResourceScopes>(scope, resource_scope.server, uuid(resource_scope.id)),
            )
            .run(&mut *conn)
            .await?;
            touched(&result, || {
                StorageError::not_found(SCOPE, resource_scope.id)
            })?;
            Ok(resource_scope)
        })
        .await
    }

    async fn delete(&self, server: ServerContext, id: ResourceScopeId) -> StorageResult<bool> {
        let scope = self.scope(server.realm(), SCOPE)?;
        self.delete_rows::<ResourceScopes>(
            SCOPE,
            on_server::<ResourceScopes>(scope, server.server(), uuid(id)),
        )
        .await
    }
}

#[async_trait]
impl ResourceRepository for PgTenantTransaction {
    async fn create(&self, resource: Resource) -> StorageResult<Resource> {
        let scope = self.scope_of(&resource)?;
        self.write(RESOURCE, async move |conn| {
            insert(
                [
                    owned_fields::<Resources>(scope, resource.server, uuid(resource.id)),
                    resource_values(&resource)?,
                ]
                .concat(),
            )?
            .run(&mut *conn)
            .await?;
            replace_scopes(conn, scope, &resource).await?;
            Ok(resource)
        })
        .await
    }

    async fn get(&self, server: ServerContext, id: ResourceId) -> StorageResult<Option<Resource>> {
        let scope = self.scope(server.realm(), RESOURCE)?;
        self.find_one(
            RESOURCE,
            resource_query(on_server::<Resources>(scope, server.server(), uuid(id))),
            resource,
        )
        .await
    }

    async fn get_by_name(
        &self,
        server: ServerContext,
        name: &ResourceName,
    ) -> StorageResult<Option<Resource>> {
        let scope = self.scope(server.realm(), RESOURCE)?;
        self.find_one(
            RESOURCE,
            resource_query(
                of_server::<Resources>(scope, server.server())
                    .add(col(Resources::Name).eq(name.as_str())),
            ),
            resource,
        )
        .await
    }

    async fn list(&self, server: ServerContext) -> StorageResult<Vec<Resource>> {
        let scope = self.scope(server.realm(), RESOURCE)?;
        self.find_all(
            RESOURCE,
            resource_query(of_server::<Resources>(scope, server.server()))
                .order_by_expr(byte_order(col(Resources::Name)), Order::Asc)
                .to_owned(),
            resource,
        )
        .await
    }

    async fn update(&self, resource: Resource) -> StorageResult<Resource> {
        let scope = self.scope_of(&resource)?;
        self.write(RESOURCE, async move |conn| {
            let result = update(
                resource_values(&resource)?,
                on_server::<Resources>(scope, resource.server, uuid(resource.id)),
            )
            .run(&mut *conn)
            .await?;
            touched(&result, || StorageError::not_found(RESOURCE, resource.id))?;
            replace_scopes(conn, scope, &resource).await?;
            Ok(resource)
        })
        .await
    }

    async fn delete(&self, server: ServerContext, id: ResourceId) -> StorageResult<bool> {
        let scope = self.scope(server.realm(), RESOURCE)?;
        self.delete_rows::<Resources>(
            RESOURCE,
            on_server::<Resources>(scope, server.server(), uuid(id)),
        )
        .await
    }
}

#[async_trait]
impl ResourcePermissionRepository for PgTenantTransaction {
    async fn create(&self, permission: ResourcePermission) -> StorageResult<ResourcePermission> {
        let scope = self.scope_of(&permission)?;
        self.write(PERMISSION, async move |conn| {
            insert(
                [
                    owned_fields::<ResourcePermissions>(
                        scope,
                        permission.server,
                        uuid(permission.id),
                    ),
                    permission_values(&permission)?,
                ]
                .concat(),
            )?
            .run(&mut *conn)
            .await?;
            replace_policies(conn, scope, &permission).await?;
            Ok(permission)
        })
        .await
    }

    async fn get(
        &self,
        server: ServerContext,
        id: ResourcePermissionId,
    ) -> StorageResult<Option<ResourcePermission>> {
        let scope = self.scope(server.realm(), PERMISSION)?;
        self.find_one(
            PERMISSION,
            select(&PERMISSION_COLUMNS)
                .cond_where(on_server::<ResourcePermissions>(
                    scope,
                    server.server(),
                    uuid(id),
                ))
                .to_owned(),
            permission,
        )
        .await
    }

    async fn list(&self, server: ServerContext) -> StorageResult<Vec<ResourcePermission>> {
        let scope = self.scope(server.realm(), PERMISSION)?;
        self.find_all(
            PERMISSION,
            select(&PERMISSION_COLUMNS)
                .cond_where(of_server::<ResourcePermissions>(scope, server.server()))
                .order_by_expr(byte_order(col(ResourcePermissions::Name)), Order::Asc)
                .to_owned(),
            permission,
        )
        .await
    }

    async fn update(&self, permission: ResourcePermission) -> StorageResult<ResourcePermission> {
        let scope = self.scope_of(&permission)?;
        self.write(PERMISSION, async move |conn| {
            let result = update(
                permission_values(&permission)?,
                on_server::<ResourcePermissions>(scope, permission.server, uuid(permission.id)),
            )
            .run(&mut *conn)
            .await?;
            touched(&result, || {
                StorageError::not_found(PERMISSION, permission.id)
            })?;
            replace_policies(conn, scope, &permission).await?;
            Ok(permission)
        })
        .await
    }

    async fn delete(&self, server: ServerContext, id: ResourcePermissionId) -> StorageResult<bool> {
        let scope = self.scope(server.realm(), PERMISSION)?;
        self.delete_rows::<ResourcePermissions>(
            PERMISSION,
            on_server::<ResourcePermissions>(scope, server.server(), uuid(id)),
        )
        .await
    }
}
