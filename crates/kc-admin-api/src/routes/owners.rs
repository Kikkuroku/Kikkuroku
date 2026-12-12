use std::fmt;

use async_trait::async_trait;
use kc_model::{
    Client, ClientId, ClientScope, ClientScopeId, MapperContainer, RealmContext, ScopeContainer,
};
use kc_storage::{StorageResult, TenantTransaction};
use serde::de::DeserializeOwned;

use super::client_scopes::ScopePath;
use super::clients::{ClientPath, is_built_in};
use super::realm_route;
use crate::admin_scope::{admin_api_scope, reaches_admin_api};
use crate::error::AdminError;
use crate::request::{
    AdminRequest, ManageClients, ManageRealm, Permission, ViewClients, ViewRealm,
};
use crate::vocabulary::{capture, segment, tag};

/// What carries protocol mappers and scope mappings, as the admin API reaches it: its route,
/// who may see and change it, and how it is loaded and stored.
#[async_trait]
pub(super) trait MapperOwner:
    MapperContainer + ScopeContainer + Send + Sync + 'static
{
    type Id: Copy + fmt::Display + Send + Sync + 'static;
    /// The path parameters naming an owner.
    type Path: DeserializeOwned + Send + 'static;
    type View: Permission;
    type Manage: Permission;
    /// The collection the owners live in, e.g. `clients`.
    const SEGMENT: &'static str;
    /// The capture of an owner's id in routes, e.g. `{client}`.
    const CAPTURE: &'static str;
    /// The OpenAPI tag of the owner's operations.
    const TAG: &'static str;

    fn addressed(path: Self::Path) -> Self::Id;

    fn id(&self) -> Self::Id;

    /// The client whose tokens the owner's mappers change, when the owner is one.
    fn client(&self) -> Option<ClientId>;

    /// Whether only realm admins change the owner: the built-in clients admins sign in with and
    /// the admin API scope.
    fn for_realm_admins(&self) -> bool;

    async fn load(
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        id: Self::Id,
    ) -> StorageResult<Option<Self>>;

    async fn store(tx: &dyn TenantTransaction, owner: Self) -> StorageResult<Self>;
}

#[async_trait]
impl MapperOwner for Client {
    type Id = ClientId;
    type Path = ClientPath;
    type View = ViewClients;
    type Manage = ManageClients;
    const SEGMENT: &'static str = segment::CLIENTS;
    const CAPTURE: &'static str = capture::CLIENT;
    const TAG: &'static str = tag::CLIENTS;

    fn addressed(path: ClientPath) -> ClientId {
        path.client
    }

    fn id(&self) -> ClientId {
        self.id
    }

    fn client(&self) -> Option<ClientId> {
        Some(self.id)
    }

    fn for_realm_admins(&self) -> bool {
        is_built_in(self) || reaches_admin_api(self)
    }

    async fn load(
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        id: ClientId,
    ) -> StorageResult<Option<Self>> {
        tx.clients().get(realm, id).await
    }

    async fn store(tx: &dyn TenantTransaction, owner: Self) -> StorageResult<Self> {
        tx.clients().update(owner).await
    }
}

#[async_trait]
impl MapperOwner for ClientScope {
    type Id = ClientScopeId;
    type Path = ScopePath;
    type View = ViewRealm;
    type Manage = ManageRealm;
    const SEGMENT: &'static str = segment::CLIENT_SCOPES;
    const CAPTURE: &'static str = capture::SCOPE;
    const TAG: &'static str = tag::CLIENT_SCOPES;

    fn addressed(path: ScopePath) -> ClientScopeId {
        path.scope
    }

    fn id(&self) -> ClientScopeId {
        self.id
    }

    fn client(&self) -> Option<ClientId> {
        None
    }

    fn for_realm_admins(&self) -> bool {
        self.id == admin_api_scope(self.realm_id)
    }

    async fn load(
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        id: ClientScopeId,
    ) -> StorageResult<Option<Self>> {
        tx.client_scopes().get(realm, id).await
    }

    async fn store(tx: &dyn TenantTransaction, owner: Self) -> StorageResult<Self> {
        tx.client_scopes().update(owner).await
    }
}

/// The owner `path` names in the request's realm.
pub(super) async fn find<O: MapperOwner, P>(
    request: &AdminRequest<P>,
    path: O::Path,
) -> Result<O, AdminError> {
    O::load(request.tx.as_ref(), request.context(), O::addressed(path))
        .await?
        .ok_or_else(AdminError::not_found)
}

/// The owner `path` names in the request's realm, which the request's actor changes: only realm
/// admins change the owners [`MapperOwner::for_realm_admins`] names.
pub(super) async fn find_changed<O: MapperOwner, P>(
    request: &AdminRequest<P>,
    path: O::Path,
) -> Result<O, AdminError> {
    let owner: O = find(request, path).await?;
    if owner.for_realm_admins() {
        request.only_realm_admins()?;
    }
    Ok(owner)
}

/// `/admin/v1/realms/{realm}/{owners}/{owner}` followed by `rest`.
pub(super) fn owner_route<O: MapperOwner>(rest: &[&str]) -> String {
    realm_route(&[&[O::SEGMENT, O::CAPTURE], rest].concat())
}

/// The resource path of `owner` below the realm, followed by `rest`.
pub(super) fn owner_path<O: MapperOwner>(owner: &O, rest: &[&str]) -> Vec<String> {
    [O::SEGMENT.to_owned(), owner.id().to_string()]
        .into_iter()
        .chain(rest.iter().map(ToString::to_string))
        .collect()
}
