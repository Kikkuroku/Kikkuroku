mod composites;
mod entries;
mod owned;
mod supervision;

use std::future::Future;

use kc_model::{Role, RoleContainer, RoleId};
use schemars::JsonSchema;
use serde::Deserialize;
use serde::de::DeserializeOwned;

use super::clients::{self, ClientPath};
use crate::api::Api;
use crate::auth::bearer::management_client_id;
use crate::error::AdminError;
use crate::request::{
    AdminRequest, ManageClients, ManageRealm, Permission, ViewClients, ViewRealm,
};
use crate::vocabulary::{capture, segment, tag};

use self::owned::owned_by;

/// Who owns the roles below a route, and which permissions guard them.
pub(super) trait Owner: Send + Sync + 'static {
    /// The OpenAPI tag of the owner's role operations.
    const TAG: &'static str;
    type View: Permission;
    type Manage: Permission;
    /// The path parameters naming the owner.
    type Path: DeserializeOwned + Send + Sync + 'static;

    fn container<P: Send + Sync>(
        request: &AdminRequest<P>,
        path: Self::Path,
    ) -> impl Future<Output = Result<RoleContainer, AdminError>> + Send;
}

/// Realm roles, administered with the realm.
pub(super) enum RealmRoles {}

/// Client roles, administered with their client.
pub(super) enum ClientRoles {}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct NoOwner {}

impl Owner for RealmRoles {
    const TAG: &'static str = tag::REALM_ROLES;
    type View = ViewRealm;
    type Manage = ManageRealm;
    type Path = NoOwner;

    fn container<P: Send + Sync>(
        _: &AdminRequest<P>,
        _: NoOwner,
    ) -> impl Future<Output = Result<RoleContainer, AdminError>> + Send {
        std::future::ready(Ok(RoleContainer::Realm))
    }
}

impl Owner for ClientRoles {
    const TAG: &'static str = tag::CLIENT_ROLES;
    type View = ViewClients;
    type Manage = ManageClients;
    type Path = ClientPath;

    async fn container<P: Send + Sync>(
        request: &AdminRequest<P>,
        path: ClientPath,
    ) -> Result<RoleContainer, AdminError> {
        clients::find(request, path.client)
            .await
            .map(|client| RoleContainer::Client(client.id))
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
pub(super) struct RolePath {
    pub(super) role: RoleId,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub(super) struct CompositePath {
    composite: RoleId,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub(super) struct SupervisedPath {
    supervised: RoleId,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct RoleFilter {
    /// Case-insensitive substring of name or description.
    search: Option<String>,
}

pub(super) fn routes() -> Api {
    owned_by::<RealmRoles>(&[segment::ROLES]).merge(owned_by::<ClientRoles>(&[
        segment::CLIENTS,
        capture::CLIENT,
        segment::ROLES,
    ]))
}

/// The role `id` of the request's realm, wherever it lives.
pub(super) async fn find_any<P>(request: &AdminRequest<P>, id: RoleId) -> Result<Role, AdminError> {
    request
        .tx
        .roles()
        .get(request.context(), id)
        .await?
        .ok_or_else(AdminError::not_found)
}

pub(super) async fn find<P>(
    request: &AdminRequest<P>,
    container: RoleContainer,
    id: RoleId,
) -> Result<Role, AdminError> {
    find_any(request, id).await.and_then(|role| {
        (role.container == container)
            .then_some(role)
            .ok_or_else(AdminError::not_found)
    })
}

/// The path of `role` below the realm, followed by `rest`.
pub(super) fn role_path(role: &Role, rest: &[&str]) -> Vec<String> {
    let id = role.id.to_string();
    let owner = match role.container {
        RoleContainer::Realm => vec![],
        RoleContainer::Client(client) => vec![segment::CLIENTS.to_owned(), client.to_string()],
    };
    owner
        .into_iter()
        .chain([segment::ROLES.to_owned(), id])
        .chain(rest.iter().copied().map(str::to_owned))
        .collect()
}

/// The realm's default role and the roles of the `realm-management` client.
pub(super) async fn is_protected<P>(
    request: &AdminRequest<P>,
    role: &Role,
) -> Result<bool, AdminError> {
    if request.realm.defaults.role_id == Some(role.id) {
        return Ok(true);
    }
    let RoleContainer::Client(owner) = role.container else {
        return Ok(false);
    };
    Ok(request
        .tx
        .clients()
        .get(request.context(), owner)
        .await?
        .is_some_and(|client| client.client_id == management_client_id()))
}
