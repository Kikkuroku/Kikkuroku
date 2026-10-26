use std::future::Future;

use axum::Json;
use axum::http::StatusCode;
use kc_model::{AdminResource, Role, RoleContainer, RoleId};
use schemars::JsonSchema;
use serde::Deserialize;
use serde::de::DeserializeOwned;

use super::clients::{self, ClientPath};
use super::realm_route;
use crate::api::{Api, Doc, get, put};
use crate::auth::bearer::management_client_id;
use crate::error::AdminError;
use crate::extract::{Body, Ids, Params};
use crate::paging::{PageParams, Paged};
use crate::representation::{GroupRepresentation, RoleRepresentation, UserRepresentation};
use crate::request::{
    AdminRequest, AdministerRealm, Change, ManageClients, ManageRealm, Permission, ViewClients,
    ViewRealm, ViewUsers,
};
use crate::version::{Precondition, Versioned};
use crate::violation::Refusal;
use crate::vocabulary::{capture, segment, tag};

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
struct CompositePath {
    composite: RoleId,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct SupervisedPath {
    supervised: RoleId,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct RoleFilter {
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

fn owned_by<O: Owner>(base: &[&str]) -> Api {
    let route = |rest: &[&str]| realm_route(&[base, rest].concat());
    Api::new(O::TAG)
        .route(
            &route(&[]),
            get(
                list::<O>,
                Doc::new("List or search roles")
                    .query::<RoleFilter>()
                    .query::<PageParams>()
                    .ok::<Paged<RoleRepresentation>>(),
            )
            .post(
                create::<O>,
                Doc::new("Create a role")
                    .body::<RoleRepresentation>()
                    .created::<RoleRepresentation>(),
            ),
        )
        .route(
            &route(&[capture::ROLE]),
            get(
                read::<O>,
                Doc::new("Read a role")
                    .ok::<RoleRepresentation>()
                    .versioned(),
            )
            .put(
                update::<O>,
                Doc::new("Update a role")
                    .body::<RoleRepresentation>()
                    .ok::<RoleRepresentation>()
                    .versioned(),
            )
            .delete(remove::<O>, Doc::new("Delete a role").no_content()),
        )
        .route(
            &route(&[capture::ROLE, segment::COMPOSITES]),
            get(
                composites::<O>,
                Doc::new("List the role's direct composites").ok::<Vec<RoleRepresentation>>(),
            ),
        )
        .route(
            &route(&[capture::ROLE, segment::USERS]),
            get(
                users::<O>,
                Doc::new("List the users holding the role directly")
                    .query::<PageParams>()
                    .ok::<Paged<UserRepresentation>>(),
            ),
        )
        .route(
            &route(&[capture::ROLE, segment::GROUPS]),
            get(
                groups::<O>,
                Doc::new("List the groups holding the role directly")
                    .query::<PageParams>()
                    .ok::<Paged<GroupRepresentation>>(),
            ),
        )
        .route(
            &route(&[capture::ROLE, segment::COMPOSITES, capture::COMPOSITE]),
            put(add_composite::<O>, Doc::new("Add a composite").no_content()).delete(
                remove_composite::<O>,
                Doc::new("Remove a composite").no_content(),
            ),
        )
        .route(
            &route(&[capture::ROLE, segment::SUPERVISED]),
            get(
                supervised::<O>,
                Doc::new("List the roles the role supervises directly")
                    .ok::<Vec<RoleRepresentation>>(),
            ),
        )
        .route(
            &route(&[capture::ROLE, segment::SUPERVISED, capture::SUPERVISED]),
            put(
                supervise::<O>,
                Doc::new("Let the role supervise another").no_content(),
            )
            .delete(
                unsupervise::<O>,
                Doc::new("Stop the role supervising another").no_content(),
            ),
        )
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

async fn find<P>(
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
async fn is_protected<P>(request: &AdminRequest<P>, role: &Role) -> Result<bool, AdminError> {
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

async fn list<O: Owner>(
    request: AdminRequest<O::View>,
    Ids(owner): Ids<O::Path>,
    Params(filter): Params<RoleFilter>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<RoleRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let container = O::container(&request, owner).await?;
    let roles = request
        .tx
        .roles()
        .list(
            request.context(),
            container,
            filter.search.as_deref(),
            paging.probe(),
        )
        .await?;
    request.close().await?;
    Ok(Json(
        paging.finish(roles, |role| RoleRepresentation::from(&role)),
    ))
}

async fn create<O: Owner>(
    request: AdminRequest<O::Manage>,
    Ids(owner): Ids<O::Path>,
    Body(body): Body<RoleRepresentation>,
) -> Result<(StatusCode, Json<RoleRepresentation>), AdminError> {
    let container = O::container(&request, owner).await?;
    let base = Role::new(
        RoleId::generate(),
        request.context(),
        container,
        body.name.clone(),
    );
    let role = request.tx.roles().create(body.apply(base)).await?;
    let representation = RoleRepresentation::from(&role);
    let change = Change::create(AdminResource::Role, &role_path(&role, &[]))
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

async fn read<O: Owner>(
    request: AdminRequest<O::View>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<RolePath>,
) -> Result<Versioned<RoleRepresentation>, AdminError> {
    let container = O::container(&request, owner).await?;
    let role = find(&request, container, path.role).await?;
    request.close().await?;
    Versioned::new(RoleRepresentation::from(&role))
}

/// The users the role is granted to directly, sorted by username.
async fn users<O: Owner>(
    request: AdminRequest<ViewUsers>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<RolePath>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<UserRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let container = O::container(&request, owner).await?;
    let role = find(&request, container, path.role).await?;
    let holders = request
        .tx
        .users()
        .users_with_role(request.context(), role.id, paging.probe())
        .await?;
    let page = paging.finish(holders, |user| {
        UserRepresentation::of(&user, &request.realm)
    });
    request.close().await?;
    Ok(Json(page))
}

/// Groups of the realm and of its organizations, by name.
async fn groups<O: Owner>(
    request: AdminRequest<ViewUsers>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<RolePath>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<GroupRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let container = O::container(&request, owner).await?;
    let role = find(&request, container, path.role).await?;
    let holders = request
        .tx
        .groups()
        .groups_with_role(request.context(), role.id, paging.probe())
        .await?;
    request.close().await?;
    Ok(Json(paging.finish(holders, |group| {
        GroupRepresentation::from(&group)
    })))
}

async fn update<O: Owner>(
    request: AdminRequest<O::Manage>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<RolePath>,
    precondition: Precondition,
    Body(body): Body<RoleRepresentation>,
) -> Result<Versioned<RoleRepresentation>, AdminError> {
    let container = O::container(&request, owner).await?;
    let existing = find(&request, container, path.role).await?;
    precondition.check(&RoleRepresentation::from(&existing))?;
    if body.name != existing.name && is_protected(&request, &existing).await? {
        return Err(AdminError::conflict(&Refusal::BuiltIn));
    }
    let role = request.tx.roles().update(body.apply(existing)).await?;
    let representation = RoleRepresentation::from(&role);
    let change = Change::update(AdminResource::Role, &role_path(&role, &[]))
        .with_representation(&representation);
    request.commit([change]).await?;
    Versioned::new(representation)
}

/// Also removes the role from composites, role and scope mappings.
async fn remove<O: Owner>(
    request: AdminRequest<O::Manage>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<RolePath>,
) -> Result<StatusCode, AdminError> {
    let container = O::container(&request, owner).await?;
    let existing = find(&request, container, path.role).await?;
    if is_protected(&request, &existing).await? {
        return Err(AdminError::conflict(&Refusal::BuiltIn));
    }
    request
        .tx
        .roles()
        .delete(request.context(), existing.id)
        .await?;
    let change = Change::delete(AdminResource::Role, &role_path(&existing, &[]));
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The roles the role directly contains.
async fn composites<O: Owner>(
    request: AdminRequest<O::View>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<RolePath>,
) -> Result<Json<Vec<RoleRepresentation>>, AdminError> {
    let container = O::container(&request, owner).await?;
    let role = find(&request, container, path.role).await?;
    let composites = request
        .tx
        .roles()
        .get_many(request.context(), &role.composites)
        .await?;
    request.close().await?;
    Ok(Json(
        composites.iter().map(RoleRepresentation::from).collect(),
    ))
}

/// Idempotent; the contained role may belong to the realm or to any client.
async fn add_composite<O: Owner>(
    request: AdminRequest<O::Manage>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<RolePath>,
    Ids(composite): Ids<CompositePath>,
) -> Result<StatusCode, AdminError> {
    let container = O::container(&request, owner).await?;
    let role = find(&request, container, path.role).await?;
    let member = find_any(&request, composite.composite).await?;
    request.may_hand_out([member.id]).await?;
    let id = member.id.to_string();
    let change = Change::create(
        AdminResource::Role,
        &role_path(&role, &[segment::COMPOSITES, &id]),
    );
    request
        .tx
        .roles()
        .update(role.with_composites([member.id]))
        .await?;
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_composite<O: Owner>(
    request: AdminRequest<O::Manage>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<RolePath>,
    Ids(composite): Ids<CompositePath>,
) -> Result<StatusCode, AdminError> {
    let container = O::container(&request, owner).await?;
    let role = find(&request, container, path.role).await?;
    if !role.composites.contains(&composite.composite) {
        return Err(AdminError::not_found());
    }
    request.may_hand_out([composite.composite]).await?;
    let id = composite.composite.to_string();
    let change = Change::delete(
        AdminResource::Role,
        &role_path(&role, &[segment::COMPOSITES, &id]),
    );
    let composites = role
        .composites
        .iter()
        .copied()
        .filter(|contained| *contained != composite.composite)
        .collect();
    request
        .tx
        .roles()
        .update(Role { composites, ..role })
        .await?;
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The roles the role supervises directly; those supervise others in turn.
async fn supervised<O: Owner>(
    request: AdminRequest<O::View>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<RolePath>,
) -> Result<Json<Vec<RoleRepresentation>>, AdminError> {
    let container = O::container(&request, owner).await?;
    let role = find(&request, container, path.role).await?;
    let supervised = request
        .tx
        .roles()
        .get_many(request.context(), &role.supervises)
        .await?;
    request.close().await?;
    Ok(Json(
        supervised.iter().map(RoleRepresentation::from).collect(),
    ))
}

/// Idempotent; the supervised role may belong to the realm or to any client, the role itself
/// included.
async fn supervise<O: Owner>(
    request: AdminRequest<AdministerRealm>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<RolePath>,
    Ids(link): Ids<SupervisedPath>,
) -> Result<StatusCode, AdminError> {
    let container = O::container(&request, owner).await?;
    let role = find(&request, container, path.role).await?;
    let member = find_any(&request, link.supervised).await?;
    let id = member.id.to_string();
    let change = Change::create(
        AdminResource::Role,
        &role_path(&role, &[segment::SUPERVISED, &id]),
    );
    request
        .tx
        .roles()
        .update(role.with_supervised([member.id]))
        .await?;
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn unsupervise<O: Owner>(
    request: AdminRequest<AdministerRealm>,
    Ids(owner): Ids<O::Path>,
    Ids(path): Ids<RolePath>,
    Ids(link): Ids<SupervisedPath>,
) -> Result<StatusCode, AdminError> {
    let container = O::container(&request, owner).await?;
    let role = find(&request, container, path.role).await?;
    if !role.supervises.contains(&link.supervised) {
        return Err(AdminError::not_found());
    }
    let id = link.supervised.to_string();
    let change = Change::delete(
        AdminResource::Role,
        &role_path(&role, &[segment::SUPERVISED, &id]),
    );
    let supervises = role
        .supervises
        .iter()
        .copied()
        .filter(|kept| *kept != link.supervised)
        .collect();
    request
        .tx
        .roles()
        .update(Role { supervises, ..role })
        .await?;
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
