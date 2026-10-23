use std::collections::BTreeMap;

use axum::Json;
use axum::http::StatusCode;
use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{
    AdminResource, IdentityProviderId, MembershipType, Organization, OrganizationId,
    OrganizationMember, User, UserId,
};
use kc_storage::Page;
use schemars::JsonSchema;
use serde::Deserialize;

use super::realm_route;
use super::users::{self, UserPath};
use crate::api::{Api, Doc, get, put};
use crate::error::{AdminError, FieldError, FieldErrors, validated};
use crate::extract::{Body, Ids, Params};
use crate::paging::{PageParams, Paged};
use crate::representation::{
    MembershipOptions, OrganizationMemberRepresentation, OrganizationRepresentation,
};
use crate::request::{AdminRequest, Change, ManageRealm, ManageUsers, ViewRealm, ViewUsers};
use crate::vocabulary::{capture, field, segment, separator, tag};

const DISABLED: &str = "organizations are disabled in this realm";
const UNKNOWN_PROVIDER: &str = "unknown identity provider";
const SERVICE_ACCOUNT: &str = "service accounts cannot be members of an organization";
const OTHER_MEMBERSHIP: &str = "the user is a member with another membership type";

#[derive(Debug, Deserialize, JsonSchema)]
pub(super) struct OrganizationPath {
    pub(super) organization: OrganizationId,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct OrganizationFilter {
    /// Case-insensitive substring of the name or alias.
    search: Option<String>,
}

pub(super) fn routes() -> Api {
    let organization = |rest: &[&str]| {
        realm_route(&[&[segment::ORGANIZATIONS, capture::ORGANIZATION], rest].concat())
    };
    Api::new(tag::ORGANIZATIONS)
        .route(
            &realm_route(&[segment::ORGANIZATIONS]),
            get(
                list,
                Doc::new("List or search organizations")
                    .query::<OrganizationFilter>()
                    .query::<PageParams>()
                    .ok::<Paged<OrganizationRepresentation>>(),
            )
            .post(
                create,
                Doc::new("Create an organization")
                    .body::<OrganizationRepresentation>()
                    .created::<OrganizationRepresentation>(),
            ),
        )
        .route(
            &organization(&[]),
            get(
                read,
                Doc::new("Read an organization").ok::<OrganizationRepresentation>(),
            )
            .put(
                update,
                Doc::new("Update an organization")
                    .body::<OrganizationRepresentation>()
                    .ok::<OrganizationRepresentation>(),
            )
            .delete(
                remove,
                Doc::new("Delete an organization with its managed members").no_content(),
            ),
        )
        .route(
            &organization(&[segment::MEMBERS]),
            get(
                members,
                Doc::new("List an organization's members")
                    .query::<PageParams>()
                    .ok::<Paged<OrganizationMemberRepresentation>>(),
            ),
        )
        .route(
            &organization(&[segment::MEMBERS, capture::USER]),
            put(
                join,
                Doc::new("Add a user to an organization")
                    .query::<MembershipOptions>()
                    .no_content(),
            )
            .delete(
                leave,
                Doc::new("Remove a member; managed members are deleted").no_content(),
            ),
        )
        .merge(Api::new(tag::USERS).route(
            &realm_route(&[segment::USERS, capture::USER, segment::ORGANIZATIONS]),
            get(
                of_user,
                Doc::new("List the user's organizations").ok::<Vec<OrganizationRepresentation>>(),
            ),
        ))
}

pub(super) async fn find<P>(
    request: &AdminRequest<P>,
    id: OrganizationId,
) -> Result<Organization, AdminError> {
    request
        .tx
        .organizations()
        .get(request.context(), id)
        .await?
        .ok_or_else(AdminError::not_found)
}

/// Fails unless every identity provider the organization links exists.
async fn check_providers<P>(
    request: &AdminRequest<P>,
    organization: &Organization,
) -> Result<(), AdminError> {
    let errors: FieldErrors = stream::iter(organization.identity_providers.keys())
        .then(|id| async move {
            let found = request
                .tx
                .identity_providers()
                .get(request.context(), *id)
                .await?;
            Ok::<_, AdminError>(found.is_none().then(|| unknown_provider(id)))
        })
        .try_filter_map(|error| async move { Ok(error) })
        .try_collect()
        .await?;
    Ok(validated((), errors)?)
}

fn unknown_provider(id: &IdentityProviderId) -> FieldError {
    let at = [field::IDENTITY_PROVIDERS, separator::FIELD, &id.to_string()].concat();
    FieldError::new(at, UNKNOWN_PROVIDER)
}

async fn list(
    request: AdminRequest<ViewRealm>,
    Params(filter): Params<OrganizationFilter>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<OrganizationRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let organizations = request
        .tx
        .organizations()
        .search(request.context(), filter.search.as_deref(), paging.probe())
        .await?;
    request.close().await?;
    Ok(Json(paging.finish(organizations, |organization| {
        OrganizationRepresentation::from(&organization)
    })))
}

/// Refused while the realm has organizations disabled.
async fn create(
    request: AdminRequest<ManageRealm>,
    Body(body): Body<OrganizationRepresentation>,
) -> Result<(StatusCode, Json<OrganizationRepresentation>), AdminError> {
    if !request.realm.organizations_enabled {
        return Err(AdminError::conflict(DISABLED));
    }
    let base = Organization::new(
        OrganizationId::generate(),
        request.context(),
        body.name.clone(),
        body.alias.clone(),
    );
    let organization = body.apply(base)?;
    check_providers(&request, &organization).await?;
    let organization = request.tx.organizations().create(organization).await?;
    let representation = OrganizationRepresentation::from(&organization);
    let id = organization.id.to_string();
    let change = Change::create(AdminResource::Organization, &[segment::ORGANIZATIONS, &id])
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

async fn read(
    request: AdminRequest<ViewRealm>,
    Ids(path): Ids<OrganizationPath>,
) -> Result<Json<OrganizationRepresentation>, AdminError> {
    let organization = find(&request, path.organization).await?;
    request.close().await?;
    Ok(Json(OrganizationRepresentation::from(&organization)))
}

/// The alias cannot change: tokens name organizations by it.
async fn update(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<OrganizationPath>,
    Body(body): Body<OrganizationRepresentation>,
) -> Result<Json<OrganizationRepresentation>, AdminError> {
    let existing = find(&request, path.organization).await?;
    let organization = body.apply(existing)?;
    check_providers(&request, &organization).await?;
    let organization = request.tx.organizations().update(organization).await?;
    let representation = OrganizationRepresentation::from(&organization);
    let id = organization.id.to_string();
    let change = Change::update(AdminResource::Organization, &[segment::ORGANIZATIONS, &id])
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok(Json(representation))
}

/// Also deletes managed members, memberships, invitations and organization groups.
async fn remove(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<OrganizationPath>,
) -> Result<StatusCode, AdminError> {
    let organization = find(&request, path.organization).await?;
    let managed: Vec<OrganizationMember> = request
        .tx
        .organizations()
        .members(request.context(), organization.id, Page::ALL)
        .await?
        .into_iter()
        .filter(|member| member.membership_type == MembershipType::Managed)
        .collect();
    let deleted_users: Vec<Change> = stream::iter(&managed)
        .then(|member| delete_user(&request, member.user_id))
        .try_collect()
        .await?;
    request
        .tx
        .organizations()
        .delete(request.context(), organization.id)
        .await?;
    let id = organization.id.to_string();
    let change = Change::delete(AdminResource::Organization, &[segment::ORGANIZATIONS, &id]);
    request
        .commit(deleted_users.into_iter().chain([change]))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_user<P>(request: &AdminRequest<P>, user: UserId) -> Result<Change, AdminError> {
    request.tx.users().delete(request.context(), user).await?;
    let id = user.to_string();
    Ok(Change::delete(AdminResource::User, &[segment::USERS, &id]))
}

/// Sorted by user id.
async fn members(
    request: AdminRequest<ViewUsers>,
    Ids(path): Ids<OrganizationPath>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<OrganizationMemberRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let organization = find(&request, path.organization).await?;
    let members = request
        .tx
        .organizations()
        .members(request.context(), organization.id, paging.probe())
        .await?;
    let represented: Vec<OrganizationMemberRepresentation> = stream::iter(members)
        .then(|member| represent_member(&request, member))
        .try_collect()
        .await?;
    request.close().await?;
    Ok(Json(paging.finish(represented, |member| member)))
}

async fn represent_member<P>(
    request: &AdminRequest<P>,
    member: OrganizationMember,
) -> Result<OrganizationMemberRepresentation, AdminError> {
    let user = users::find(request, member.user_id).await?;
    Ok(OrganizationMemberRepresentation {
        user: (&user).into(),
        membership_type: member.membership_type.into(),
    })
}

/// Idempotent for the same membership type; another type is a conflict.
async fn join(
    request: AdminRequest<ManageUsers>,
    Ids(path): Ids<OrganizationPath>,
    Ids(user): Ids<UserPath>,
    Params(options): Params<MembershipOptions>,
) -> Result<StatusCode, AdminError> {
    let organization = find(&request, path.organization).await?;
    let user = users::find(&request, user.user).await?;
    if user.is_service_account() {
        return Err(AdminError::conflict(SERVICE_ACCOUNT));
    }
    let wanted = MembershipType::from(options.membership_type);
    let current = request
        .tx
        .organizations()
        .membership(request.context(), organization.id, user.id)
        .await?;
    match current {
        Some(current) if current == wanted => {
            request.close().await?;
            Ok(StatusCode::NO_CONTENT)
        }
        Some(_) => Err(AdminError::conflict(OTHER_MEMBERSHIP)),
        None => {
            request
                .tx
                .organizations()
                .add_member(request.context(), organization.id, user.id, wanted)
                .await?;
            let change = Change::create(
                AdminResource::OrganizationMembership,
                &membership_path(&organization, &user),
            );
            request.commit([change]).await?;
            Ok(StatusCode::NO_CONTENT)
        }
    }
}

/// Also leaves the organization's groups; a managed member is deleted.
async fn leave(
    request: AdminRequest<ManageUsers>,
    Ids(path): Ids<OrganizationPath>,
    Ids(user): Ids<UserPath>,
) -> Result<StatusCode, AdminError> {
    let organization = find(&request, path.organization).await?;
    let user = users::find(&request, user.user).await?;
    let membership = request
        .tx
        .organizations()
        .membership(request.context(), organization.id, user.id)
        .await?
        .ok_or_else(AdminError::not_found)?;
    let removed = Change::delete(
        AdminResource::OrganizationMembership,
        &membership_path(&organization, &user),
    );
    let changes = match membership {
        MembershipType::Managed => vec![removed, delete_user(&request, user.id).await?],
        MembershipType::Unmanaged => {
            leave_groups(&request, &organization, &user).await?;
            request
                .tx
                .organizations()
                .remove_member(request.context(), organization.id, user.id)
                .await?;
            vec![removed]
        }
    };
    request.commit(changes).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn leave_groups<P>(
    request: &AdminRequest<P>,
    organization: &Organization,
    user: &User,
) -> Result<(), AdminError> {
    let ids = request
        .tx
        .users()
        .group_memberships(request.context(), user.id)
        .await?;
    let groups = request
        .tx
        .groups()
        .get_many(request.context(), &ids)
        .await?;
    stream::iter(
        groups
            .iter()
            .filter(|group| group.organization_id == Some(organization.id)),
    )
    .then(|group| async move {
        request
            .tx
            .users()
            .leave_group(request.context(), user.id, group.id)
            .await
    })
    .try_collect::<Vec<bool>>()
    .await?;
    Ok(())
}

fn membership_path(organization: &Organization, user: &User) -> [String; 4] {
    [
        segment::ORGANIZATIONS.to_owned(),
        organization.id.to_string(),
        segment::MEMBERS.to_owned(),
        user.id.to_string(),
    ]
}

/// The organizations the user is a member of, sorted by name.
async fn of_user(
    request: AdminRequest<ViewUsers>,
    Ids(path): Ids<UserPath>,
) -> Result<Json<Vec<OrganizationRepresentation>>, AdminError> {
    let user = users::find(&request, path.user).await?;
    let ids = request
        .tx
        .organizations()
        .organizations_of(request.context(), user.id)
        .await?;
    let by_name: BTreeMap<(String, OrganizationId), Organization> = stream::iter(ids)
        .then(|id| find(&request, id))
        .map_ok(|organization| ((organization.name.clone(), organization.id), organization))
        .try_collect()
        .await?;
    request.close().await?;
    Ok(Json(
        by_name
            .values()
            .map(OrganizationRepresentation::from)
            .collect(),
    ))
}
