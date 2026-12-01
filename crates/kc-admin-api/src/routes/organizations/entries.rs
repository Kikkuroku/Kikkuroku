use axum::Json;
use axum::http::StatusCode;
use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{
    AdminResource, EventKind, LoginEvent, MembershipType, Organization, OrganizationId,
};
use kc_storage::Page;

use crate::error::AdminError;
use crate::extract::{Body, Ids, Params};
use crate::paging::{PageParams, Paged};
use crate::representation::OrganizationRepresentation;
use crate::request::{
    AdminRequest, Change, ManageOrganizations, ViewOrganization, ViewOrganizations,
};
use crate::version::{Precondition, Versioned};
use crate::violation::Refusal;
use crate::vocabulary::segment;

use super::links::may_manage_through;
use super::members::{delete_user, membership_event};
use super::{OrganizationFilter, OrganizationPath, check_providers, find};

pub(super) async fn list(
    request: AdminRequest<ViewOrganizations>,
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
pub(super) async fn create(
    request: AdminRequest<ManageOrganizations>,
    Body(body): Body<OrganizationRepresentation>,
) -> Result<(StatusCode, Json<OrganizationRepresentation>), AdminError> {
    if !request.realm.organizations_enabled {
        return Err(AdminError::conflict(&Refusal::OrganizationsDisabled));
    }
    let base = Organization::new(
        OrganizationId::generate(),
        request.context(),
        body.name.clone(),
        body.alias.clone(),
    );
    let organization = body.apply(base)?;
    check_providers(&request, &organization).await?;
    may_manage_through(&request, None, &organization).await?;
    let organization = request.tx.organizations().create(organization).await?;
    let representation = OrganizationRepresentation::from(&organization);
    let id = organization.id.to_string();
    let change = Change::create(AdminResource::Organization, &[segment::ORGANIZATIONS, &id])
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

pub(super) async fn read(
    request: AdminRequest<ViewOrganization>,
    Ids(path): Ids<OrganizationPath>,
) -> Result<Versioned<OrganizationRepresentation>, AdminError> {
    let organization = find(&request, path.organization).await?;
    request.close().await?;
    Versioned::new(OrganizationRepresentation::from(&organization))
}

/// The alias cannot change: tokens name organizations by it.
pub(super) async fn update(
    request: AdminRequest<ManageOrganizations>,
    Ids(path): Ids<OrganizationPath>,
    precondition: Precondition,
    Body(body): Body<OrganizationRepresentation>,
) -> Result<Versioned<OrganizationRepresentation>, AdminError> {
    let existing = find(&request, path.organization).await?;
    precondition.check(&OrganizationRepresentation::from(&existing))?;
    let organization = body.apply(existing.clone())?;
    check_providers(&request, &organization).await?;
    may_manage_through(&request, Some(&existing), &organization).await?;
    let organization = request.tx.organizations().update(organization).await?;
    let representation = OrganizationRepresentation::from(&organization);
    let id = organization.id.to_string();
    let change = Change::update(AdminResource::Organization, &[segment::ORGANIZATIONS, &id])
        .with_representation(&representation);
    request.commit([change]).await?;
    Versioned::new(representation)
}

/// Also deletes managed members, memberships, invitations and organization groups.
pub(super) async fn remove(
    request: AdminRequest<ManageOrganizations>,
    Ids(path): Ids<OrganizationPath>,
) -> Result<StatusCode, AdminError> {
    let organization = find(&request, path.organization).await?;
    let members = request
        .tx
        .organizations()
        .members(request.context(), organization.id, Page::ALL)
        .await?;
    let left: Vec<LoginEvent> = members
        .iter()
        .map(|member| membership_event(&request, EventKind::LeaveOrganization, member))
        .collect();
    let managed = members
        .iter()
        .filter(|member| member.membership_type == MembershipType::Managed);
    let deleted_users: Vec<Change> = stream::iter(managed)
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
        .commit_with(deleted_users.into_iter().chain([change]), left)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
