use std::collections::{BTreeMap, BTreeSet};

use axum::Json;
use axum::http::StatusCode;
use kc_model::{AdminResource, ClientId, ClientIdentifier, OrganizationInvitation, Timestamp};
use kc_storage::Page;

use super::super::organizations::{self, OrganizationPath};
use crate::error::AdminError;
use crate::extract::{Ids, Params};
use crate::paging::{PageParams, Paged};
use crate::representation::InvitationRepresentation;
use crate::request::{AdminRequest, Change, ManageOrganization, ViewOrganization};

use super::clients::client_identifiers;
use super::{InvitationFilter, InvitationPath, find, invitation_path};

/// Sorted by e-mail address.
pub(super) async fn list(
    request: AdminRequest<ViewOrganization>,
    Ids(path): Ids<OrganizationPath>,
    Params(filter): Params<InvitationFilter>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<InvitationRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let organization = organizations::find(&request, path.organization).await?;
    let now = request.now;
    let invitations: Vec<OrganizationInvitation> = request
        .tx
        .organization_invitations()
        .list_for_organization(request.context(), organization.id, Page::ALL)
        .await?
        .into_iter()
        .filter(|invitation| {
            filter
                .status
                .is_none_or(|status| status == invitation.status(now).into())
        })
        .collect();
    let clients = client_identifiers(
        &request,
        invitations
            .iter()
            .map(|invitation| invitation.target.client_id)
            .collect(),
    )
    .await?;
    request.close().await?;
    Ok(Json(paging.of(invitations, represented(&clients, now))))
}

/// Invitations as of `now`, their clients known by `clients`.
fn represented(
    clients: &BTreeMap<ClientId, ClientIdentifier>,
    now: Timestamp,
) -> impl Fn(OrganizationInvitation) -> InvitationRepresentation + '_ {
    move |invitation| {
        let client = clients.get(&invitation.target.client_id).cloned();
        InvitationRepresentation::of(&invitation, client, now)
    }
}

pub(super) async fn read(
    request: AdminRequest<ViewOrganization>,
    Ids(path): Ids<OrganizationPath>,
    Ids(invitation): Ids<InvitationPath>,
) -> Result<Json<InvitationRepresentation>, AdminError> {
    let organization = organizations::find(&request, path.organization).await?;
    let invitation = find(&request, &organization, invitation.invitation).await?;
    let client = client_identifiers(&request, BTreeSet::from([invitation.target.client_id]))
        .await?
        .into_values()
        .next();
    let now = request.now;
    request.close().await?;
    Ok(Json(InvitationRepresentation::of(&invitation, client, now)))
}

pub(super) async fn revoke(
    request: AdminRequest<ManageOrganization>,
    Ids(path): Ids<OrganizationPath>,
    Ids(invitation): Ids<InvitationPath>,
) -> Result<StatusCode, AdminError> {
    let organization = organizations::find(&request, path.organization).await?;
    let invitation = find(&request, &organization, invitation.invitation).await?;
    request
        .tx
        .organization_invitations()
        .delete(request.context(), invitation.id)
        .await?;
    let change = Change::delete(
        AdminResource::OrganizationInvitation,
        &invitation_path(&invitation),
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
