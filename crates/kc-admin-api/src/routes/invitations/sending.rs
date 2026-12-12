use axum::Json;
use axum::http::StatusCode;
use chrono::TimeDelta;
use kc_authn::required_action::RESEND_COOLDOWN;
use kc_core::recipient_limit::mail;
use kc_model::{
    AdminResource, ClientIdentifier, Email, InvitationStatus, Organization, OrganizationInvitation,
    OrganizationInvitationId, SaturatingTime,
};

use super::super::organizations::{self, OrganizationPath};
use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::invitation::InvitationNotice;
use crate::representation::{InvitationRepresentation, NewInvitation};
use crate::request::{AdminRequest, Change, ManageOrganization};
use crate::violation::Refusal;
use crate::vocabulary::segment;

use super::clients::client_named;
use super::{InvitationPath, deliverable, find, invitation_path, lifespan};

/// Fails when a member of `organization` has the address `email`.
async fn refuse_members<P>(
    request: &AdminRequest<P>,
    organization: &Organization,
    email: &Email,
) -> Result<(), AdminError> {
    let Some(user) = request
        .tx
        .users()
        .get_by_email(request.context(), email)
        .await?
    else {
        return Ok(());
    };
    match request
        .tx
        .organizations()
        .membership(request.context(), organization.id, user.id)
        .await?
    {
        Some(_) => Err(AdminError::conflict(&Refusal::AlreadyMember)),
        None => Ok(()),
    }
}

/// Fails when `email` has a pending invitation into `organization`; deletes an expired one.
async fn replace_expired<P>(
    request: &AdminRequest<P>,
    organization: &Organization,
    email: &Email,
) -> Result<Option<Change>, AdminError> {
    let Some(existing) = request
        .tx
        .organization_invitations()
        .get_by_email(request.context(), organization.id, email)
        .await?
    else {
        return Ok(None);
    };
    if existing.status(request.now) == InvitationStatus::Pending {
        return Err(AdminError::conflict(&Refusal::PendingInvitation));
    }
    request
        .tx
        .organization_invitations()
        .delete(request.context(), existing.id)
        .await?;
    Ok(Some(Change::delete(
        AdminResource::OrganizationInvitation,
        &invitation_path(&existing),
    )))
}

fn notice<P>(
    request: &AdminRequest<P>,
    organization: Organization,
    invitation: OrganizationInvitation,
    client: ClientIdentifier,
) -> InvitationNotice {
    InvitationNotice {
        tenant: request.tenant.name.clone(),
        realm: request.realm.clone(),
        issuer: request.issuer(),
        organization,
        invitation,
        client,
    }
}

/// Counts one more invitation e-mail to `email`; fails with 429 once the address got as many
/// as the period allows, from any organization of the realm and on any instance.
async fn within_limit<P>(request: &AdminRequest<P>, email: &Email) -> Result<(), AdminError> {
    request
        .state
        .recipient_limit()
        .admit(
            request.tx.as_ref(),
            request.context(),
            mail::INVITATION,
            email,
            request.now,
        )
        .await?
        .map_err(|wait| AdminError::too_many_requests(&Refusal::TooManyInvitations, wait))
}

/// Delivered once committed.
pub(super) async fn invite(
    request: AdminRequest<ManageOrganization>,
    Ids(path): Ids<OrganizationPath>,
    Body(body): Body<NewInvitation>,
) -> Result<(StatusCode, Json<InvitationRepresentation>), AdminError> {
    let organization = organizations::find(&request, path.organization).await?;
    let delivery = request.state.invitations();
    deliverable(&request.realm, &organization, delivery.as_ref())?;
    let client = client_named(&request, &body.client_id).await?;
    let target = body.target(&client, &organization)?;
    refuse_members(&request, &organization, &body.email).await?;
    let replaced = replace_expired(&request, &organization, &body.email).await?;
    within_limit(&request, &body.email).await?;
    let now = request.now;
    let invitation = OrganizationInvitation::new(
        OrganizationInvitationId::generate(),
        request.context(),
        organization.id,
        body.email,
        target,
        now,
        now.saturating_add(lifespan(&request.realm)?),
    )
    .with_names(body.first_name, body.last_name);
    let invitation = request
        .tx
        .organization_invitations()
        .create(invitation)
        .await?;
    let representation =
        InvitationRepresentation::of(&invitation, Some(client.client_id.clone()), now);
    let change = Change::create(
        AdminResource::OrganizationInvitation,
        &invitation_path(&invitation),
    )
    .with_representation(&representation);
    let notice = notice(&request, organization, invitation, client.client_id);
    delivery.queue(request.tx.as_ref(), notice).await?;
    request.commit(replaced.into_iter().chain([change])).await?;
    delivery.flush();
    Ok((StatusCode::CREATED, Json(representation)))
}

/// Fails while `invitation` was sent, or sent again, within the cooldown of e-mailed links.
fn cooled_down<P>(
    request: &AdminRequest<P>,
    invitation: &OrganizationInvitation,
) -> Result<(), AdminError> {
    let cooldown = TimeDelta::from_std(RESEND_COOLDOWN).map_err(|_| AdminError::internal())?;
    if request.now.signed_duration_since(invitation.created_at) < cooldown {
        Err(AdminError::conflict(&Refusal::ResentTooSoon))
    } else {
        Ok(())
    }
}

/// Pending and expired invitations alike last anew from now on; delivered again once
/// committed. An invitation is sent again once per cooldown.
pub(super) async fn resend(
    request: AdminRequest<ManageOrganization>,
    Ids(path): Ids<OrganizationPath>,
    Ids(invitation): Ids<InvitationPath>,
) -> Result<Json<InvitationRepresentation>, AdminError> {
    let organization = organizations::find(&request, path.organization).await?;
    let delivery = request.state.invitations();
    deliverable(&request.realm, &organization, delivery.as_ref())?;
    let invitation = find(&request, &organization, invitation.invitation).await?;
    cooled_down(&request, &invitation)?;
    within_limit(&request, &invitation.email).await?;
    let client = request
        .tx
        .clients()
        .get(request.context(), invitation.target.client_id)
        .await?
        .filter(|client| client.enabled)
        .ok_or_else(|| AdminError::conflict(&Refusal::ClientGone))?;
    let now = request.now;
    let renewed = request
        .tx
        .organization_invitations()
        .update(invitation.renewed(now, now.saturating_add(lifespan(&request.realm)?)))
        .await?;
    let representation =
        InvitationRepresentation::of(&renewed, Some(client.client_id.clone()), now);
    let path = invitation_path(&renewed)
        .into_iter()
        .chain([segment::RESENDS.to_owned()])
        .collect::<Vec<_>>();
    let change = Change::action(AdminResource::OrganizationInvitation, &path)
        .with_representation(&representation);
    let notice = notice(&request, organization, renewed, client.client_id);
    delivery.queue(request.tx.as_ref(), notice).await?;
    request.commit([change]).await?;
    delivery.flush();
    Ok(Json(representation))
}
