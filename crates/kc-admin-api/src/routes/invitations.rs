use std::collections::{BTreeMap, BTreeSet};

use axum::Json;
use axum::http::StatusCode;
use chrono::TimeDelta;
use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{
    AdminResource, Client, ClientId, ClientIdentifier, Email, InvitationStatus, Organization,
    OrganizationInvitation, OrganizationInvitationId, Realm, Timestamp,
};
use kc_storage::Page;
use schemars::JsonSchema;
use serde::Deserialize;

use super::organizations::{self, OrganizationPath};
use super::realm_route;
use crate::api::{Api, Doc, get, post};
use crate::error::{AdminError, FieldError};
use crate::extract::{Body, Ids, Params};
use crate::invitation::{InvitationDelivery, InvitationNotice};
use crate::paging::{PageParams, Paged};
use crate::representation::{
    InvitationRepresentation, InvitationStatusRepresentation, NewInvitation,
};
use crate::request::{AdminRequest, Change, ManageOrganization, ViewOrganization};
use crate::vocabulary::{capture, field, segment, tag};

const ORGANIZATIONS_DISABLED: &str = "organizations are disabled in this realm";
const ORGANIZATION_DISABLED: &str = "the organization is disabled";
const UNDELIVERABLE: &str = "invitations cannot be delivered in this realm";
const ALREADY_MEMBER: &str = "the address belongs to a member already";
const PENDING: &str = "the address has a pending invitation; resend it instead";
const UNKNOWN_CLIENT: &str = "unknown client";
const CLIENT_GONE: &str = "the invitation's client no longer exists";

#[derive(Debug, Deserialize, JsonSchema)]
struct InvitationPath {
    invitation: OrganizationInvitationId,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct InvitationFilter {
    status: Option<InvitationStatusRepresentation>,
}

pub(super) fn routes() -> Api {
    let invitations = |rest: &[&str]| {
        realm_route(
            &[
                &[
                    segment::ORGANIZATIONS,
                    capture::ORGANIZATION,
                    segment::INVITATIONS,
                ],
                rest,
            ]
            .concat(),
        )
    };
    Api::new(tag::ORGANIZATIONS)
        .route(
            &invitations(&[]),
            get(
                list,
                Doc::new("List an organization's invitations")
                    .query::<InvitationFilter>()
                    .query::<PageParams>()
                    .ok::<Paged<InvitationRepresentation>>(),
            )
            .post(
                invite,
                Doc::new("Invite someone into an organization")
                    .body::<NewInvitation>()
                    .created::<InvitationRepresentation>(),
            ),
        )
        .route(
            &invitations(&[capture::INVITATION]),
            get(
                read,
                Doc::new("Read an invitation").ok::<InvitationRepresentation>(),
            )
            .delete(revoke, Doc::new("Revoke an invitation").no_content()),
        )
        .route(
            &invitations(&[capture::INVITATION, segment::RESENDS]),
            post(
                resend,
                Doc::new("Renew an invitation and deliver it again")
                    .ok::<InvitationRepresentation>(),
            ),
        )
}

/// Fails unless invitations into `organization` can be made and delivered.
fn deliverable(
    realm: &Realm,
    organization: &Organization,
    delivery: &dyn InvitationDelivery,
) -> Result<(), AdminError> {
    [
        (realm.organizations_enabled, ORGANIZATIONS_DISABLED),
        (organization.enabled, ORGANIZATION_DISABLED),
        (delivery.reaches(realm), UNDELIVERABLE),
    ]
    .into_iter()
    .find(|(holds, _)| !holds)
    .map_or(Ok(()), |(_, problem)| Err(AdminError::conflict(problem)))
}

/// How long invitations of `realm` last: as long as action links an administrator sends.
fn lifespan(realm: &Realm) -> Result<TimeDelta, AdminError> {
    TimeDelta::from_std(realm.tokens.action_tokens.admin_issued).map_err(|_| AdminError::internal())
}

async fn find<P>(
    request: &AdminRequest<P>,
    organization: &Organization,
    id: OrganizationInvitationId,
) -> Result<OrganizationInvitation, AdminError> {
    request
        .tx
        .organization_invitations()
        .get(request.context(), id)
        .await?
        .filter(|invitation| invitation.organization_id == organization.id)
        .ok_or_else(AdminError::not_found)
}

/// The enabled client with the OAuth `client_id` `id`, else a field error on `clientId`.
async fn client_named<P>(
    request: &AdminRequest<P>,
    id: &ClientIdentifier,
) -> Result<Client, AdminError> {
    request
        .tx
        .clients()
        .get_by_client_id(request.context(), id)
        .await?
        .filter(|client| client.enabled)
        .ok_or_else(|| {
            AdminError::validation(vec![FieldError::new(field::CLIENT_ID, UNKNOWN_CLIENT)])
        })
}

/// The OAuth `client_id`s of the clients `ids` that still exist.
async fn client_identifiers<P>(
    request: &AdminRequest<P>,
    ids: BTreeSet<ClientId>,
) -> Result<BTreeMap<ClientId, ClientIdentifier>, AdminError> {
    stream::iter(ids)
        .then(|id| async move { request.tx.clients().get(request.context(), id).await })
        .try_filter_map(
            |client| async move { Ok(client.map(|client| (client.id, client.client_id))) },
        )
        .try_collect()
        .await
        .map_err(AdminError::from)
}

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
        Some(_) => Err(AdminError::conflict(ALREADY_MEMBER)),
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
        return Err(AdminError::conflict(PENDING));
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

fn invitation_path(invitation: &OrganizationInvitation) -> [String; 4] {
    [
        segment::ORGANIZATIONS.to_owned(),
        invitation.organization_id.to_string(),
        segment::INVITATIONS.to_owned(),
        invitation.id.to_string(),
    ]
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

/// Delivered once committed.
async fn invite(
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
    let now = request.now;
    let invitation = OrganizationInvitation::new(
        OrganizationInvitationId::generate(),
        request.context(),
        organization.id,
        body.email,
        target,
        now,
        now + lifespan(&request.realm)?,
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
    request.commit(replaced.into_iter().chain([change])).await?;
    delivery.deliver(notice).await;
    Ok((StatusCode::CREATED, Json(representation)))
}

/// Sorted by e-mail address.
async fn list(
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

async fn read(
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

async fn revoke(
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

/// Pending and expired invitations alike last anew from now on; delivered once committed.
async fn resend(
    request: AdminRequest<ManageOrganization>,
    Ids(path): Ids<OrganizationPath>,
    Ids(invitation): Ids<InvitationPath>,
) -> Result<Json<InvitationRepresentation>, AdminError> {
    let organization = organizations::find(&request, path.organization).await?;
    let delivery = request.state.invitations();
    deliverable(&request.realm, &organization, delivery.as_ref())?;
    let invitation = find(&request, &organization, invitation.invitation).await?;
    let client = request
        .tx
        .clients()
        .get(request.context(), invitation.target.client_id)
        .await?
        .filter(|client| client.enabled)
        .ok_or_else(|| AdminError::conflict(CLIENT_GONE))?;
    let now = request.now;
    let renewed = request
        .tx
        .organization_invitations()
        .update(invitation.renewed(now, now + lifespan(&request.realm)?))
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
    request.commit([change]).await?;
    delivery.deliver(notice).await;
    Ok(Json(representation))
}
