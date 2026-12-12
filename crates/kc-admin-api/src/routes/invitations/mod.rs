mod clients;
mod entries;
mod limits;
mod sending;

use chrono::TimeDelta;
use kc_model::{Organization, OrganizationInvitation, OrganizationInvitationId, Realm};
use schemars::JsonSchema;
use serde::Deserialize;

use super::realm_route;
use crate::api::{Api, Doc, get, post};
use crate::error::AdminError;
use crate::invitation::InvitationDelivery;
use crate::paging::{PageParams, Paged};
use crate::representation::{
    InvitationRepresentation, InvitationStatusRepresentation, NewInvitation,
};
use crate::request::AdminRequest;
use crate::violation::Refusal;
use crate::vocabulary::{capture, segment, tag};

use self::entries::{list, read, revoke};
use self::sending::{invite, resend};

#[derive(Debug, Deserialize, JsonSchema)]
pub(super) struct InvitationPath {
    invitation: OrganizationInvitationId,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct InvitationFilter {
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
pub(super) fn deliverable(
    realm: &Realm,
    organization: &Organization,
    delivery: &dyn InvitationDelivery,
) -> Result<(), AdminError> {
    [
        (realm.organizations_enabled, Refusal::OrganizationsDisabled),
        (organization.enabled, Refusal::OrganizationDisabled),
        (delivery.reaches(realm), Refusal::Undeliverable),
    ]
    .into_iter()
    .find(|(holds, _)| !holds)
    .map_or(Ok(()), |(_, refusal)| Err(AdminError::conflict(&refusal)))
}

/// How long invitations of `realm` last: as long as action links an administrator sends.
pub(super) fn lifespan(realm: &Realm) -> Result<TimeDelta, AdminError> {
    TimeDelta::from_std(realm.tokens.action_tokens.admin_issued).map_err(|_| AdminError::internal())
}

pub(super) async fn find<P>(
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

pub(super) fn invitation_path(invitation: &OrganizationInvitation) -> [String; 4] {
    [
        segment::ORGANIZATIONS.to_owned(),
        invitation.organization_id.to_string(),
        segment::INVITATIONS.to_owned(),
        invitation.id.to_string(),
    ]
}
