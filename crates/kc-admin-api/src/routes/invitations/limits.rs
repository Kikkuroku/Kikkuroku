//! How many invitations go out: per invited address, and per organization.

use chrono::TimeDelta;
use kc_core::recipient_limit::mail;
use kc_model::{Email, InvitationStatus, Organization};
use kc_storage::Page;

use crate::error::AdminError;
use crate::request::AdminRequest;
use crate::violation::Refusal;

/// Counts one more invitation e-mail to `email`; fails with 429 once the address got as many
/// as the period allows, from any organization of the realm and on any instance.
pub(super) async fn within_limit<P>(
    request: &AdminRequest<P>,
    email: &Email,
) -> Result<(), AdminError> {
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

/// Counts one more address `organization` invites; fails with 429 while it has as many
/// pending invitations as it may hold, or invited as many new addresses as the period allows
/// on any instance. A full organization is asked to come back after the period: when room is
/// made depends on its invitees and admins.
pub(super) async fn within_organization<P>(
    request: &AdminRequest<P>,
    organization: &Organization,
) -> Result<(), AdminError> {
    let limits = request.state.invitation_limits();
    let pending = request
        .tx
        .organization_invitations()
        .list_for_organization(request.context(), organization.id, Page::ALL)
        .await?
        .iter()
        .filter(|invitation| invitation.status(request.now) == InvitationStatus::Pending)
        .count();
    if u32::try_from(pending).unwrap_or(u32::MAX) >= limits.pending {
        let wait = TimeDelta::from_std(limits.per).unwrap_or(TimeDelta::MAX);
        return Err(AdminError::too_many_requests(
            &Refusal::TooManyPendingInvitations,
            wait,
        ));
    }
    limits
        .admit_address(
            request.tx.as_ref(),
            request.context(),
            organization.id,
            request.now,
        )
        .await?
        .map_err(|wait| AdminError::too_many_requests(&Refusal::TooManyInvitedAddresses, wait))
}
