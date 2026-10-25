//! Delivering organization invitations: a port the server implements, e.g. by e-mail.

use std::fmt;

use async_trait::async_trait;
use kc_model::{ClientIdentifier, Organization, OrganizationInvitation, Realm, TenantName};
use kc_storage::TenantTransaction;

use crate::error::AdminError;

/// An invitation that was made or renewed, with what delivering it takes.
#[derive(Debug, Clone)]
pub struct InvitationNotice {
    pub tenant: TenantName,
    pub realm: Realm,
    /// The realm's issuer identifier, which signs the invitation's link.
    pub issuer: String,
    pub organization: Organization,
    pub invitation: OrganizationInvitation,
    /// The OAuth `client_id` of the invitation's target client.
    pub client: ClientIdentifier,
}

/// Hands invitations to their invitees.
#[async_trait]
pub trait InvitationDelivery: Send + Sync + fmt::Debug {
    /// Whether invitations of `realm` can be delivered; checked before an invitation is made.
    fn reaches(&self, realm: &Realm) -> bool;

    /// Queues the invitation's delivery within `tx`, the request's transaction, so that it
    /// happens only once the request committed.
    async fn queue(
        &self,
        tx: &dyn TenantTransaction,
        notice: InvitationNotice,
    ) -> Result<(), AdminError>;

    /// Starts delivering what a request queued, once it committed.
    fn flush(&self);
}

/// Delivers nothing, so the admin API refuses to make invitations.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoDelivery;

#[async_trait]
impl InvitationDelivery for NoDelivery {
    fn reaches(&self, _: &Realm) -> bool {
        false
    }

    async fn queue(
        &self,
        _: &dyn TenantTransaction,
        _: InvitationNotice,
    ) -> Result<(), AdminError> {
        Ok(())
    }

    fn flush(&self) {}
}
