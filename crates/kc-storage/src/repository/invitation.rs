use async_trait::async_trait;
use kc_model::{
    Email, OrganizationId, OrganizationInvitation, OrganizationInvitationId, RealmContext,
    Timestamp,
};

use crate::error::StorageResult;
use crate::query::Page;

#[async_trait]
pub trait OrganizationInvitationRepository: Send + Sync {
    /// One invitation per (organization, e-mail); the organization must exist.
    async fn create(
        &self,
        invitation: OrganizationInvitation,
    ) -> StorageResult<OrganizationInvitation>;
    async fn get(
        &self,
        realm: RealmContext,
        id: OrganizationInvitationId,
    ) -> StorageResult<Option<OrganizationInvitation>>;
    async fn get_by_email(
        &self,
        realm: RealmContext,
        organization: OrganizationId,
        email: &Email,
    ) -> StorageResult<Option<OrganizationInvitation>>;
    /// Sorted by e-mail.
    async fn list_for_organization(
        &self,
        realm: RealmContext,
        organization: OrganizationId,
        page: Page,
    ) -> StorageResult<Vec<OrganizationInvitation>>;
    /// The organization of an invitation cannot change.
    async fn update(
        &self,
        invitation: OrganizationInvitation,
    ) -> StorageResult<OrganizationInvitation>;
    async fn delete(
        &self,
        realm: RealmContext,
        id: OrganizationInvitationId,
    ) -> StorageResult<bool>;
    /// Deletes the invitations of every realm of the tenant that expired at `now`; returns how
    /// many. At most `limit` of
    /// them go, in no order: a caller repeats the call, each in a transaction of its own, while
    /// it returns `limit` or more.
    async fn purge(&self, now: Timestamp, limit: u64) -> StorageResult<u64>;
}
