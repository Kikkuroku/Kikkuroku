use async_trait::async_trait;
use kc_model::{
    Email, OrganizationId, OrganizationInvitation, OrganizationInvitationId, RealmContext,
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
}
