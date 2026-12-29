use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use kc_model::{
    Alias, DomainName, IdentityProviderId, MembershipType, Organization, OrganizationId,
    OrganizationMember, RealmContext, UserId,
};

use crate::error::StorageResult;
use crate::query::Page;

#[async_trait]
pub trait OrganizationRepository: Send + Sync {
    /// Names, aliases and domains are unique within the realm.
    async fn create(&self, organization: Organization) -> StorageResult<Organization>;
    async fn get(
        &self,
        realm: RealmContext,
        id: OrganizationId,
    ) -> StorageResult<Option<Organization>>;
    async fn get_by_alias(
        &self,
        realm: RealmContext,
        alias: &Alias,
    ) -> StorageResult<Option<Organization>>;
    async fn get_by_domain(
        &self,
        realm: RealmContext,
        domain: &DomainName,
    ) -> StorageResult<Option<Organization>>;
    /// Organizations linking the identity provider `provider`; sorted by name.
    async fn linked_to(
        &self,
        realm: RealmContext,
        provider: IdentityProviderId,
    ) -> StorageResult<Vec<Organization>>;
    /// `search` is a case-insensitive substring of name or alias; sorted by name.
    async fn search(
        &self,
        realm: RealmContext,
        search: Option<&str>,
        page: Page,
    ) -> StorageResult<Vec<Organization>>;
    async fn count(&self, realm: RealmContext) -> StorageResult<u64>;
    async fn update(&self, organization: Organization) -> StorageResult<Organization>;
    /// Also deletes memberships, invitations and organization groups.
    async fn delete(&self, realm: RealmContext, id: OrganizationId) -> StorageResult<bool>;

    /// A member without admin; `false` if the user already is a member (the membership is left
    /// unchanged). `NotFound` for a missing organization, `InvalidReference` for a missing user.
    async fn add_member(
        &self,
        realm: RealmContext,
        organization: OrganizationId,
        user: UserId,
        membership_type: MembershipType,
    ) -> StorageResult<bool>;
    async fn remove_member(
        &self,
        realm: RealmContext,
        organization: OrganizationId,
        user: UserId,
    ) -> StorageResult<bool>;
    async fn membership(
        &self,
        realm: RealmContext,
        organization: OrganizationId,
        user: UserId,
    ) -> StorageResult<Option<OrganizationMember>>;
    /// Replaces the membership type and the admin of an existing member; `false` if the user is
    /// not a member of the organization.
    async fn update_member(
        &self,
        realm: RealmContext,
        member: OrganizationMember,
    ) -> StorageResult<bool>;
    /// Sorted by user id.
    async fn members(
        &self,
        realm: RealmContext,
        organization: OrganizationId,
        page: Page,
    ) -> StorageResult<Vec<OrganizationMember>>;
    /// The user's memberships in the realm's organizations; sorted by organization id.
    async fn memberships_of(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<Vec<OrganizationMember>>;
    /// The memberships of each of `users` that has any, sorted as [`Self::memberships_of`]
    /// sorts them.
    async fn memberships_of_users(
        &self,
        realm: RealmContext,
        users: &BTreeSet<UserId>,
    ) -> StorageResult<BTreeMap<UserId, Vec<OrganizationMember>>>;
}
