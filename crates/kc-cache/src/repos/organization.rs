use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use kc_model::{
    Alias, DomainName, IdentityProviderId, MembershipType, Organization, OrganizationId,
    OrganizationMember, RealmContext, RealmScoped, UserId,
};
use kc_storage::{OrganizationRepository, Page, StorageResult};

use crate::key::Lookup;
use crate::transaction::CachedTenantTransaction;

#[async_trait]
impl OrganizationRepository for CachedTenantTransaction {
    async fn create(&self, organization: Organization) -> StorageResult<Organization> {
        self.touch(organization.realm_context());
        self.inner.organizations().create(organization).await
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: OrganizationId,
    ) -> StorageResult<Option<Organization>> {
        self.realm_level(
            realm,
            Lookup::Organization(id),
            self.inner.organizations().get(realm, id),
        )
        .await
    }

    async fn get_by_alias(
        &self,
        realm: RealmContext,
        alias: &Alias,
    ) -> StorageResult<Option<Organization>> {
        let load = self.inner.organizations().get_by_alias(realm, alias);
        self.realm_level(realm, Lookup::OrganizationByAlias(alias.clone()), load)
            .await
    }

    async fn get_by_domain(
        &self,
        realm: RealmContext,
        domain: &DomainName,
    ) -> StorageResult<Option<Organization>> {
        let load = self.inner.organizations().get_by_domain(realm, domain);
        self.realm_level(realm, Lookup::OrganizationByDomain(domain.clone()), load)
            .await
    }

    async fn linked_to(
        &self,
        realm: RealmContext,
        provider: IdentityProviderId,
    ) -> StorageResult<Vec<Organization>> {
        self.inner.organizations().linked_to(realm, provider).await
    }

    async fn search(
        &self,
        realm: RealmContext,
        search: Option<&str>,
        page: Page,
    ) -> StorageResult<Vec<Organization>> {
        self.inner.organizations().search(realm, search, page).await
    }

    async fn count(&self, realm: RealmContext) -> StorageResult<u64> {
        self.inner.organizations().count(realm).await
    }

    async fn update(&self, organization: Organization) -> StorageResult<Organization> {
        self.touch(organization.realm_context());
        self.inner.organizations().update(organization).await
    }

    async fn delete(&self, realm: RealmContext, id: OrganizationId) -> StorageResult<bool> {
        self.touch(realm);
        self.inner.organizations().delete(realm, id).await
    }

    async fn add_member(
        &self,
        realm: RealmContext,
        organization: OrganizationId,
        user: UserId,
        membership_type: MembershipType,
    ) -> StorageResult<bool> {
        self.touch_users(realm);
        self.inner
            .organizations()
            .add_member(realm, organization, user, membership_type)
            .await
    }

    async fn remove_member(
        &self,
        realm: RealmContext,
        organization: OrganizationId,
        user: UserId,
    ) -> StorageResult<bool> {
        self.touch_users(realm);
        self.inner
            .organizations()
            .remove_member(realm, organization, user)
            .await
    }

    async fn membership(
        &self,
        realm: RealmContext,
        organization: OrganizationId,
        user: UserId,
    ) -> StorageResult<Option<OrganizationMember>> {
        self.inner
            .organizations()
            .membership(realm, organization, user)
            .await
    }

    async fn update_member(
        &self,
        realm: RealmContext,
        member: OrganizationMember,
    ) -> StorageResult<bool> {
        self.touch_users(realm);
        self.inner
            .organizations()
            .update_member(realm, member)
            .await
    }

    async fn members(
        &self,
        realm: RealmContext,
        organization: OrganizationId,
        page: Page,
    ) -> StorageResult<Vec<OrganizationMember>> {
        self.inner
            .organizations()
            .members(realm, organization, page)
            .await
    }

    async fn memberships_of(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<Vec<OrganizationMember>> {
        self.user_level(
            realm,
            Lookup::UserOrganizations(user),
            self.inner.organizations().memberships_of(realm, user),
        )
        .await
    }

    async fn memberships_of_users(
        &self,
        realm: RealmContext,
        users: &BTreeSet<UserId>,
    ) -> StorageResult<BTreeMap<UserId, Vec<OrganizationMember>>> {
        self.inner
            .organizations()
            .memberships_of_users(realm, users)
            .await
    }
}
