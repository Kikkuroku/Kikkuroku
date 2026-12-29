use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use kc_model::{
    Alias, DomainName, EntityKind, IdentityProviderId, MembershipType, Organization,
    OrganizationId, OrganizationMember, RealmContext, RealmId, UserId,
};
use kc_storage::grouped_by;
use kc_storage::vocabulary::field;
use kc_storage::{OrganizationRepository, Page, StorageError, StorageResult};

use crate::state::{
    TenantState, count, ensure, existing, in_realm, inserted, require, require_all, search_matches,
    sorted_by,
};
use crate::transaction::MemoryTenantTransaction;

impl TenantState {
    fn check_organization(&self, organization: &Organization) -> StorageResult<()> {
        let (kind, realm) = (EntityKind::Organization, organization.realm_id);
        self.require_realm(kind, realm)?;
        let others = || {
            self.organizations
                .values()
                .filter(|o| o.realm_id == realm && o.id != organization.id)
        };
        ensure(!others().any(|o| o.name == organization.name), || {
            StorageError::duplicate(kind, field::NAME, &organization.name)
        })?;
        ensure(!others().any(|o| o.alias == organization.alias), || {
            StorageError::duplicate(kind, field::ALIAS, &organization.alias)
        })?;
        organization
            .domains
            .keys()
            .find(|domain| others().any(|o| o.domains.contains_key(*domain)))
            .map_or(Ok(()), |domain| {
                Err(StorageError::duplicate(kind, field::DOMAIN, domain))
            })?;
        require_all(
            &self.identity_providers,
            kind,
            realm,
            organization
                .domains
                .values()
                .filter_map(|domain| domain.identity_provider),
        )?;
        require_all(
            &self.identity_providers,
            kind,
            realm,
            organization.identity_providers.keys(),
        )
    }

    fn created_organization(
        &self,
        organization: Organization,
    ) -> StorageResult<(Self, Organization)> {
        self.check_organization(&organization)?;
        let organizations = inserted(&self.organizations, organization.id, organization.clone())?;
        Ok((
            Self {
                organizations,
                ..self.clone()
            },
            organization,
        ))
    }

    fn updated_organization(
        &self,
        organization: Organization,
    ) -> StorageResult<(Self, Organization)> {
        existing(&self.organizations, organization.realm_id, &organization.id)?;
        self.check_organization(&organization)?;
        let organizations = self
            .organizations
            .update(organization.id, organization.clone());
        Ok((
            Self {
                organizations,
                ..self.clone()
            },
            organization,
        ))
    }

    fn without_organization(&self, realm: RealmId, id: OrganizationId) -> Option<Self> {
        in_realm(&self.organizations, realm, &id).map(|_| {
            Self {
                organizations: self.organizations.without(&id),
                ..self.clone()
            }
            .pruned()
        })
    }

    fn with_organization_member(
        &self,
        realm: RealmId,
        organization: OrganizationId,
        user: UserId,
        membership_type: MembershipType,
    ) -> StorageResult<Option<Self>> {
        existing(&self.organizations, realm, &organization)?;
        require(&self.users, EntityKind::OrganizationMember, realm, &user)?;
        let key = (organization, user);
        Ok(
            (!self.organization_members.contains_key(&key)).then(|| Self {
                organization_members: self.organization_members.update(
                    key,
                    OrganizationMember::new(organization, user, membership_type),
                ),
                ..self.clone()
            }),
        )
    }

    fn with_updated_member(&self, realm: RealmId, member: OrganizationMember) -> Option<Self> {
        let key = (member.organization_id, member.user_id);
        in_realm(&self.organizations, realm, &member.organization_id)
            .filter(|_| self.organization_members.contains_key(&key))
            .map(|_| Self {
                organization_members: self.organization_members.update(key, member),
                ..self.clone()
            })
    }

    fn without_organization_member(
        &self,
        realm: RealmId,
        organization: OrganizationId,
        user: UserId,
    ) -> Option<Self> {
        let key = (organization, user);
        in_realm(&self.organizations, realm, &organization)
            .filter(|_| self.organization_members.contains_key(&key))
            .map(|_| Self {
                organization_members: self.organization_members.without(&key),
                ..self.clone()
            })
    }
}

#[async_trait]
impl OrganizationRepository for MemoryTenantTransaction {
    async fn create(&self, organization: Organization) -> StorageResult<Organization> {
        let organization = self.owned(organization)?;
        self.write(|state| state.created_organization(organization.clone()))
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: OrganizationId,
    ) -> StorageResult<Option<Organization>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| in_realm(&state.organizations, realm, &id).cloned()))
    }

    async fn get_by_alias(
        &self,
        realm: RealmContext,
        alias: &Alias,
    ) -> StorageResult<Option<Organization>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            state
                .organizations
                .values()
                .find(|o| o.realm_id == realm && &o.alias == alias)
                .cloned()
        }))
    }

    async fn get_by_domain(
        &self,
        realm: RealmContext,
        domain: &DomainName,
    ) -> StorageResult<Option<Organization>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            state
                .organizations
                .values()
                .find(|o| o.realm_id == realm && o.domains.contains_key(domain))
                .cloned()
        }))
    }

    async fn linked_to(
        &self,
        realm: RealmContext,
        provider: IdentityProviderId,
    ) -> StorageResult<Vec<Organization>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let linking = state
                .organizations
                .values()
                .filter(|o| o.realm_id == realm && o.identity_providers.contains_key(&provider));
            sorted_by(linking, |o| &o.name).cloned().collect()
        }))
    }

    async fn search(
        &self,
        realm: RealmContext,
        search: Option<&str>,
        page: Page,
    ) -> StorageResult<Vec<Organization>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let found = state.organizations.values().filter(|o| {
                o.realm_id == realm && search_matches(search, [o.name.as_str(), o.alias.as_str()])
            });
            page.apply(sorted_by(found, |o| &o.name)).cloned().collect()
        }))
    }

    async fn count(&self, realm: RealmContext) -> StorageResult<u64> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| count(state.organizations.values().filter(|o| o.realm_id == realm))))
    }

    async fn update(&self, organization: Organization) -> StorageResult<Organization> {
        let organization = self.owned(organization)?;
        self.write(|state| state.updated_organization(organization.clone()))
    }

    async fn delete(&self, realm: RealmContext, id: OrganizationId) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.without_organization(realm, id))
    }

    async fn add_member(
        &self,
        realm: RealmContext,
        organization: OrganizationId,
        user: UserId,
        membership_type: MembershipType,
    ) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.write_if(|state| {
            state.with_organization_member(realm, organization, user, membership_type)
        })
    }

    async fn remove_member(
        &self,
        realm: RealmContext,
        organization: OrganizationId,
        user: UserId,
    ) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.without_organization_member(realm, organization, user))
    }

    async fn membership(
        &self,
        realm: RealmContext,
        organization: OrganizationId,
        user: UserId,
    ) -> StorageResult<Option<OrganizationMember>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            in_realm(&state.organizations, realm, &organization).and_then(|_| {
                state
                    .organization_members
                    .get(&(organization, user))
                    .cloned()
            })
        }))
    }

    async fn update_member(
        &self,
        realm: RealmContext,
        member: OrganizationMember,
    ) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.write_if(|state| Ok(state.with_updated_member(realm, member.clone())))
    }

    async fn members(
        &self,
        realm: RealmContext,
        organization: OrganizationId,
        page: Page,
    ) -> StorageResult<Vec<OrganizationMember>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let members = in_realm(&state.organizations, realm, &organization)
                .into_iter()
                .flat_map(|_| state.organization_members.iter())
                .filter(|((o, _), _)| *o == organization)
                .map(|(_, member)| member.clone());
            page.apply(members).collect()
        }))
    }

    async fn memberships_of(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<Vec<OrganizationMember>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            state
                .organization_members
                .iter()
                .filter(|((organization, member), _)| {
                    *member == user && in_realm(&state.organizations, realm, organization).is_some()
                })
                .map(|(_, member)| member.clone())
                .collect()
        }))
    }

    async fn memberships_of_users(
        &self,
        realm: RealmContext,
        users: &BTreeSet<UserId>,
    ) -> StorageResult<BTreeMap<UserId, Vec<OrganizationMember>>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let memberships = state
                .organization_members
                .iter()
                .filter(|((organization, member), _)| {
                    users.contains(member)
                        && in_realm(&state.organizations, realm, organization).is_some()
                })
                .map(|(_, member)| member.clone());
            grouped_by(memberships, |member| member.user_id)
        }))
    }
}
