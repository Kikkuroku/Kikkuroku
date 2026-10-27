use std::collections::BTreeSet;

use futures::future::try_join_all;
use kc_model::vocabulary::attribute;
use kc_model::{DomainName, IdentityProviderId, MembershipType, Organization, Realm, User};
use kc_storage::{StorageResult, TenantTransaction};

use super::error::{FieldError, FieldErrorKind};

/// The organization domains an e-mail address has to be in; without any, every address is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemberDomains(BTreeSet<DomainName>);

impl MemberDomains {
    /// The domains that enabled organizations managing `user` bind to identity providers
    /// `user` is linked to.
    pub async fn of_member(
        tx: &dyn TenantTransaction,
        realm: &Realm,
        user: &User,
    ) -> StorageResult<Self> {
        if !realm.organizations_enabled {
            return Ok(Self::default());
        }
        let context = realm.context();
        let organizations = tx.organizations();
        let managing: Vec<_> = organizations
            .memberships_of(context, user.id)
            .await?
            .into_iter()
            .filter(|member| member.membership_type == MembershipType::Managed)
            .collect();
        if managing.is_empty() {
            return Ok(Self::default());
        }
        let managing = try_join_all(
            managing
                .iter()
                .map(|member| organizations.get(context, member.organization_id)),
        )
        .await?;
        let identities = tx
            .federated_identities()
            .list_for_user(context, user.id)
            .await?;
        let providers = try_join_all(identities.iter().map(|identity| {
            tx.identity_providers()
                .get_by_alias(context, &identity.identity_provider)
        }))
        .await?;
        Ok(Self::bound(
            managing.iter().flatten(),
            &providers
                .into_iter()
                .flatten()
                .map(|provider| provider.id)
                .collect(),
        ))
    }

    /// The domains that enabled organizations linking `provider` bind to it.
    pub async fn of_provider(
        tx: &dyn TenantTransaction,
        realm: &Realm,
        provider: IdentityProviderId,
    ) -> StorageResult<Self> {
        if !realm.organizations_enabled {
            return Ok(Self::default());
        }
        let linking = tx
            .organizations()
            .linked_to(realm.context(), provider)
            .await?;
        Ok(Self::bound(linking.iter(), &BTreeSet::from([provider])))
    }

    fn bound<'a>(
        organizations: impl Iterator<Item = &'a Organization>,
        providers: &BTreeSet<IdentityProviderId>,
    ) -> Self {
        Self(
            organizations
                .filter(|organization| organization.enabled)
                .flat_map(|organization| &organization.domains)
                .filter(|(_, domain)| {
                    domain
                        .identity_provider
                        .is_some_and(|provider| providers.contains(&provider))
                })
                .map(|(name, _)| name.clone())
                .collect(),
        )
    }

    /// An error on the e-mail address of `user` when it is in none of the domains.
    pub fn check(&self, user: &User) -> Option<FieldError> {
        let outside = !self.0.is_empty()
            && user.email_address().is_some_and(|address| {
                address
                    .domain()
                    .is_none_or(|domain| !self.0.contains(&domain))
            });
        outside.then(|| FieldError::new(attribute::EMAIL, FieldErrorKind::OrganizationDomain))
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use kc_model::{
        Alias, Email, OrganizationDomain, OrganizationId, RealmContext, RealmId, TenantContext,
        TenantId, UserEmail, UserId, Username,
    };

    use super::*;

    const ACME_DOMAIN: &str = "acme.example";
    const OTHER_DOMAIN: &str = "other.example";
    const ACME: &str = "acme";
    const JANE: &str = "jane";
    const EMAIL_SEPARATOR: &str = "@";

    fn realm() -> RealmContext {
        TenantContext::new(TenantId::generate()).realm(RealmId::generate())
    }

    fn domain(name: &str) -> DomainName {
        DomainName::parse(name).unwrap()
    }

    fn acme(realm: RealmContext, provider: Option<IdentityProviderId>) -> Organization {
        Organization::new(
            OrganizationId::generate(),
            realm,
            ACME,
            Alias::parse(ACME).unwrap(),
        )
        .with_domain(
            domain(ACME_DOMAIN),
            OrganizationDomain {
                identity_provider: provider,
                ..OrganizationDomain::default()
            },
        )
        .with_domain(domain(OTHER_DOMAIN), OrganizationDomain::default())
    }

    fn user(realm: RealmContext, address: Option<String>) -> User {
        let user = User::new(
            UserId::generate(),
            realm,
            Username::parse(JANE).unwrap(),
            Utc::now(),
        );
        User {
            email: address.map(|address| UserEmail {
                address: Email::parse(&address).unwrap(),
                verified: false,
            }),
            ..user
        }
    }

    fn at(domain: &str) -> Option<String> {
        [JANE, domain].join(EMAIL_SEPARATOR).into()
    }

    #[test]
    fn only_domains_bound_to_the_providers_count() {
        let realm = realm();
        let provider = IdentityProviderId::generate();
        let organization = acme(realm, Some(provider));
        let domains =
            MemberDomains::bound([&organization].into_iter(), &BTreeSet::from([provider]));

        assert_eq!(domains.check(&user(realm, at(ACME_DOMAIN))), None);
        assert_eq!(
            domains.check(&user(realm, at(OTHER_DOMAIN))),
            Some(FieldError::new(
                attribute::EMAIL,
                FieldErrorKind::OrganizationDomain
            ))
        );
        assert_eq!(domains.check(&user(realm, None)), None);
    }

    #[test]
    fn without_bound_domains_every_address_is_in() {
        let realm = realm();
        let provider = IdentityProviderId::generate();
        let unbound = acme(realm, None);
        let disabled = Organization {
            enabled: false,
            ..acme(realm, Some(provider))
        };
        let providers = BTreeSet::from([provider]);

        for organization in [unbound, disabled] {
            let domains = MemberDomains::bound([&organization].into_iter(), &providers);
            assert_eq!(domains, MemberDomains::default());
            assert_eq!(domains.check(&user(realm, at(OTHER_DOMAIN))), None);
        }
    }
}
