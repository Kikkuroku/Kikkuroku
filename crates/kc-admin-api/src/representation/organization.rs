use std::collections::BTreeMap;

use kc_model::{
    Alias, Attributes, DomainName, IdentityProviderId, IdentityProviderLink, MembershipType,
    Organization, OrganizationAdmin, OrganizationDomain, OrganizationId,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::{UserRepresentation, yes};
use crate::error::{FieldError, FieldErrors, validated};
use crate::vocabulary::{field, separator};

const EMPTY_NAME: &str = "an organization needs a name";
const UNLINKED_PROVIDER: &str = "not an identity provider of the organization";
const REDIRECT_WITHOUT_PROVIDER: &str = "redirecting needs an identity provider";
const ALIAS_CHANGED: &str = "the alias cannot be changed";

/// An organization: a customer of the realm, sharing its clients, roles and flows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OrganizationRepresentation {
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<OrganizationId>,
    pub name: String,
    pub alias: Alias,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub description: Option<String>,
    /// Where members land after logins that name no other place.
    #[serde(default)]
    pub redirect_url: Option<Url>,
    #[serde(default)]
    pub attributes: Attributes,
    /// The organization's e-mail domains.
    #[serde(default)]
    pub domains: BTreeMap<DomainName, DomainRepresentation>,
    /// The organization's own identity providers, e.g. its single sign-on.
    #[serde(default)]
    pub identity_providers: BTreeMap<IdentityProviderId, IdentityProviderLinkRepresentation>,
}

/// An e-mail domain of an organization.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DomainRepresentation {
    #[serde(default)]
    pub verified: bool,
    /// One of the organization's identity providers, for users of the domain.
    #[serde(default)]
    pub identity_provider: Option<IdentityProviderId>,
    /// Send users of the domain straight to `identityProvider`.
    #[serde(default)]
    pub auto_redirect: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IdentityProviderLinkRepresentation {
    /// Users signing in through the provider become members.
    #[serde(default)]
    pub auto_membership: bool,
    /// The membership those users get.
    #[serde(default)]
    pub membership_type: MembershipTypeRepresentation,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MembershipTypeRepresentation {
    #[default]
    Unmanaged,
    /// The user belongs to the organization: removing the membership deletes the user.
    Managed,
}

/// A member of an organization. Read-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct OrganizationMemberRepresentation {
    pub user: UserRepresentation,
    pub membership_type: MembershipTypeRepresentation,
    /// Set for members who administer the organization.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin: Option<OrganizationAdminRepresentation>,
}

/// What a member administers in its own organization, with a token of the realm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OrganizationAdminRepresentation {
    /// Reads the organization, its members and its groups.
    View,
    /// Also manages its groups and their members, removes members and appoints admins.
    Manage,
}

/// Makes a member an admin of its organization.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdminAppointment {
    pub access: OrganizationAdminRepresentation,
}

/// How a user joins an organization.
#[derive(Debug, Clone, Copy, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct MembershipOptions {
    #[serde(default)]
    pub membership_type: MembershipTypeRepresentation,
}

impl From<&Organization> for OrganizationRepresentation {
    fn from(organization: &Organization) -> Self {
        Self {
            id: Some(organization.id),
            name: organization.name.clone(),
            alias: organization.alias.clone(),
            enabled: organization.enabled,
            description: organization.description.clone(),
            redirect_url: organization.redirect_url.clone(),
            attributes: organization.attributes.clone(),
            domains: organization
                .domains
                .iter()
                .map(|(name, domain)| (name.clone(), DomainRepresentation::from(domain)))
                .collect(),
            identity_providers: organization
                .identity_providers
                .iter()
                .map(|(id, link)| (*id, IdentityProviderLinkRepresentation::from(link)))
                .collect(),
        }
    }
}

impl OrganizationRepresentation {
    /// `base` with this representation applied. The alias of `base` is kept, and a domain's
    /// identity provider must be linked to the organization; whether the providers exist is left
    /// to the caller.
    pub fn apply(self, base: Organization) -> Result<Organization, FieldErrors> {
        let name = self.name.trim().to_owned();
        let alias_changed =
            (self.alias != base.alias).then(|| FieldError::new(field::ALIAS, ALIAS_CHANGED));
        let errors: FieldErrors = name
            .is_empty()
            .then(|| FieldError::new(field::NAME, EMPTY_NAME))
            .into_iter()
            .chain(alias_changed)
            .chain(self.domains.iter().flat_map(|(domain, settings)| {
                domain_errors(domain, settings, &self.identity_providers)
            }))
            .collect();
        let organization = Organization {
            name,
            enabled: self.enabled,
            description: self.description,
            redirect_url: self.redirect_url,
            attributes: self.attributes,
            domains: self
                .domains
                .into_iter()
                .map(|(name, domain)| (name, domain.into()))
                .collect(),
            identity_providers: self
                .identity_providers
                .into_iter()
                .map(|(id, link)| (id, link.into()))
                .collect(),
            ..base
        };
        validated(organization, errors)
    }
}

fn domain_errors(
    domain: &DomainName,
    settings: &DomainRepresentation,
    linked: &BTreeMap<IdentityProviderId, IdentityProviderLinkRepresentation>,
) -> Vec<FieldError> {
    let at = |member: &str| {
        [
            field::DOMAINS,
            separator::FIELD,
            domain.as_str(),
            separator::FIELD,
            member,
        ]
        .concat()
    };
    let unlinked = settings
        .identity_provider
        .filter(|provider| !linked.contains_key(provider))
        .map(|_| FieldError::new(at(field::IDENTITY_PROVIDER), UNLINKED_PROVIDER));
    let redirect = (settings.auto_redirect && settings.identity_provider.is_none())
        .then(|| FieldError::new(at(field::AUTO_REDIRECT), REDIRECT_WITHOUT_PROVIDER));
    unlinked.into_iter().chain(redirect).collect()
}

impl From<&OrganizationDomain> for DomainRepresentation {
    fn from(domain: &OrganizationDomain) -> Self {
        Self {
            verified: domain.verified,
            identity_provider: domain.identity_provider,
            auto_redirect: domain.auto_redirect,
        }
    }
}

impl From<DomainRepresentation> for OrganizationDomain {
    fn from(domain: DomainRepresentation) -> Self {
        Self {
            verified: domain.verified,
            identity_provider: domain.identity_provider,
            auto_redirect: domain.auto_redirect,
        }
    }
}

impl From<&IdentityProviderLink> for IdentityProviderLinkRepresentation {
    fn from(link: &IdentityProviderLink) -> Self {
        Self {
            auto_membership: link.auto_membership,
            membership_type: link.membership_type.into(),
        }
    }
}

impl From<IdentityProviderLinkRepresentation> for IdentityProviderLink {
    fn from(link: IdentityProviderLinkRepresentation) -> Self {
        Self {
            auto_membership: link.auto_membership,
            membership_type: link.membership_type.into(),
        }
    }
}

impl From<OrganizationAdmin> for OrganizationAdminRepresentation {
    fn from(admin: OrganizationAdmin) -> Self {
        match admin {
            OrganizationAdmin::View => Self::View,
            OrganizationAdmin::Manage => Self::Manage,
        }
    }
}

impl From<OrganizationAdminRepresentation> for OrganizationAdmin {
    fn from(admin: OrganizationAdminRepresentation) -> Self {
        match admin {
            OrganizationAdminRepresentation::View => Self::View,
            OrganizationAdminRepresentation::Manage => Self::Manage,
        }
    }
}

impl From<MembershipType> for MembershipTypeRepresentation {
    fn from(membership: MembershipType) -> Self {
        match membership {
            MembershipType::Unmanaged => Self::Unmanaged,
            MembershipType::Managed => Self::Managed,
        }
    }
}

impl From<MembershipTypeRepresentation> for MembershipType {
    fn from(membership: MembershipTypeRepresentation) -> Self {
        match membership {
            MembershipTypeRepresentation::Unmanaged => Self::Unmanaged,
            MembershipTypeRepresentation::Managed => Self::Managed,
        }
    }
}
