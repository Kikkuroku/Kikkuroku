mod invitation;
mod theme;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use url::Url;

pub use self::invitation::{InvitationStatus, InvitationTarget, OrganizationInvitation};
pub use self::theme::OrganizationTheme;
use crate::Attributes;
use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{IdentityProviderId, OrganizationId, RealmId, TenantId, UserId};
use crate::names::{Alias, DomainName};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Organization {
    pub id: OrganizationId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub name: String,
    pub alias: Alias,
    pub enabled: bool,
    pub description: Option<String>,
    pub redirect_url: Option<Url>,
    pub attributes: Attributes,
    pub domains: BTreeMap<DomainName, OrganizationDomain>,
    pub identity_providers: BTreeMap<IdentityProviderId, IdentityProviderLink>,
    /// The organization's look at logins for it.
    #[serde(default)]
    pub theme: OrganizationTheme,
}

impl Organization {
    #[must_use]
    pub fn new(
        id: OrganizationId,
        realm: RealmContext,
        name: impl Into<String>,
        alias: Alias,
    ) -> Self {
        Self {
            id,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            name: name.into(),
            alias,
            enabled: true,
            description: None,
            redirect_url: None,
            attributes: Attributes::new(),
            domains: BTreeMap::new(),
            identity_providers: BTreeMap::new(),
            theme: OrganizationTheme::default(),
        }
    }

    #[must_use]
    pub fn with_domain(self, name: DomainName, domain: OrganizationDomain) -> Self {
        let domains = self.domains.into_iter().chain([(name, domain)]).collect();
        Self { domains, ..self }
    }

    #[must_use]
    pub fn with_identity_provider(
        self,
        provider: IdentityProviderId,
        link: IdentityProviderLink,
    ) -> Self {
        let identity_providers = self
            .identity_providers
            .into_iter()
            .chain([(provider, link)])
            .collect();
        Self {
            identity_providers,
            ..self
        }
    }
}

impl_realm_scoped!(Organization => Organization);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizationDomain {
    pub verified: bool,
    pub identity_provider: Option<IdentityProviderId>,
    /// Redirect users of this domain straight to `identity_provider`.
    pub auto_redirect: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityProviderLink {
    /// Users logging in through the provider become members.
    pub auto_membership: bool,
    pub membership_type: MembershipType,
}

#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MembershipType {
    #[default]
    Unmanaged,
    /// The user's lifecycle is bound to the organization.
    Managed,
}

/// What a member administers in its own organization.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrganizationAdmin {
    /// Reads the organization, its members and its groups.
    View,
    /// Also manages its groups and their members, removes members and appoints admins.
    Manage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizationMember {
    pub organization_id: OrganizationId,
    pub user_id: UserId,
    pub membership_type: MembershipType,
    /// Set for members who administer the organization.
    pub admin: Option<OrganizationAdmin>,
}

impl OrganizationMember {
    #[must_use]
    pub fn new(
        organization_id: OrganizationId,
        user_id: UserId,
        membership_type: MembershipType,
    ) -> Self {
        Self {
            organization_id,
            user_id,
            membership_type,
            admin: None,
        }
    }

    #[must_use]
    pub fn with_membership_type(self, membership_type: MembershipType) -> Self {
        Self {
            membership_type,
            ..self
        }
    }

    #[must_use]
    pub fn with_admin(self, admin: Option<OrganizationAdmin>) -> Self {
        Self { admin, ..self }
    }
}
