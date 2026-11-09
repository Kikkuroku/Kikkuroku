use std::collections::BTreeMap;

use kc_model::{Alias, Attributes, DomainName};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::representation::{IdentityProviderLinkRepresentation, yes};

use super::users::GroupDocument;

/// An organization, its identity providers named by alias.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OrganizationDocument {
    pub alias: Alias,
    pub name: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub description: Option<String>,
    /// Where members land after logins that name no other place.
    #[serde(default)]
    pub redirect_url: Option<Url>,
    #[serde(default, skip_serializing_if = "Attributes::is_empty")]
    pub attributes: Attributes,
    /// The organization's e-mail domains, by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub domains: BTreeMap<DomainName, OrganizationDomainDocument>,
    /// The identity providers linked to the organization, by alias.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub identity_providers: BTreeMap<Alias, IdentityProviderLinkRepresentation>,
    /// The organization's groups with their subgroups.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<GroupDocument>,
}

/// An e-mail domain of an organization.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OrganizationDomainDocument {
    #[serde(default)]
    pub verified: bool,
    /// One of the organization's identity providers, by alias, for users of the domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_provider: Option<Alias>,
    /// Send users of the domain straight to `identityProvider`.
    #[serde(default)]
    pub auto_redirect: bool,
}
