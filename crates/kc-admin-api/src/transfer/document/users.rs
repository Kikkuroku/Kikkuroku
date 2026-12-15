use std::collections::{BTreeMap, BTreeSet};

use kc_model::{
    Alias, Attributes, ClientIdentifier, GroupName, ScopeName, Secret, SecretHash, Username,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::representation::{MembershipTypeRepresentation, OrganizationAdminRepresentation, yes};

use super::roles::RoleRefs;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GroupDocument {
    pub name: GroupName,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Attributes::is_empty")]
    pub attributes: Attributes,
    #[serde(default, skip_serializing_if = "RoleRefs::is_empty")]
    pub roles: RoleRefs,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sub_groups: Vec<GroupDocument>,
}

/// A user, validated by the realm's user profile like one created through the admin API, but
/// without the realm's default required actions and groups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserDocument {
    pub username: Username,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub email_verified: bool,
    #[serde(default)]
    pub first_name: Option<String>,
    #[serde(default)]
    pub last_name: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Attributes::is_empty")]
    pub attributes: Attributes,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub required_actions: BTreeSet<Alias>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<PasswordDocument>,
    #[serde(default, skip_serializing_if = "RoleRefs::is_empty")]
    pub roles: RoleRefs,
    /// Group paths, e.g. `/engineering/backend`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub groups: BTreeSet<String>,
    /// The user's accounts at identity providers, by provider alias.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub federated_identities: BTreeMap<Alias, FederatedIdentityDocument>,
    /// The client scopes the user consented to, by client.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub consents: BTreeMap<ClientIdentifier, BTreeSet<ScopeName>>,
    /// The user's memberships, by organization alias.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub organizations: BTreeMap<Alias, MembershipDocument>,
}

/// A user's membership in an organization.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MembershipDocument {
    #[serde(default)]
    pub membership_type: MembershipTypeRepresentation,
    /// Set for members who administer the organization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin: Option<OrganizationAdminRepresentation>,
    /// The organization's groups the user is a member of, by path within the organization.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub groups: BTreeSet<String>,
}

/// A user's account at an identity provider, as the admin API links it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FederatedIdentityDocument {
    /// The user's subject at the provider.
    pub user_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
}

/// A user's password: `{"hash"}` hashed elsewhere, or `{"value"}` in plain text, which the
/// realm's password policy checks and the server hashes on import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum PasswordDocument {
    Hashed(HashedPassword),
    Plain(PlainPassword),
}

impl PasswordDocument {
    /// The user must change the password at the next login.
    pub fn temporary(&self) -> bool {
        match self {
            Self::Hashed(password) => password.temporary,
            Self::Plain(password) => password.temporary,
        }
    }
}

/// A password hash in PHC string format; only hashes a built-in verifier takes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HashedPassword {
    pub hash: SecretHash,
    #[serde(default)]
    pub temporary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PlainPassword {
    pub value: Secret,
    #[serde(default)]
    pub temporary: bool,
    /// The hash of `value` when it was computed ahead of the import, so that the import stores
    /// it instead of hashing; no part of a document.
    #[serde(skip)]
    #[schemars(skip)]
    pub hashed: Option<SecretHash>,
}
