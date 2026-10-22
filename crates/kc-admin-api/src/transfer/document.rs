use std::collections::{BTreeMap, BTreeSet};

use kc_model::{
    Alias, Attributes, ClientIdentifier, GroupName, MapperName, RoleName, ScopeName, SecretHash,
    Username,
};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::representation::{
    ClientAuthenticationRepresentation, ConsentRepresentation, OidcRepresentation,
    ProtocolMapperRepresentation, RealmRepresentation, ScopeBindingRepresentation, yes,
};

const UNSUPPORTED_VERSION: &str = "unsupported format version";

/// The versions of the document format this build reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub enum FormatVersion {
    V1,
}

impl TryFrom<u32> for FormatVersion {
    type Error = &'static str;

    fn try_from(version: u32) -> Result<Self, Self::Error> {
        match version {
            1 => Ok(Self::V1),
            _ => Err(UNSUPPORTED_VERSION),
        }
    }
}

impl From<FormatVersion> for u32 {
    fn from(version: FormatVersion) -> Self {
        match version {
            FormatVersion::V1 => 1,
        }
    }
}

/// A realm with what it holds. Entities refer to each other by natural keys (scope names,
/// `clientId`s, role names, group paths, usernames), never by internal ids.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RealmDocument {
    pub version: FormatVersion,
    pub realm: RealmRepresentation,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub client_scopes: Vec<ClientScopeDocument>,
    /// Realm roles.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<RoleDocument>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clients: Vec<ClientDocument>,
    /// Top-level groups with their subgroups.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<GroupDocument>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<UserDocument>,
}

/// A role by natural key: a realm role, or a role of the client `client`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoleRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<ClientIdentifier>,
    pub name: RoleName,
}

/// Roles by natural key: realm roles by name, client roles by `clientId` and name.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoleRefs {
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub realm: BTreeSet<RoleName>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub clients: BTreeMap<ClientIdentifier, BTreeSet<RoleName>>,
}

impl RoleRefs {
    pub fn refs(&self) -> impl Iterator<Item = RoleRef> + '_ {
        let realm = self.realm.iter().map(|name| RoleRef {
            client: None,
            name: name.clone(),
        });
        let clients = self.clients.iter().flat_map(|(client, names)| {
            names.iter().map(|name| RoleRef {
                client: Some(client.clone()),
                name: name.clone(),
            })
        });
        realm.chain(clients)
    }

    pub fn is_empty(&self) -> bool {
        self.realm.is_empty() && self.clients.values().all(BTreeSet::is_empty)
    }
}

/// A protocol mapper referring to roles and clients by natural key.
pub type MapperDocument = ProtocolMapperRepresentation<RoleRef, ClientIdentifier>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClientScopeDocument {
    pub name: ScopeName,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub consent: ConsentRepresentation,
    #[serde(default = "yes")]
    pub include_in_token_scope: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub protocol_mappers: BTreeMap<MapperName, MapperDocument>,
    #[serde(default, skip_serializing_if = "RoleRefs::is_empty")]
    pub scope_mappings: RoleRefs,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoleDocument {
    pub name: RoleName,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Attributes::is_empty")]
    pub attributes: Attributes,
    #[serde(default, skip_serializing_if = "RoleRefs::is_empty")]
    pub composites: RoleRefs,
}

/// A client with its roles, mappers and scope mappings. A client authenticating with a secret
/// carries it as `authentication.secret`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClientDocument {
    pub client_id: ClientIdentifier,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub authentication: ClientAuthenticationRepresentation,
    #[serde(default)]
    pub oidc: OidcRepresentation,
    #[serde(default)]
    pub root_url: Option<Url>,
    #[serde(default)]
    pub home_url: Option<Url>,
    #[serde(default)]
    pub consent_required: bool,
    #[serde(default = "yes")]
    pub full_scope_allowed: bool,
    /// Client scopes by name. Unset: the realm's default scopes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_scopes: Option<BTreeMap<ScopeName, ScopeBindingRepresentation>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub protocol_mappers: BTreeMap<MapperName, MapperDocument>,
    #[serde(default, skip_serializing_if = "RoleRefs::is_empty")]
    pub scope_mappings: RoleRefs,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<RoleDocument>,
    /// Roles of the service account; only for clients using the client credentials grant.
    #[serde(default, skip_serializing_if = "RoleRefs::is_empty")]
    pub service_account_roles: RoleRefs,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
}

/// A password hashed elsewhere, in PHC string format; only hashes a built-in verifier takes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasswordDocument {
    pub hash: SecretHash,
    /// The user must change the password at the next login.
    #[serde(default)]
    pub temporary: bool,
}
