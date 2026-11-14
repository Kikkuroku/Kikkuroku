mod clients;
mod realm;
mod roles;

use std::collections::BTreeMap;

use kc_model::Attributes;
use serde::Deserialize;

use super::mappers::KcProtocolMapper;
use super::scope_mappings::KcScopeMapping;
use super::settings::KcRealmSettings;
use crate::clients::KcClient;
use crate::roles::KcRole;
use crate::users::KcUser;

pub(crate) use self::roles::{is_built_in, is_keycloak_only};

pub(super) const INVALID_REALM: &str = "invalid realm name";

pub(super) const INVALID_SCOPE: &str = "invalid client scope name";

pub(super) const INVALID_ROLE: &str = "invalid role name";

pub(super) const INVALID_CLIENT: &str = "invalid client id";

pub(super) const INVALID_GROUP: &str = "invalid group name";

pub(super) const UNKNOWN_CLIENT: &str = "a service account names an unknown client";

pub(super) const SCOPE_MAPPING_HOLDER: &str =
    "a scope mapping names neither a client nor a client scope";

pub(super) const INVALID_SCOPE_MAPPING: &str = "a scope mapping names an invalid role or client";

pub(super) const UNKNOWN_SCOPE_MAPPING_HOLDER: &str =
    "a scope mapping names a client or client scope the export does not hold";
const INVALID_SETTING: &str = "invalid realm setting";
const UNSUPPORTED_SETTING: &str = "realm setting without a counterpart";

/// Keycloak's `RealmRepresentation`, the parts an import moves in. Unknown members are ignored.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KcRealmImport {
    pub(crate) realm: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    ssl_required: Option<String>,
    #[serde(default)]
    organizations_enabled: Option<bool>,
    #[serde(default)]
    pub(crate) client_scopes: Vec<KcClientScope>,
    #[serde(default)]
    pub(crate) roles: KcRoles,
    #[serde(default)]
    pub(crate) clients: Vec<KcClient>,
    #[serde(default)]
    pub(crate) groups: Vec<KcGroupImport>,
    #[serde(default)]
    pub(crate) users: Vec<KcUserImport>,
    /// Realm roles clients and client scopes may put in tokens.
    #[serde(default)]
    scope_mappings: Vec<KcScopeMapping>,
    /// Client roles, by their client's `clientId`, clients and client scopes may put in tokens.
    #[serde(default)]
    client_scope_mappings: BTreeMap<String, Vec<KcScopeMapping>>,
    #[serde(flatten)]
    settings: KcRealmSettings,
}

/// Keycloak's `ClientScopeRepresentation`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KcClientScope {
    pub(crate) name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    attributes: BTreeMap<String, String>,
    #[serde(default)]
    protocol_mappers: Vec<KcProtocolMapper>,
}

/// Keycloak's `RolesRepresentation`: realm roles, and client roles by `clientId`.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct KcRoles {
    #[serde(default)]
    pub(crate) realm: Vec<KcRoleImport>,
    #[serde(default)]
    pub(crate) client: BTreeMap<String, Vec<KcRoleImport>>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct KcRoleImport {
    #[serde(flatten)]
    pub(crate) role: KcRole,
    #[serde(default)]
    pub(crate) composites: Option<RoleNames>,
}

/// Role names by owner, as Keycloak writes composites: `realm` names and `client` names by
/// `clientId`.
#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct RoleNames {
    #[serde(default)]
    realm: Vec<String>,
    #[serde(default)]
    client: BTreeMap<String, Vec<String>>,
}

/// Role mappings as Keycloak writes them on users and groups.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KcRoleMappings {
    #[serde(default)]
    realm_roles: Vec<String>,
    #[serde(default)]
    client_roles: BTreeMap<String, Vec<String>>,
}

/// Keycloak's `GroupRepresentation` in an export, with its subgroups and role mappings.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KcGroupImport {
    name: String,
    #[serde(default)]
    attributes: Attributes,
    #[serde(flatten)]
    pub(crate) roles: KcRoleMappings,
    #[serde(default)]
    pub(crate) sub_groups: Vec<KcGroupImport>,
}

/// Keycloak's `UserRepresentation` in an export: a user, or the service account of the client
/// `serviceAccountClientId`, with its role mappings.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KcUserImport {
    #[serde(flatten)]
    pub(crate) user: KcUser,
    #[serde(flatten)]
    pub(crate) roles: KcRoleMappings,
    #[serde(default)]
    pub(crate) service_account_client_id: Option<String>,
}
