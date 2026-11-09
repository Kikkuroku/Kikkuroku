mod clients;
mod organizations;
mod policies;
mod providers;
mod roles;
mod users;

use std::collections::BTreeMap;

use kc_model::{Locale, StringMap};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::representation::{ExtensionRepresentation, RealmRepresentation, TenantRepresentation};

mod applying;
mod authorization;
mod extensions;
mod settings;

pub use self::authorization::{
    AuthorizationDocument, ProtectsDocument, ResourceDocument, ResourcePermissionDocument,
    ResourceScopeDocument, SelectionDocument,
};

pub use self::clients::{
    ClientAuthenticationDocument, ClientDocument, ClientScopeDocument, HashedSecret, SecretDocument,
};
pub use self::organizations::{OrganizationDocument, OrganizationDomainDocument};
pub use self::policies::{
    GrantDocument, GroupTargetsDocument, PermissionDocument, PolicyDocument, RuleDocument,
};
pub use self::providers::{
    IdentityProviderDocument, IdpMapperDocument, ProviderAuthenticationDocument,
};
pub use self::roles::{MapperDocument, RoleDocument, RoleRef, RoleRefs};
pub use self::users::{
    FederatedIdentityDocument, GroupDocument, HashedPassword, MembershipDocument, PasswordDocument,
    PlainPassword, UserDocument,
};

pub use self::extensions::{ExtensionModuleDocument, ModuleBytes};
pub use self::settings::SettingsDocument;

const UNSUPPORTED_VERSION: &str = "unsupported format version";

/// The versions of the document format this build reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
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
/// `clientId`s, role names, group paths, usernames, aliases), never by internal ids.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RealmDocument {
    /// The JSON Schema the document follows, for editors; imports ignore it.
    #[serde(rename = "$schema", default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    pub version: FormatVersion,
    pub realm: RealmRepresentation,
    #[serde(default, skip_serializing_if = "SettingsDocument::is_empty")]
    pub settings: SettingsDocument,
    /// The realm's texts by locale and message key, replacing the built-in ones.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub localization: BTreeMap<Locale, StringMap>,
    /// The WebAssembly components installed in the realm; secret settings only when secrets
    /// are exported.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<ExtensionRepresentation>,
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
    /// Identity providers with their mappers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identity_providers: Vec<IdentityProviderDocument>,
    /// Organizations with their domains, identity providers and groups; their members are part
    /// of the users.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub organizations: Vec<OrganizationDocument>,
    /// Authorization policies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policies: Vec<PolicyDocument>,
    /// Fine-grained admin permissions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<PermissionDocument>,
    /// The modules of the components, last as they are large.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extension_modules: Vec<ExtensionModuleDocument>,
}

/// A tenant with all of its realms, for moving tenants between installations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TenantDocument {
    /// The JSON Schema the document follows, for editors; imports ignore it.
    #[serde(rename = "$schema", default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    pub version: FormatVersion,
    pub tenant: TenantRepresentation,
    /// The tenant's realms by name, each a realm document of its own.
    #[serde(default)]
    pub realms: Vec<RealmDocument>,
}
