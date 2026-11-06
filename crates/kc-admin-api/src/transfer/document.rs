use std::collections::{BTreeMap, BTreeSet};

use kc_model::authz::{
    ClaimMatch, ClientAccess, DecisionStrategy, Effect, GroupAccess, GroupReach, Logic,
    OrganizationAccess, RoleAccess, Targets, TimeWindow, UserAccess,
};
use kc_model::realm::SignatureAlgorithm;
use kc_model::{
    AdminRoleMapping, Alias, Attributes, CertificateIdentity, ClientIdentifier, DomainName,
    GroupName, Locale, LoginVisibility, MapperName, PermissionName, PolicyName, ProvidedSecret,
    RoleName, ScopeName, Secret, SecretHash, StringMap, SyncMode, Username,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::representation::{
    ClientAuthenticationRepresentation, ConsentRepresentation, ExtensionRepresentation,
    IdentityProviderLinkRepresentation, IdpMappingRepresentation, MembershipTypeRepresentation,
    OidcRepresentation, OrganizationAdminRepresentation, ProtocolMapperRepresentation,
    ProviderAuthenticationRepresentation, ProviderConfigRepresentation, RealmRepresentation,
    SamlRepresentation, ScopeBindingRepresentation, ScopeParameterRepresentation,
    TenantRepresentation, yes,
};

mod applying;
mod authorization;
mod extensions;
mod settings;

pub use self::authorization::{
    AuthorizationDocument, ProtectsDocument, ResourceDocument, ResourcePermissionDocument,
    ResourceScopeDocument, SelectionDocument,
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

/// A role by natural key: a realm role, or a role of the client `client`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoleRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<ClientIdentifier>,
    pub name: RoleName,
}

/// Roles by natural key: realm roles by name, client roles by `clientId` and name.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClientScopeDocument {
    pub name: ScopeName,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub consent: ConsentRepresentation,
    #[serde(default = "yes")]
    pub include_in_token_scope: bool,
    /// What an argument names when the scope is requested as `name:argument`.
    #[serde(default)]
    pub parameter: ScopeParameterRepresentation,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub protocol_mappers: BTreeMap<MapperName, MapperDocument>,
    #[serde(default, skip_serializing_if = "RoleRefs::is_empty")]
    pub scope_mappings: RoleRefs,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoleDocument {
    pub name: RoleName,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Attributes::is_empty")]
    pub attributes: Attributes,
    #[serde(default, skip_serializing_if = "RoleRefs::is_empty")]
    pub composites: RoleRefs,
    /// Roles the role supervises.
    #[serde(default, skip_serializing_if = "RoleRefs::is_empty")]
    pub supervises: RoleRefs,
}

/// A client with its roles, mappers and scope mappings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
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
    pub authentication: ClientAuthenticationDocument,
    /// OpenID Connect settings; unset for a SAML client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<OidcRepresentation>,
    /// Makes the client a SAML 2.0 service provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saml: Option<SamlRepresentation>,
    #[serde(default)]
    pub root_url: Option<Url>,
    #[serde(default)]
    pub home_url: Option<Url>,
    #[serde(default)]
    pub consent_required: bool,
    #[serde(default)]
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
    /// The client's authorization as resource server; an OpenID Connect client without it acts
    /// as none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<AuthorizationDocument>,
}

/// How a client authenticates. Unlike the admin API's representation, a document carries the
/// secret of a client using one, in plain text or hashed; without one, a client the realm holds
/// keeps its secret.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "method",
    rename_all = "snake_case",
    deny_unknown_fields,
    rename_all_fields = "camelCase"
)]
pub enum ClientAuthenticationDocument {
    #[default]
    #[serde(rename = "none")]
    Public,
    ClientSecret {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret: Option<SecretDocument>,
    },
    PrivateKeyJwt {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        jwks_uri: Option<Url>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        jwks: Option<Value>,
    },
    TlsClientAuth {
        identity: CertificateIdentity,
    },
    SelfSignedTlsClientAuth {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        jwks_uri: Option<Url>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        jwks: Option<Value>,
    },
}

/// A client secret: at least 32 characters in plain text, or `{"hash"}` as exported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum SecretDocument {
    Plain(ProvidedSecret),
    Hashed(HashedSecret),
}

/// A client secret's hash in PHC string format, as the server stores it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HashedSecret {
    pub hash: SecretHash,
}

impl ClientAuthenticationDocument {
    /// The admin API's representation; a hashed secret is not part of it.
    pub(crate) fn representation(&self) -> ClientAuthenticationRepresentation {
        match self.clone() {
            Self::Public => ClientAuthenticationRepresentation::Public,
            Self::ClientSecret { secret } => ClientAuthenticationRepresentation::ClientSecret {
                secret_expires_at: None,
                previous_secret_expires_at: None,
                secret: match secret {
                    Some(SecretDocument::Plain(secret)) => Some(secret),
                    Some(SecretDocument::Hashed(_)) | None => None,
                },
            },
            Self::PrivateKeyJwt { jwks_uri, jwks } => {
                ClientAuthenticationRepresentation::PrivateKeyJwt { jwks_uri, jwks }
            }
            Self::TlsClientAuth { identity } => {
                ClientAuthenticationRepresentation::TlsClientAuth { identity }
            }
            Self::SelfSignedTlsClientAuth { jwks_uri, jwks } => {
                ClientAuthenticationRepresentation::SelfSignedTlsClientAuth { jwks_uri, jwks }
            }
        }
    }

    pub(crate) fn secret_hash(&self) -> Option<&SecretHash> {
        match self {
            Self::ClientSecret {
                secret: Some(SecretDocument::Hashed(hashed)),
            } => Some(&hashed.hash),
            _ => None,
        }
    }
}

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
}

/// An identity provider with its mappers. Flows are named by alias; they are not part of
/// documents, so the realm must hold them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IdentityProviderDocument {
    pub alias: Alias,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub trust_email: bool,
    #[serde(default)]
    pub store_token: bool,
    #[serde(default)]
    pub visibility: LoginVisibility,
    #[serde(default)]
    pub sync_mode: SyncMode,
    #[serde(default)]
    pub admin_roles: AdminRoleMapping,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_broker_login_flow: Option<Alias>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_broker_login_flow: Option<Alias>,
    pub config: ProviderConfigRepresentation<ProviderAuthenticationDocument>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub mappers: BTreeMap<MapperName, IdpMapperDocument>,
}

/// How the realm authenticates to an identity provider. Unlike the admin API's representation,
/// a document carries the secret, in plain text as the provider takes it; without one, a
/// provider the realm holds keeps its secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProviderAuthenticationDocument {
    ClientSecretBasic {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret: Option<Secret>,
    },
    ClientSecretPost {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret: Option<Secret>,
    },
    PrivateKeyJwt {
        algorithm: SignatureAlgorithm,
    },
    #[serde(rename_all = "camelCase")]
    SignedClientSecret {
        issuer: String,
        key_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        private_key: Option<Secret>,
    },
}

impl From<ProviderAuthenticationDocument> for ProviderAuthenticationRepresentation {
    fn from(document: ProviderAuthenticationDocument) -> Self {
        let plain = |secret: Option<Secret>| secret.map(|secret| secret.expose().to_owned());
        match document {
            ProviderAuthenticationDocument::ClientSecretBasic { secret } => {
                Self::ClientSecretBasic {
                    secret: plain(secret),
                }
            }
            ProviderAuthenticationDocument::ClientSecretPost { secret } => Self::ClientSecretPost {
                secret: plain(secret),
            },
            ProviderAuthenticationDocument::PrivateKeyJwt { algorithm } => {
                Self::PrivateKeyJwt { algorithm }
            }
            ProviderAuthenticationDocument::SignedClientSecret {
                issuer,
                key_id,
                private_key,
            } => Self::SignedClientSecret {
                issuer,
                key_id,
                private_key: plain(private_key),
            },
        }
    }
}

/// An identity provider mapper, named by its key; the role it grants by natural key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IdpMapperDocument {
    /// Roles by name, groups by path.
    pub mapping: IdpMappingRepresentation<RoleRef, String>,
    /// The provider's sync mode without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_mode: Option<SyncMode>,
}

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

/// An authorization policy; its rule names what it is about by natural key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyDocument {
    pub name: PolicyName,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub logic: Logic,
    pub rule: RuleDocument,
}

/// What a policy decides on, by natural key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RuleDocument {
    /// The asking user is one of these.
    Users(BTreeSet<Username>),
    /// The asking client is one of these.
    Clients(BTreeSet<ClientIdentifier>),
    /// Every required role is held, and at least one of all of them.
    Roles {
        #[serde(default, skip_serializing_if = "RoleRefs::is_empty")]
        required: RoleRefs,
        #[serde(default, skip_serializing_if = "RoleRefs::is_empty")]
        optional: RoleRefs,
    },
    /// The asking user belongs to one of these groups, by path.
    Groups(BTreeMap<String, GroupReach>),
    /// Every required client scope was granted to the request, and at least one of all of them.
    ClientScopes {
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        required: BTreeSet<ScopeName>,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        optional: BTreeSet<ScopeName>,
    },
    /// The asking user is a member of one of these organizations, by alias.
    Organizations(BTreeSet<Alias>),
    /// A claim of the request's token matches.
    Claim(ClaimMatch),
    Time(TimeWindow),
    /// Other policies of the document or the realm, by name, combined.
    Aggregate {
        policies: BTreeSet<PolicyName>,
        #[serde(default)]
        strategy: DecisionStrategy,
    },
}

/// A fine-grained admin permission; its grant and policies by natural key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PermissionDocument {
    pub name: PermissionName,
    #[serde(default)]
    pub description: Option<String>,
    pub grant: GrantDocument,
    #[serde(default)]
    pub effect: Effect,
    pub policies: BTreeSet<PolicyName>,
    #[serde(default)]
    pub strategy: DecisionStrategy,
}

/// The entities of one type a permission is about, by natural key, and what it allows on them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum GrantDocument {
    Users {
        targets: Targets<Username>,
        access: BTreeSet<UserAccess>,
    },
    /// Groups by path.
    Groups {
        targets: GroupTargetsDocument,
        access: BTreeSet<GroupAccess>,
    },
    Clients {
        targets: Targets<ClientIdentifier>,
        access: BTreeSet<ClientAccess>,
    },
    Roles {
        targets: Targets<RoleRef>,
        access: BTreeSet<RoleAccess>,
    },
    /// Organizations by alias.
    Organizations {
        targets: Targets<Alias>,
        access: BTreeSet<OrganizationAccess>,
    },
}

/// Groups by path: every group, these groups, or these groups and everything below them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GroupTargetsDocument {
    All,
    Only(BTreeSet<String>),
    Subtrees(BTreeSet<String>),
}
