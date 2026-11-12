use std::collections::{BTreeMap, BTreeSet};

use axum::http::StatusCode;
use kc_admin_api::representation::{
    ClientScopeRepresentation, ConsentRepresentation, RealmRepresentation,
    ScopeParameterRepresentation, TlsRequired,
};
use kc_admin_api::transfer::{
    ClientDocument, ClientScopeDocument, FormatVersion, GroupDocument, RealmDocument, RoleDocument,
    RoleRefs, UserDocument,
};
use kc_model::realm::SubgroupAttributes;
use kc_model::vocabulary::scope::ORGANIZATION as ORGANIZATION_SCOPE;
use kc_model::vocabulary::{admin_cli, management};
use kc_model::{Attributes, ClientIdentifier, GroupName, RealmName, RoleName, ScopeName};
use serde::Deserialize;

use super::mappers::{self, KcProtocolMapper};
use super::scope_mappings::{Holder, KcScopeMapping, Unmapped, applied, scope_mappings};
use super::settings::{KcRealmSettings, Unsettled};
use crate::clients::{KcClient, native_scope};
use crate::error::CompatError;
use crate::roles::KcRole;
use crate::users::KcUser;
use crate::vocabulary::{attribute, client, import};

const INVALID_REALM: &str = "invalid realm name";
const INVALID_SCOPE: &str = "invalid client scope name";
const INVALID_ROLE: &str = "invalid role name";
const INVALID_CLIENT: &str = "invalid client id";
const INVALID_GROUP: &str = "invalid group name";
const UNKNOWN_CLIENT: &str = "a service account names an unknown client";
const SCOPE_MAPPING_HOLDER: &str = "a scope mapping names neither a client nor a client scope";
const INVALID_SCOPE_MAPPING: &str = "a scope mapping names an invalid role or client";
const UNKNOWN_SCOPE_MAPPING_HOLDER: &str =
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

impl KcRealmImport {
    /// The native realm this document creates.
    pub(crate) fn native_realm(&self) -> Result<RealmRepresentation, CompatError> {
        let name = RealmName::parse(&self.realm)
            .map_err(|_| CompatError::status(StatusCode::BAD_REQUEST, INVALID_REALM))?;
        let tls_required = match self.ssl_required.as_deref() {
            Some(import::TLS_ALL) => TlsRequired::All,
            _ => TlsRequired::External,
        };
        Ok(RealmRepresentation {
            id: None,
            name: Some(name),
            display_name: self.display_name.clone(),
            enabled: self.enabled.unwrap_or(true),
            tls_required,
            organizations_enabled: self.organizations_enabled.unwrap_or_default(),
            subgroup_attributes: SubgroupAttributes::default(),
        })
    }
}

impl KcClientScope {
    /// Scopes of other protocols than OpenID Connect are left out, and so are built-in scopes
    /// the realm has under their native name.
    pub(crate) fn is_imported(&self) -> bool {
        self.protocol
            .as_deref()
            .is_none_or(|protocol| protocol == client::OPENID_CONNECT)
            && native_scope(&self.name) == self.name
    }

    pub(crate) fn to_native(&self) -> Result<ClientScopeRepresentation, CompatError> {
        let name = ScopeName::parse(&self.name)
            .map_err(|_| CompatError::status(StatusCode::BAD_REQUEST, INVALID_SCOPE))?;
        Ok(ClientScopeRepresentation {
            id: None,
            name,
            description: self.description.clone(),
            consent: self.consent(),
            include_in_token_scope: !self.is_false(import::INCLUDE_IN_TOKEN_SCOPE),
            parameter: self.parameter(),
        })
    }

    /// Keycloak's built-in `organization` scope takes an organization alias as argument, and
    /// its delegation scope types a username or client id.
    fn parameter(&self) -> ScopeParameterRepresentation {
        match self
            .attributes
            .get(import::PARAMETERIZED_SCOPE_TYPE)
            .map(String::as_str)
        {
            Some(import::USER_DELEGATION_TYPE) => ScopeParameterRepresentation::UserDelegation,
            Some(import::CLIENT_DELEGATION_TYPE) => ScopeParameterRepresentation::ClientDelegation,
            _ if self.name == ORGANIZATION_SCOPE => ScopeParameterRepresentation::Organization,
            _ => ScopeParameterRepresentation::None,
        }
    }

    fn consent(&self) -> ConsentRepresentation {
        if self.is_false(import::DISPLAY_ON_CONSENT_SCREEN) {
            ConsentRepresentation::Hidden
        } else {
            ConsentRepresentation::Shown {
                text: self
                    .attributes
                    .get(import::CONSENT_SCREEN_TEXT)
                    .filter(|text| !text.is_empty())
                    .cloned(),
            }
        }
    }

    fn is_false(&self, name: &str) -> bool {
        self.attributes
            .get(name)
            .is_some_and(|value| value == attribute::FALSE)
    }
}

impl KcRealmImport {
    /// The realm document of this export: what keycloak-rs can take, Keycloak's own clients,
    /// their roles and references to them left out. Service accounts become the roles of their
    /// clients.
    pub(crate) fn into_document(self) -> Result<RealmDocument, CompatError> {
        let realm = self.native_realm()?;
        let settings = self.settings.to_document().map_err(unsettled)?;
        let client_scopes = self
            .client_scopes
            .iter()
            .filter(|scope| scope.is_imported())
            .map(KcClientScope::to_document)
            .collect::<Result<_, _>>()?;
        let roles = documents(self.roles.realm)?;
        let (accounts, users): (Vec<KcUserImport>, Vec<KcUserImport>) = self
            .users
            .into_iter()
            .partition(|user| user.service_account_client_id.is_some());
        let service_accounts = service_accounts(accounts)?;
        let clients = client_documents(self.clients, &self.roles.client, &service_accounts)?;
        let mapped = scope_mappings(&self.scope_mappings, &self.client_scope_mappings)
            .and_then(|mapped| applied(&mapped, clients, client_scopes))
            .map_err(unmapped)?;
        let (clients, client_scopes) = mapped;
        let groups = self
            .groups
            .into_iter()
            .map(KcGroupImport::into_document)
            .collect::<Result<_, _>>()?;
        let users = users
            .into_iter()
            .map(|user| user.user.into_document(user.roles.into_refs()?))
            .collect::<Result<Vec<UserDocument>, _>>()?;
        Ok(RealmDocument {
            schema: None,
            version: FormatVersion::V1,
            realm,
            settings,
            localization: BTreeMap::new(),
            extensions: Vec::new(),
            client_scopes,
            roles,
            clients,
            groups,
            users,
            identity_providers: Vec::new(),
            organizations: Vec::new(),
            policies: Vec::new(),
            permissions: Vec::new(),
            extension_modules: Vec::new(),
        })
    }
}

/// Why a realm setting was refused, naming the setting and the value.
fn unsettled(why: Unsettled) -> CompatError {
    let message = match why {
        Unsettled::Invalid { setting, value } => format!("{INVALID_SETTING} {setting}: {value}"),
        Unsettled::Unsupported { setting, value } => {
            format!("{UNSUPPORTED_SETTING} {setting}: {value}")
        }
    };
    CompatError::status(StatusCode::BAD_REQUEST, &message)
}

/// Why scope mappings were refused, as Keycloak answers.
fn unmapped(why: Unmapped) -> CompatError {
    let message = match why {
        Unmapped::NoHolder => SCOPE_MAPPING_HOLDER.to_owned(),
        Unmapped::InvalidName(name) => format!("{INVALID_SCOPE_MAPPING}: {name}"),
        Unmapped::UnknownHolder(Holder::Client(name) | Holder::ClientScope(name)) => {
            format!("{UNKNOWN_SCOPE_MAPPING_HOLDER}: {name}")
        }
    };
    CompatError::status(StatusCode::BAD_REQUEST, &message)
}

/// The clients of Keycloak's export apart from Keycloak's own and the blueprint's, which every
/// new realm has already, with their roles and the roles of their service accounts; every
/// service account must belong to one of them.
fn client_documents(
    clients: Vec<KcClient>,
    roles: &BTreeMap<String, Vec<KcRoleImport>>,
    service_accounts: &BTreeMap<String, RoleRefs>,
) -> Result<Vec<ClientDocument>, CompatError> {
    let kept: Vec<KcClient> = clients
        .into_iter()
        .filter(|client| {
            client
                .client_id()
                .is_some_and(|id| !is_keycloak_only(id) && !is_built_in(id))
        })
        .collect();
    let known: BTreeSet<&str> = kept.iter().filter_map(KcClient::client_id).collect();
    if service_accounts
        .keys()
        .any(|client| !known.contains(client.as_str()))
    {
        return Err(CompatError::status(StatusCode::BAD_REQUEST, UNKNOWN_CLIENT));
    }
    kept.into_iter()
        .map(|client| {
            let client_id = client.client_id().unwrap_or_default().to_owned();
            let client_roles = roles.get(&client_id).cloned().unwrap_or_default();
            let account = service_accounts
                .get(&client_id)
                .cloned()
                .unwrap_or_default();
            client.into_document(documents(client_roles)?, account)
        })
        .collect()
}

/// The role mappings of the service accounts by their client's `clientId`; those of
/// Keycloak's own clients are left out.
fn service_accounts(
    accounts: Vec<KcUserImport>,
) -> Result<BTreeMap<String, RoleRefs>, CompatError> {
    accounts
        .into_iter()
        .filter_map(|account| {
            account
                .service_account_client_id
                .filter(|client| !is_keycloak_only(client))
                .map(|client| account.roles.into_refs().map(|roles| (client, roles)))
        })
        .collect()
}

fn documents(roles: Vec<KcRoleImport>) -> Result<Vec<RoleDocument>, CompatError> {
    roles
        .into_iter()
        .map(|role| {
            let composites = role.composites.unwrap_or_default().into_refs()?;
            role.role.into_document(composites)
        })
        .collect()
}

impl KcClientScope {
    fn to_document(&self) -> Result<ClientScopeDocument, CompatError> {
        let native = self.to_native()?;
        Ok(ClientScopeDocument {
            name: native.name,
            description: native.description,
            consent: native.consent,
            include_in_token_scope: native.include_in_token_scope,
            parameter: native.parameter,
            protocol_mappers: mappers::documents(&self.protocol_mappers)?,
            scope_mappings: RoleRefs::default(),
        })
    }
}

impl RoleNames {
    fn into_refs(self) -> Result<RoleRefs, CompatError> {
        role_refs(&self.realm, self.client)
    }
}

impl KcRoleMappings {
    fn into_refs(self) -> Result<RoleRefs, CompatError> {
        role_refs(&self.realm_roles, self.client_roles)
    }
}

/// Roles by natural key from Keycloak's role names; roles of Keycloak's own clients are left
/// out.
fn role_refs(
    realm: &[String],
    clients: BTreeMap<String, Vec<String>>,
) -> Result<RoleRefs, CompatError> {
    let realm = role_names(realm)?;
    let clients = clients
        .into_iter()
        .filter(|(client, _)| !is_keycloak_only(client))
        .map(|(client, names)| {
            let client = ClientIdentifier::parse(&client)
                .map_err(|_| CompatError::status(StatusCode::BAD_REQUEST, INVALID_CLIENT))?;
            Ok((client, role_names(&names)?))
        })
        .collect::<Result<_, CompatError>>()?;
    Ok(RoleRefs { realm, clients })
}

fn role_names(names: &[String]) -> Result<BTreeSet<RoleName>, CompatError> {
    names
        .iter()
        .map(|name| {
            RoleName::parse(name)
                .map_err(|_| CompatError::status(StatusCode::BAD_REQUEST, INVALID_ROLE))
        })
        .collect()
}

impl KcGroupImport {
    fn into_document(self) -> Result<GroupDocument, CompatError> {
        let name = GroupName::parse(&self.name)
            .map_err(|_| CompatError::status(StatusCode::BAD_REQUEST, INVALID_GROUP))?;
        Ok(GroupDocument {
            name,
            description: None,
            attributes: self.attributes,
            roles: self.roles.into_refs()?,
            sub_groups: self
                .sub_groups
                .into_iter()
                .map(Self::into_document)
                .collect::<Result<_, _>>()?,
        })
    }
}

/// The clients of the blueprint, which the import keeps as they are.
pub(crate) fn is_built_in(client_id: &str) -> bool {
    [management::CLIENT_ID, admin_cli::CLIENT_ID].contains(&client_id)
}

/// Keycloak's own clients without a counterpart here.
pub(crate) fn is_keycloak_only(client_id: &str) -> bool {
    import::KEYCLOAK_ONLY_CLIENTS.contains(&client_id)
}
