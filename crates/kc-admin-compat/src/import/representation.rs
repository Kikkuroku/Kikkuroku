use std::collections::BTreeMap;

use axum::http::StatusCode;
use kc_admin_api::representation::{
    ClientScopeRepresentation, ConsentRepresentation, RealmRepresentation, TlsRequired,
};
use kc_model::{Attributes, RealmName, ScopeName};
use serde::Deserialize;

use super::{ClientIds, internal_client_id};
use crate::clients::KcClient;
use crate::error::CompatError;
use crate::groups::KcGroup;
use crate::roles::{KcRole, Owner};
use crate::users::KcUser;
use crate::vocabulary::{attribute, client, import};

const INVALID_REALM: &str = "invalid realm name";
const INVALID_SCOPE: &str = "invalid client scope name";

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
}

/// Keycloak's `ClientScopeRepresentation`; protocol mappers are not imported.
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
}

/// Keycloak's `RolesRepresentation`: realm roles, and client roles by `clientId`.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct KcRoles {
    #[serde(default)]
    pub(crate) realm: Vec<KcRoleImport>,
    #[serde(default)]
    pub(crate) client: BTreeMap<String, Vec<KcRoleImport>>,
}

#[derive(Debug, Deserialize)]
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
        })
    }
}

impl KcClientScope {
    /// Scopes of other protocols than OpenID Connect are left out.
    pub(crate) fn is_openid_connect(&self) -> bool {
        self.protocol
            .as_deref()
            .is_none_or(|protocol| protocol == client::OPENID_CONNECT)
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
        })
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

impl KcRoleImport {
    pub(crate) fn name(&self) -> Option<&str> {
        self.role.name()
    }
}

impl RoleNames {
    /// The names by the owner of the roles; roles of Keycloak-only clients are left out, other
    /// clients must be in `clients`.
    pub(crate) fn by_owner(
        &self,
        clients: &ClientIds,
    ) -> Result<Vec<(Owner, Vec<KcRole>)>, CompatError> {
        let realm = (!self.realm.is_empty()).then(|| Ok((Owner::Realm, named(&self.realm))));
        let client = self
            .client
            .iter()
            .filter(|(client_id, _)| !is_keycloak_only(client_id))
            .map(|(client_id, names)| client_roles(clients, client_id, names));
        realm.into_iter().chain(client).collect()
    }
}

/// The roles `names` of the client `client_id`, which the realm must have.
fn client_roles(
    clients: &ClientIds,
    client_id: &str,
    names: &[String],
) -> Result<(Owner, Vec<KcRole>), CompatError> {
    let id = internal_client_id(clients, client_id)?;
    Ok((Owner::Client(id.to_owned()), named(names)))
}

impl From<KcRoleMappings> for RoleNames {
    fn from(mappings: KcRoleMappings) -> Self {
        Self {
            realm: mappings.realm_roles,
            client: mappings.client_roles,
        }
    }
}

impl KcGroupImport {
    pub(crate) fn group(&self) -> KcGroup {
        KcGroup::new(&self.name, self.attributes.clone())
    }
}

/// Keycloak's own clients without a counterpart here.
pub(crate) fn is_keycloak_only(client_id: &str) -> bool {
    import::KEYCLOAK_ONLY_CLIENTS.contains(&client_id)
}

fn named(names: &[String]) -> Vec<KcRole> {
    names.iter().map(|name| KcRole::named(name)).collect()
}
