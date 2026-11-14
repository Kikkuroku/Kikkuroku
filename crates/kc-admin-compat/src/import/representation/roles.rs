use std::collections::{BTreeMap, BTreeSet};

use axum::http::StatusCode;
use kc_admin_api::transfer::{GroupDocument, RoleRefs};
use kc_model::vocabulary::{admin_cli, management};
use kc_model::{ClientIdentifier, GroupName, RoleName};

use crate::error::CompatError;
use crate::vocabulary::import;

use super::{
    INVALID_CLIENT, INVALID_GROUP, INVALID_ROLE, KcGroupImport, KcRoleMappings, RoleNames,
};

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

/// The clients of the blueprint, which the import keeps as they are.
pub(crate) fn is_built_in(client_id: &str) -> bool {
    [management::CLIENT_ID, admin_cli::CLIENT_ID].contains(&client_id)
}

/// Keycloak's own clients without a counterpart here.
pub(crate) fn is_keycloak_only(client_id: &str) -> bool {
    import::KEYCLOAK_ONLY_CLIENTS.contains(&client_id)
}

impl RoleNames {
    pub(super) fn into_refs(self) -> Result<RoleRefs, CompatError> {
        role_refs(&self.realm, self.client)
    }
}

impl KcRoleMappings {
    pub(super) fn into_refs(self) -> Result<RoleRefs, CompatError> {
        role_refs(&self.realm_roles, self.client_roles)
    }
}

impl KcGroupImport {
    pub(super) fn into_document(self) -> Result<GroupDocument, CompatError> {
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
