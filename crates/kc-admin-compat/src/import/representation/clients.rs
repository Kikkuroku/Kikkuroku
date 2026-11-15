use std::collections::{BTreeMap, BTreeSet};

use axum::http::StatusCode;
use kc_admin_api::representation::{
    ClientScopeRepresentation, ConsentRepresentation, ScopeParameterRepresentation,
};
use kc_admin_api::transfer::{ClientDocument, ClientScopeDocument, RoleRefs};
use kc_model::ScopeName;
use kc_model::vocabulary::scope::ORGANIZATION as ORGANIZATION_SCOPE;

use super::super::mappers::{self};
use crate::clients::{KcClient, native_scope};
use crate::error::CompatError;
use crate::vocabulary::{attribute, client, import};

use super::realm::documents;
use super::roles::{is_built_in, is_keycloak_only};
use super::{INVALID_SCOPE, KcClientScope, KcRoleImport, KcUserImport, UNKNOWN_CLIENT};

/// The clients of Keycloak's export apart from Keycloak's own and the blueprint's, which every
/// new realm has already, with their roles and the roles of their service accounts; every
/// service account must belong to one of them.
pub(super) fn client_documents(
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
pub(super) fn service_accounts(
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

    pub(super) fn to_document(&self) -> Result<ClientScopeDocument, CompatError> {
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
