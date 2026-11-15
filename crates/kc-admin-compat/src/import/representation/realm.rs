use std::collections::BTreeMap;

use axum::http::StatusCode;
use kc_admin_api::representation::{RealmRepresentation, TlsRequired};
use kc_admin_api::transfer::{FormatVersion, RealmDocument, RoleDocument, UserDocument};
use kc_model::RealmName;
use kc_model::realm::SubgroupAttributes;

use super::super::scope_mappings::{Holder, Unmapped, applied, scope_mappings};
use super::super::settings::Unsettled;
use crate::error::CompatError;
use crate::vocabulary::import;

use super::clients::{client_documents, service_accounts};
use super::{
    INVALID_REALM, INVALID_SCOPE_MAPPING, INVALID_SETTING, KcClientScope, KcGroupImport,
    KcRealmImport, KcRoleImport, KcUserImport, SCOPE_MAPPING_HOLDER, UNKNOWN_SCOPE_MAPPING_HOLDER,
    UNSUPPORTED_SETTING,
};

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

pub(super) fn documents(roles: Vec<KcRoleImport>) -> Result<Vec<RoleDocument>, CompatError> {
    roles
        .into_iter()
        .map(|role| {
            let composites = role.composites.unwrap_or_default().into_refs()?;
            role.role.into_document(composites)
        })
        .collect()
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
