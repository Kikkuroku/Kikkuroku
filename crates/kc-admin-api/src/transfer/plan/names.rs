use std::collections::{BTreeMap, BTreeSet};

use kc_model::{
    ClientId, ClientIdentifier, ClientScopeId, EntityKind, GroupId, Invalid, MapperName,
    ProtocolMappers, RoleId, ScopeName,
};

use super::all;
use crate::error::{FieldError, FieldErrors};
use crate::transfer::document::{MapperDocument, RoleRef, RoleRefs};
use crate::transfer::snapshot::{GroupPath, RoleKey};
use crate::vocabulary::{field as admin_field, separator};

const fn unknown(kind: EntityKind) -> Invalid {
    Invalid::Unknown { kind }
}

/// Every entity a document can refer to once the import is done: the realm's and the new
/// ones, by natural key.
#[derive(Debug, Clone)]
pub(super) struct Names {
    pub(super) scopes: BTreeMap<ScopeName, ClientScopeId>,
    pub(super) clients: BTreeMap<ClientIdentifier, ClientId>,
    pub(super) roles: BTreeMap<RoleKey, RoleId>,
    pub(super) groups: BTreeMap<GroupPath, GroupId>,
}

impl Names {
    /// The roles `refs` names, or an error on `field` for every unknown one.
    pub(super) fn roles(
        &self,
        refs: &RoleRefs,
        field: &str,
    ) -> Result<BTreeSet<RoleId>, FieldErrors> {
        all(refs
            .refs()
            .map(|role| self.role(role, field).map_err(|error| vec![error])))
        .map(|roles| roles.into_iter().collect())
    }

    fn role(&self, role: RoleRef, field: &str) -> Result<RoleId, FieldError> {
        let RoleRef { client, name } = role;
        let parameters = [
            Some(name.to_string()),
            client.as_ref().map(ToString::to_string),
        ];
        self.roles.get(&(client, name)).copied().ok_or_else(|| {
            FieldError::new(field, unknown(EntityKind::Role))
                .with_parameters(parameters.into_iter().flatten())
        })
    }

    fn client(&self, client: &ClientIdentifier, field: &str) -> Result<ClientId, FieldError> {
        self.clients.get(client).copied().ok_or_else(|| {
            FieldError::new(field, unknown(EntityKind::Client))
                .with_parameters([client.to_string()])
        })
    }

    pub(super) fn scope(
        &self,
        scope: &ScopeName,
        field: &str,
    ) -> Result<ClientScopeId, FieldErrors> {
        self.scopes.get(scope).copied().ok_or_else(|| {
            vec![
                FieldError::new(field, unknown(EntityKind::ClientScope))
                    .with_parameters([scope.to_string()]),
            ]
        })
    }

    pub(super) fn group(
        &self,
        path: &GroupPath,
        raw: &str,
        field: &str,
    ) -> Result<GroupId, FieldErrors> {
        self.groups.get(path).copied().ok_or_else(|| {
            vec![
                FieldError::new(field, unknown(EntityKind::Group))
                    .with_parameters([raw.to_owned()]),
            ]
        })
    }

    /// The mappers at `field` with their references resolved, applied to the model.
    pub(super) fn mappers(
        &self,
        mappers: &BTreeMap<MapperName, MapperDocument>,
        field: &str,
    ) -> Result<ProtocolMappers, FieldErrors> {
        all(mappers.iter().map(|(name, mapper)| {
            let at = [field, separator::FIELD, name.as_str()].concat();
            mapper
                .clone()
                .resolve(
                    |role| {
                        self.role(
                            role,
                            &[at.as_str(), separator::FIELD, admin_field::MAPPING_ROLE].concat(),
                        )
                    },
                    |client| {
                        self.client(
                            &client,
                            &[at.as_str(), separator::FIELD, admin_field::MAPPING_CLIENT].concat(),
                        )
                    },
                )
                .map_err(|error| vec![error])
                .and_then(|resolved| {
                    resolved.apply().map_err(|errors| {
                        errors.into_iter().map(|error| error.within(&at)).collect()
                    })
                })
                .map(|applied| (name.clone(), applied))
        }))
        .map(|mappers| mappers.into_iter().collect())
    }
}
