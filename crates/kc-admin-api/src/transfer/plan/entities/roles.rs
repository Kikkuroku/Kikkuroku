use kc_model::validation::{FieldPath, Validated, both};
use kc_model::{
    ClientScope, ClientScopeId, MapperContainer, Role, RoleContainer, RoleId, ScopeContainer,
};

use super::super::written::Written;
use crate::representation::{ClientScopeRepresentation, RoleRepresentation};
use crate::transfer::document::{ClientScopeDocument, RoleDocument};
use crate::transfer::snapshot::RoleKey;
use crate::vocabulary::document as member;

use super::Context;

impl Context<'_> {
    pub(in crate::transfer::plan) fn scope(
        &self,
        field: &FieldPath,
        document: &ClientScopeDocument,
    ) -> Validated<Written<ClientScope>> {
        let current = self.snapshot.scopes.get(&document.name).cloned();
        let base = current.clone().unwrap_or_else(|| {
            let id = self
                .names
                .scopes
                .get(&document.name)
                .copied()
                .unwrap_or_else(ClientScopeId::generate);
            ClientScope::new(id, self.realm(), document.name.clone())
        });
        let scope = ClientScopeRepresentation {
            id: None,
            name: document.name.clone(),
            description: document.description.clone(),
            consent: document.consent.clone(),
            include_in_token_scope: document.include_in_token_scope,
            parameter: document.parameter,
        }
        .apply(base);
        both(
            self.names.mappers(
                &document.protocol_mappers,
                &field.at(member::PROTOCOL_MAPPERS),
            ),
            self.names
                .roles(&document.scope_mappings, &field.at(member::SCOPE_MAPPINGS)),
        )
        .map(|(mappers, scope_mappings)| {
            let unlinked = scope.with_protocol_mappers(mappers);
            Written {
                complete: unlinked.clone().with_scope_mappings(scope_mappings),
                bare: unlinked,
                current,
            }
        })
    }

    /// The role `key` names, held by `container`.
    pub(in crate::transfer::plan) fn role(
        &self,
        field: &FieldPath,
        document: &RoleDocument,
        key: &RoleKey,
        container: RoleContainer,
    ) -> Validated<Written<Role>> {
        let current = self.snapshot.roles.get(key).cloned();
        let base = current.clone().unwrap_or_else(|| {
            let id = self
                .names
                .roles
                .get(key)
                .copied()
                .unwrap_or_else(RoleId::generate);
            Role::new(id, self.realm(), container, document.name.clone())
        });
        let unlinked = RoleRepresentation {
            id: None,
            name: document.name.clone(),
            description: document.description.clone(),
            attributes: document.attributes.clone(),
            client: None,
            composite: false,
        }
        .apply(base);
        let composites = self
            .names
            .roles(&document.composites, &field.at(member::COMPOSITES));
        let supervises = self
            .names
            .roles(&document.supervises, &field.at(member::SUPERVISES));
        both(composites, supervises).map(|(composites, supervises)| Written {
            complete: Role {
                composites,
                supervises,
                ..unlinked.clone()
            },
            bare: unlinked,
            current,
        })
    }
}
