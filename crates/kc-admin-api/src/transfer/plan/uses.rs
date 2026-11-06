use std::collections::BTreeMap;

use kc_model::MapperName;
use kc_model::validation::FieldPath;

use super::ImportStrategy;
use super::selection::{select_clients, select_identity_providers, select_scopes};
use crate::representation::settings::{SettingsGroup, UserProfileRepresentation};
use crate::representation::{IdpMappingRepresentation, MappingRepresentation};
use crate::transfer::document::{MapperDocument, RealmDocument};
use crate::transfer::snapshot::Snapshot;
use crate::usage::ComponentUse;
use crate::vocabulary::document as member;
use crate::vocabulary::point;

/// The providers the protocol mappers, identity provider mappers and user profile validators
/// the import writes name for a use, each at its place in the document; mappers of entities the
/// import skips are left out.
pub(crate) fn component_uses<'a>(
    document: &'a RealmDocument,
    snapshot: &Snapshot,
    strategy: ImportStrategy,
) -> Vec<ComponentUse<'a>> {
    let scopes = select_scopes(&document.client_scopes, snapshot, strategy)
        .imported
        .into_iter()
        .map(|(field, scope)| (field, &scope.protocol_mappers));
    let clients = select_clients(&document.clients, snapshot, strategy)
        .imported
        .into_iter()
        .map(|(field, client)| (field, &client.protocol_mappers));
    let protocol_mappers = scopes.chain(clients).flat_map(|(field, mappers)| {
        protocol_mapper_uses(field.at(member::PROTOCOL_MAPPERS), mappers)
    });
    let idp_mappers = select_identity_providers(&document.identity_providers, snapshot, strategy)
        .imported
        .into_iter()
        .flat_map(|(field, provider)| {
            let at = field.at(member::MAPPERS);
            provider
                .mappers
                .iter()
                .filter_map(move |(name, mapper)| match &mapper.mapping {
                    IdpMappingRepresentation::Custom { provider, config } => Some(
                        ComponentUse::new(point::IDP_MAPPER, provider, config, mapping(&at, name)),
                    ),
                    _ => None,
                })
        });
    protocol_mappers
        .chain(idp_mappers)
        .chain(profile_uses(document, snapshot, strategy))
        .collect()
}

/// The uses of the document's user profile when the realm is to hold it: overwritten, or
/// created with it.
fn profile_uses<'a>(
    document: &'a RealmDocument,
    snapshot: &Snapshot,
    strategy: ImportStrategy,
) -> impl Iterator<Item = ComponentUse<'a>> {
    let at = FieldPath::member(member::SETTINGS).at(member::settings::USER_PROFILE);
    let held = UserProfileRepresentation::read(&snapshot.realm);
    document
        .settings
        .user_profile
        .iter()
        .filter(move |profile| strategy == ImportStrategy::Overwrite || **profile == held)
        .flat_map(SettingsGroup::component_uses)
        .map(move |component_use| component_use.within(&at))
}

/// The uses of the protocol mappers at `at`.
fn protocol_mapper_uses(
    at: FieldPath,
    mappers: &BTreeMap<MapperName, MapperDocument>,
) -> impl Iterator<Item = ComponentUse<'_>> {
    mappers
        .iter()
        .filter_map(move |(name, mapper)| match &mapper.mapping {
            MappingRepresentation::Custom { provider, config } => Some(ComponentUse::new(
                point::PROTOCOL_MAPPER,
                provider,
                config,
                mapping(&at, name),
            )),
            _ => None,
        })
}

fn mapping(mappers: &FieldPath, name: &MapperName) -> FieldPath {
    mappers.at(name.as_str()).at(member::MAPPING)
}
