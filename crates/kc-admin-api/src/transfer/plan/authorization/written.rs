use std::collections::{BTreeMap, BTreeSet};

use kc_model::resource_server::{
    Protects, Resource, ResourcePermission, ResourceScope, ResourceSelection, ServerContext,
};
use kc_model::validation::{FieldPath, Refused, Validated, all, both, within};
use kc_model::{EntityKind, Invalid};

use super::super::ids;
use super::super::written::Written;
use crate::representation::{
    ResourcePermissionRepresentation, ResourceRepresentation, ResourceScopeRepresentation,
};
use crate::transfer::document::{
    ProtectsDocument, ResourceDocument, ResourcePermissionDocument, ResourceScopeDocument,
    SelectionDocument,
};
use crate::transfer::snapshot::ServerSnapshot;
use crate::vocabulary::document as member;

use super::Ids;

/// The id of each entity `entities` names, by `name`, from `id`.
pub(super) fn keyed<T, N: Ord + Clone, I>(
    entities: &[T],
    name: impl Fn(&T) -> &N,
    id: impl Fn(&N) -> I,
) -> BTreeMap<N, I> {
    entities
        .iter()
        .map(|entity| (name(entity).clone(), id(name(entity))))
        .collect()
}

/// The ids of `wanted` among `known`, or a refusal at `field` for each unknown name.
pub(super) fn named<N: Ord + ToString, I: Copy + Ord>(
    known: &BTreeMap<N, I>,
    wanted: &BTreeSet<N>,
    field: &FieldPath,
    kind: EntityKind,
) -> Validated<BTreeSet<I>> {
    all(wanted.iter().map(|name| {
        known.get(name).copied().ok_or_else(|| {
            vec![Refused::new(
                field.at(name.to_string()),
                Invalid::Unknown { kind },
            )]
        })
    }))
    .map(|ids| ids.into_iter().collect())
}

pub(super) fn written_scope(
    server: ServerContext,
    document: &ResourceScopeDocument,
    ids: &Ids,
    current: &ServerSnapshot,
) -> Written<ResourceScope> {
    let existing = current.scopes.get(&document.name).cloned();
    let id = ids
        .scopes
        .get(&document.name)
        .copied()
        .unwrap_or_else(|| ids::resource_scope(server.server(), &document.name));
    let base = existing
        .clone()
        .unwrap_or_else(|| ResourceScope::new(id, server, document.name.clone()));
    let complete = ResourceScopeRepresentation {
        id: None,
        name: document.name.clone(),
        display_name: document.display_name.clone(),
        icon_uri: document.icon_uri.clone(),
    }
    .apply(&base);
    Written::whole(complete, existing)
}

pub(super) fn written_resource(
    server: ServerContext,
    document: &ResourceDocument,
    ids: &Ids,
    current: &ServerSnapshot,
    field: &FieldPath,
) -> Validated<Written<Resource>> {
    let scopes = named(
        &ids.scopes,
        &document.scopes,
        &field.at(member::SCOPES),
        EntityKind::ResourceScope,
    )?;
    let existing = current.resources.get(&document.name).cloned();
    let id = ids
        .resources
        .get(&document.name)
        .copied()
        .unwrap_or_else(|| ids::resource(server.server(), &document.name));
    let base = existing
        .clone()
        .unwrap_or_else(|| Resource::new(id, server, document.name.clone()));
    let complete = ResourceRepresentation {
        id: None,
        name: document.name.clone(),
        display_name: document.display_name.clone(),
        kind: document.kind.clone(),
        uris: document.uris.clone(),
        scopes,
        icon_uri: document.icon_uri.clone(),
        attributes: document.attributes.clone(),
    }
    .apply(&base);
    Ok(Written::whole(complete, existing))
}

pub(super) fn written_permission(
    field: &FieldPath,
    server: ServerContext,
    document: &ResourcePermissionDocument,
    ids: &Ids,
    current: &ServerSnapshot,
) -> Validated<Written<ResourcePermission>> {
    let at = field.at(member::PROTECTS);
    let selection = |selection: &SelectionDocument, at: FieldPath| match selection {
        SelectionDocument::All => Ok(ResourceSelection::All),
        SelectionDocument::Only(names) => {
            named(&ids.resources, names, &at, EntityKind::Resource).map(ResourceSelection::Only)
        }
        SelectionDocument::OfType(kind) => Ok(ResourceSelection::OfType(kind.clone())),
    };
    let protects = match &document.protects {
        ProtectsDocument::Resources(resources) => {
            selection(resources, at.at(member::RESOURCES)).map(Protects::Resources)
        }
        ProtectsDocument::Scopes { scopes, resources } => both(
            named(
                &ids.scopes,
                scopes,
                &at.at(member::SCOPES).at(member::SCOPES),
                EntityKind::ResourceScope,
            ),
            selection(resources, at.at(member::SCOPES).at(member::RESOURCES)),
        )
        .map(|(scopes, resources)| Protects::Scopes { scopes, resources }),
    };
    let policies = named(
        &ids.policies,
        &document.policies,
        &field.at(member::POLICIES),
        EntityKind::Policy,
    );
    let (protects, policies) = both(protects, policies)?;
    let existing = current.permissions.get(&document.name).cloned();
    let base = existing.clone().unwrap_or_else(|| {
        ResourcePermission::new(
            ids::resource_permission(server.server(), &document.name),
            server,
            document.name.clone(),
            protects.clone(),
            policies.iter().copied(),
        )
    });
    let complete = ResourcePermissionRepresentation {
        id: None,
        name: document.name.clone(),
        description: document.description.clone(),
        protects,
        policies,
        strategy: document.strategy,
    }
    .apply(&base)
    .map_err(|errors| within(field, errors))?;
    Ok(Written::whole(complete, existing))
}
