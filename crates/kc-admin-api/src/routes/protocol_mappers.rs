use axum::Json;
use axum::http::StatusCode;
use kc_model::{AdminResource, CustomMapping, FieldPath, MapperName, Mapping, MappingReference};
use schemars::JsonSchema;
use serde::Deserialize;

use super::owners::{MapperOwner, find, find_changed, owner_path, owner_route};
use crate::api::{Api, Doc, get};
use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::representation::ProtocolMapperRepresentation;
use crate::request::{AdminRequest, Change};
use crate::usage::{ComponentUse, check_uses};
use crate::version::{Precondition, Versioned};
use crate::vocabulary::{capture, document, field, point, segment};

#[derive(Debug, Deserialize, JsonSchema)]
struct MapperPath {
    mapper: MapperName,
}

/// Whether a `PUT` created a mapper or replaced one.
enum Outcome {
    Created,
    Replaced,
}

impl Outcome {
    fn status(&self) -> StatusCode {
        match self {
            Self::Created => StatusCode::CREATED,
            Self::Replaced => StatusCode::OK,
        }
    }

    fn change(&self, path: &[String]) -> Change {
        match self {
            Self::Created => Change::create(AdminResource::ProtocolMapper, path),
            Self::Replaced => Change::update(AdminResource::ProtocolMapper, path),
        }
    }
}

pub(super) fn routes<O: MapperOwner>() -> Api {
    Api::new(O::TAG)
        .route(
            &owner_route::<O>(&[segment::PROTOCOL_MAPPERS]),
            get(
                list::<O>,
                Doc::new("List the protocol mappers").ok::<Vec<ProtocolMapperRepresentation>>(),
            ),
        )
        .route(
            &owner_route::<O>(&[segment::PROTOCOL_MAPPERS, capture::MAPPER]),
            get(
                read::<O>,
                Doc::new("Read a protocol mapper")
                    .ok::<ProtocolMapperRepresentation>()
                    .versioned(),
            )
            .put(
                put::<O>,
                Doc::new("Create or replace a protocol mapper")
                    .body::<ProtocolMapperRepresentation>()
                    .created::<ProtocolMapperRepresentation>()
                    .ok::<ProtocolMapperRepresentation>()
                    .versioned(),
            )
            .delete(
                remove::<O>,
                Doc::new("Delete a protocol mapper").no_content(),
            ),
        )
}

/// The owner's mappers by name.
async fn list<O: MapperOwner>(
    request: AdminRequest<O::View>,
    Ids(path): Ids<O::Path>,
) -> Result<Json<Vec<ProtocolMapperRepresentation>>, AdminError> {
    let owner: O = find(&request, path).await?;
    request.close().await?;
    Ok(Json(
        owner
            .protocol_mappers()
            .iter()
            .map(|(name, mapper)| ProtocolMapperRepresentation::of(name, mapper))
            .collect(),
    ))
}

async fn read<O: MapperOwner>(
    request: AdminRequest<O::View>,
    Ids(path): Ids<O::Path>,
    Ids(MapperPath { mapper }): Ids<MapperPath>,
) -> Result<Versioned<ProtocolMapperRepresentation>, AdminError> {
    let owner: O = find(&request, path).await?;
    let representation = owner
        .protocol_mappers()
        .get(&mapper)
        .map(|found| ProtocolMapperRepresentation::of(&mapper, found))
        .ok_or_else(AdminError::not_found)?;
    request.close().await?;
    Versioned::new(representation)
}

/// Creates or replaces the mapper; the role or client it refers to must be in the realm, and
/// the actor allowed to put it into tokens ([`AdminRequest::may_map`]).
async fn put<O: MapperOwner>(
    request: AdminRequest<O::Manage>,
    Ids(path): Ids<O::Path>,
    Ids(MapperPath { mapper: name }): Ids<MapperPath>,
    precondition: Precondition,
    Body(body): Body<ProtocolMapperRepresentation>,
) -> Result<(StatusCode, Versioned<ProtocolMapperRepresentation>), AdminError> {
    let owner: O = find_changed(&request, path).await?;
    match owner.protocol_mappers().get(&name) {
        Some(current) => precondition.check(&ProtocolMapperRepresentation::of(&name, current))?,
        None => precondition.check_absent()?,
    }
    let mapper = body.apply()?;
    if let Some(reference) = mapper.mapping.reference() {
        let at = FieldPath::member(reference_member(reference));
        request.known(vec![(at, reference.into())]).await?;
    }
    request.may_map(owner.client(), &mapper.mapping).await?;
    request
        .forges_no_roles(
            owner
                .protocol_mappers()
                .iter()
                .filter(|(stored, _)| **stored != name)
                .map(|(_, stored)| stored),
            &mapper,
        )
        .await?;
    if let Mapping::Custom(CustomMapping { provider, config }) = &mapper.mapping {
        let at = FieldPath::member(document::MAPPING);
        check_uses(
            &request,
            [ComponentUse::new(
                point::PROTOCOL_MAPPER,
                provider,
                config,
                at,
            )],
        )
        .await?;
    }
    let outcome = if owner.protocol_mappers().contains_key(&name) {
        Outcome::Replaced
    } else {
        Outcome::Created
    };
    let representation = ProtocolMapperRepresentation::of(&name, &mapper);
    let stored = O::store(request.tx.as_ref(), owner.with_mapper(name.clone(), mapper)).await?;
    let change = outcome
        .change(&owner_path(
            &stored,
            &[segment::PROTOCOL_MAPPERS, name.as_str()],
        ))
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok((outcome.status(), Versioned::new(representation)?))
}

async fn remove<O: MapperOwner>(
    request: AdminRequest<O::Manage>,
    Ids(path): Ids<O::Path>,
    Ids(MapperPath { mapper }): Ids<MapperPath>,
) -> Result<StatusCode, AdminError> {
    let owner: O = find_changed(&request, path).await?;
    if !owner.protocol_mappers().contains_key(&mapper) {
        return Err(AdminError::not_found());
    }
    let stored = O::store(request.tx.as_ref(), owner.without_mapper(&mapper)).await?;
    let change = Change::delete(
        AdminResource::ProtocolMapper,
        &owner_path(&stored, &[segment::PROTOCOL_MAPPERS, mapper.as_str()]),
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The member of a mapper representation naming the role or client `reference` names.
const fn reference_member(reference: MappingReference) -> &'static str {
    match reference {
        MappingReference::Role(_) => field::MAPPING_ROLE,
        MappingReference::Client(_) => field::MAPPING_CLIENT,
    }
}
