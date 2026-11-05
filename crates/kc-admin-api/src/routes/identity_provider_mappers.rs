use axum::Json;
use axum::http::StatusCode;
use kc_core::Reference;
use kc_model::validation::validated;
use kc_model::{
    AdminResource, FieldPath, IdentityProvider, IdentityProviderMapper, IdentityProviderMapperId,
};
use schemars::JsonSchema;
use serde::Deserialize;

use super::identity_providers::{ProviderPath, find as find_provider};
use super::realm_route;
use crate::api::{Api, Doc, get};
use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::representation::{IdentityProviderMapperRepresentation, IdpMappingRepresentation};
use crate::request::{AdminRequest, Change, ManageIdentityProviders, ViewIdentityProviders};
use crate::usage::{ComponentUse, check_uses};
use crate::version::{Precondition, Versioned};
use crate::vocabulary::{capture, document as member, point, segment, tag};

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct MapperPath {
    identity_provider_mapper: IdentityProviderMapperId,
}

pub(super) fn routes() -> Api {
    let route = |rest: &[&str]| {
        realm_route(
            &[
                &[
                    segment::IDENTITY_PROVIDERS,
                    capture::IDENTITY_PROVIDER,
                    segment::MAPPERS,
                ],
                rest,
            ]
            .concat(),
        )
    };
    Api::new(tag::IDENTITY_PROVIDERS)
        .route(
            &route(&[]),
            get(
                list,
                Doc::new("List an identity provider's mappers")
                    .ok::<Vec<IdentityProviderMapperRepresentation>>(),
            )
            .post(
                create,
                Doc::new("Add a mapper to an identity provider")
                    .body::<IdentityProviderMapperRepresentation>()
                    .created::<IdentityProviderMapperRepresentation>(),
            ),
        )
        .route(
            &route(&[capture::IDENTITY_PROVIDER_MAPPER]),
            get(
                read,
                Doc::new("Read an identity provider mapper")
                    .ok::<IdentityProviderMapperRepresentation>()
                    .versioned(),
            )
            .put(
                update,
                Doc::new("Update an identity provider mapper")
                    .body::<IdentityProviderMapperRepresentation>()
                    .ok::<IdentityProviderMapperRepresentation>()
                    .versioned(),
            )
            .delete(
                remove,
                Doc::new("Delete an identity provider mapper").no_content(),
            ),
        )
}

fn mapper_path(provider: &IdentityProvider, mapper: &IdentityProviderMapper) -> [String; 4] {
    [
        segment::IDENTITY_PROVIDERS.to_owned(),
        provider.id.to_string(),
        segment::MAPPERS.to_owned(),
        mapper.id.to_string(),
    ]
}

/// The mapper `id` of `provider`.
async fn find<P>(
    request: &AdminRequest<P>,
    provider: &IdentityProvider,
    id: IdentityProviderMapperId,
) -> Result<IdentityProviderMapper, AdminError> {
    request
        .tx
        .identity_provider_mappers()
        .get(request.context(), id)
        .await?
        .filter(|mapper| mapper.identity_provider == provider.alias)
        .ok_or_else(AdminError::not_found)
}

/// Fails unless the mapping is usable, its role and group exist and the actor may hand them
/// out.
async fn grantable<P: Sync>(
    request: &AdminRequest<P>,
    body: &IdentityProviderMapperRepresentation,
) -> Result<(), AdminError> {
    let mapping = FieldPath::member(member::MAPPING);
    validated((), body.mapping.refusals(&mapping))?;
    let role = body.mapping.role().copied();
    let group = body.mapping.group().copied();
    let references = role
        .map(|role| (mapping.at(member::ROLE), Reference::Role(role)))
        .into_iter()
        .chain(group.map(|group| (mapping.at(member::GROUP), Reference::Group(group))))
        .collect();
    request.known(references).await?;
    if let IdpMappingRepresentation::Custom { provider, config } = &body.mapping {
        check_uses(
            request,
            [ComponentUse::new(
                point::IDP_MAPPER,
                provider,
                config,
                mapping,
            )],
        )
        .await?;
    }
    if let Some(role) = role {
        request.may_hand_out([role]).await?;
    }
    if let Some(group) = group {
        request.may_hand_out_groups([group]).await?;
    }
    Ok(())
}

/// Sorted by name.
async fn list(
    request: AdminRequest<ViewIdentityProviders>,
    Ids(path): Ids<ProviderPath>,
) -> Result<Json<Vec<IdentityProviderMapperRepresentation>>, AdminError> {
    let provider = find_provider(&request, path.identity_provider).await?;
    let mappers = request
        .tx
        .identity_provider_mappers()
        .list_for_provider(request.context(), &provider.alias)
        .await?;
    request.close().await?;
    Ok(Json(
        mappers
            .iter()
            .map(IdentityProviderMapperRepresentation::from)
            .collect(),
    ))
}

async fn create(
    request: AdminRequest<ManageIdentityProviders>,
    Ids(path): Ids<ProviderPath>,
    Body(body): Body<IdentityProviderMapperRepresentation>,
) -> Result<(StatusCode, Json<IdentityProviderMapperRepresentation>), AdminError> {
    let provider = find_provider(&request, path.identity_provider).await?;
    grantable(&request, &body).await?;
    let base = IdentityProviderMapper::new(
        IdentityProviderMapperId::generate(),
        request.context(),
        provider.alias.clone(),
        body.name.clone(),
        body.mapping.clone().into(),
    );
    let mapper = body.apply(base);
    let created = request
        .tx
        .identity_provider_mappers()
        .create(mapper)
        .await?;
    let representation = IdentityProviderMapperRepresentation::from(&created);
    let change = Change::create(
        AdminResource::IdentityProviderMapper,
        &mapper_path(&provider, &created),
    )
    .with_representation(&representation);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

async fn read(
    request: AdminRequest<ViewIdentityProviders>,
    Ids(path): Ids<ProviderPath>,
    Ids(mapper): Ids<MapperPath>,
) -> Result<Versioned<IdentityProviderMapperRepresentation>, AdminError> {
    let provider = find_provider(&request, path.identity_provider).await?;
    let mapper = find(&request, &provider, mapper.identity_provider_mapper).await?;
    request.close().await?;
    Versioned::new(IdentityProviderMapperRepresentation::from(&mapper))
}

async fn update(
    request: AdminRequest<ManageIdentityProviders>,
    Ids(path): Ids<ProviderPath>,
    Ids(mapper): Ids<MapperPath>,
    precondition: Precondition,
    Body(body): Body<IdentityProviderMapperRepresentation>,
) -> Result<Versioned<IdentityProviderMapperRepresentation>, AdminError> {
    let provider = find_provider(&request, path.identity_provider).await?;
    let existing = find(&request, &provider, mapper.identity_provider_mapper).await?;
    precondition.check(&IdentityProviderMapperRepresentation::from(&existing))?;
    grantable(&request, &body).await?;
    let updated = request
        .tx
        .identity_provider_mappers()
        .update(body.apply(existing))
        .await?;
    let representation = IdentityProviderMapperRepresentation::from(&updated);
    let change = Change::update(
        AdminResource::IdentityProviderMapper,
        &mapper_path(&provider, &updated),
    )
    .with_representation(&representation);
    request.commit([change]).await?;
    Versioned::new(representation)
}

async fn remove(
    request: AdminRequest<ManageIdentityProviders>,
    Ids(path): Ids<ProviderPath>,
    Ids(mapper): Ids<MapperPath>,
) -> Result<StatusCode, AdminError> {
    let provider = find_provider(&request, path.identity_provider).await?;
    let existing = find(&request, &provider, mapper.identity_provider_mapper).await?;
    request
        .tx
        .identity_provider_mappers()
        .delete(request.context(), existing.id)
        .await?;
    let change = Change::delete(
        AdminResource::IdentityProviderMapper,
        &mapper_path(&provider, &existing),
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
