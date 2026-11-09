use axum::Json;
use axum::http::StatusCode;
use kc_core::Reference;
use kc_model::{AdminResource, Component, ComponentId};
use kc_storage::{ComponentParent, ComponentQuery};

use crate::api::{Api, Doc, get};
use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::representation::{LdapMapperRepresentation, MapperReference};
use crate::request::{AdminRequest, Change, ManageRealm, ViewRealm};
use crate::routes::realm_route;
use crate::version::{Precondition, Versioned};
use crate::vocabulary::{capture, segment, tag};

use super::lookup::{find, find_mapper, ldap, may_change};
use super::{MapperPath, ProviderPath, mapper_path};

pub(super) fn mapper_routes() -> Api {
    let provider = |rest: &[&str]| {
        realm_route(
            &[
                &[segment::USER_FEDERATION, capture::FEDERATION_PROVIDER],
                rest,
            ]
            .concat(),
        )
    };
    Api::new(tag::USER_FEDERATION)
        .route(
            &provider(&[segment::MAPPERS]),
            get(
                list_mappers,
                Doc::new("List an LDAP provider's mappers").ok::<Vec<LdapMapperRepresentation>>(),
            )
            .post(
                create_mapper,
                Doc::new("Add a mapper to an LDAP provider")
                    .body::<LdapMapperRepresentation>()
                    .created::<LdapMapperRepresentation>(),
            ),
        )
        .route(
            &provider(&[segment::MAPPERS, capture::FEDERATION_MAPPER]),
            get(
                read_mapper,
                Doc::new("Read an LDAP mapper")
                    .ok::<LdapMapperRepresentation>()
                    .versioned(),
            )
            .put(
                update_mapper,
                Doc::new("Update an LDAP mapper")
                    .body::<LdapMapperRepresentation>()
                    .ok::<LdapMapperRepresentation>()
                    .versioned(),
            )
            .delete(
                remove_mapper,
                Doc::new("Delete an LDAP mapper").no_content(),
            ),
        )
}

/// Sorted by name.
async fn list_mappers(
    request: AdminRequest<ViewRealm>,
    Ids(path): Ids<ProviderPath>,
) -> Result<Json<Vec<LdapMapperRepresentation>>, AdminError> {
    let provider = find(&request, path.federation_provider).await?;
    let query = ComponentQuery {
        parent: ComponentParent::Component(provider.id),
        provider_type: None,
    };
    let mappers = request
        .tx
        .components()
        .list(request.context(), &query)
        .await?;
    request.close().await?;
    Ok(Json(
        mappers
            .iter()
            .filter_map(LdapMapperRepresentation::of)
            .collect(),
    ))
}

/// Fails unless the role and group `body` names exist and the actor may hand them out.
async fn grantable<P: Sync>(
    request: &AdminRequest<P>,
    body: &LdapMapperRepresentation,
) -> Result<(), AdminError> {
    match body.reference() {
        Some(MapperReference::Role(at, role)) => {
            request.known(vec![(at, Reference::Role(role))]).await?;
            request.may_hand_out([role]).await
        }
        Some(MapperReference::Group(at, group)) => {
            request.known(vec![(at, Reference::Group(group))]).await?;
            request.may_hand_out_groups([group]).await
        }
        None => Ok(()),
    }
}

fn mapper_representation(mapper: &Component) -> Result<LdapMapperRepresentation, AdminError> {
    LdapMapperRepresentation::of(mapper).ok_or_else(AdminError::internal)
}

async fn create_mapper(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<ProviderPath>,
    Body(body): Body<LdapMapperRepresentation>,
) -> Result<(StatusCode, Json<LdapMapperRepresentation>), AdminError> {
    let provider = find(&request, path.federation_provider).await?;
    may_change(&request, &[ldap(&provider)])?;
    let mapper = body.component(ComponentId::generate(), request.context(), provider.id)?;
    grantable(&request, &body).await?;
    let created = request.tx.components().create(mapper).await?;
    let representation = mapper_representation(&created)?;
    let change = Change::create(AdminResource::Component, &mapper_path(&provider, &created))
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

async fn read_mapper(
    request: AdminRequest<ViewRealm>,
    Ids(path): Ids<ProviderPath>,
    Ids(mapper): Ids<MapperPath>,
) -> Result<Versioned<LdapMapperRepresentation>, AdminError> {
    let provider = find(&request, path.federation_provider).await?;
    let mapper = find_mapper(&request, &provider, mapper.federation_mapper).await?;
    request.close().await?;
    Versioned::new(mapper_representation(&mapper)?)
}

async fn update_mapper(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<ProviderPath>,
    Ids(mapper): Ids<MapperPath>,
    precondition: Precondition,
    Body(body): Body<LdapMapperRepresentation>,
) -> Result<Versioned<LdapMapperRepresentation>, AdminError> {
    let provider = find(&request, path.federation_provider).await?;
    let existing = find_mapper(&request, &provider, mapper.federation_mapper).await?;
    precondition.check(&mapper_representation(&existing)?)?;
    may_change(&request, &[ldap(&provider)])?;
    let changed = body.component(existing.id, request.context(), provider.id)?;
    grantable(&request, &body).await?;
    let updated = request.tx.components().update(changed).await?;
    let representation = mapper_representation(&updated)?;
    let change = Change::update(AdminResource::Component, &mapper_path(&provider, &updated))
        .with_representation(&representation);
    request.commit([change]).await?;
    Versioned::new(representation)
}

async fn remove_mapper(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<ProviderPath>,
    Ids(mapper): Ids<MapperPath>,
) -> Result<StatusCode, AdminError> {
    let provider = find(&request, path.federation_provider).await?;
    let existing = find_mapper(&request, &provider, mapper.federation_mapper).await?;
    request
        .tx
        .components()
        .delete(request.context(), existing.id)
        .await?;
    let change = Change::delete(AdminResource::Component, &mapper_path(&provider, &existing));
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
