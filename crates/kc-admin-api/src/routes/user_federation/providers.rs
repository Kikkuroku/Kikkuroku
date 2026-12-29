use axum::Json;
use axum::http::StatusCode;
use kc_model::vocabulary::component;
use kc_model::{AdminResource, Component, ComponentId, LdapMapper, ProviderId};
use kc_storage::{ComponentParent, ComponentQuery};

use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::representation::UserFederationRepresentation;
use crate::request::{AdminRequest, Change, ManageRealm, ViewRealm};
use crate::version::{Precondition, Versioned};

use super::lookup::{find, find_to_change, has_users, ldap, may_change, may_repoint};
use super::{ProviderPath, mapper_path, provider_path};

/// Sorted by name.
pub(super) async fn list(
    request: AdminRequest<ViewRealm>,
) -> Result<Json<Vec<UserFederationRepresentation>>, AdminError> {
    let query = ComponentQuery {
        parent: ComponentParent::Realm,
        provider_type: Some(federation_type()?),
    };
    let providers = request
        .tx
        .components()
        .list(request.context(), &query)
        .await?;
    request.close().await?;
    Ok(Json(
        providers
            .iter()
            .filter_map(UserFederationRepresentation::of)
            .collect(),
    ))
}

fn federation_type() -> Result<ProviderId, AdminError> {
    ProviderId::parse(component::USER_FEDERATION).map_err(|_| AdminError::internal())
}

pub(super) async fn create(
    request: AdminRequest<ManageRealm>,
    Body(body): Body<UserFederationRepresentation>,
) -> Result<(StatusCode, Json<UserFederationRepresentation>), AdminError> {
    let settings = body.settings(None)?;
    may_change(&request, &[Some(&settings)])?;
    let vendor = settings.vendor;
    let provider = request
        .tx
        .components()
        .create(Component::new(
            ComponentId::generate(),
            request.context(),
            body.name.trim(),
            settings,
        ))
        .await?;
    let mut changes = Vec::new();
    for (name, mapper) in LdapMapper::defaults(vendor) {
        let mapper = request
            .tx
            .components()
            .create(
                Component::new(ComponentId::generate(), request.context(), name, mapper)
                    .child_of(provider.id),
            )
            .await?;
        changes.push(Change::create(
            AdminResource::Component,
            &mapper_path(&provider, &mapper),
        ));
    }
    let representation = representation(&provider)?;
    let created = Change::create(AdminResource::Component, &provider_path(&provider))
        .with_representation(&representation);
    Box::pin(request.commit([created].into_iter().chain(changes))).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

pub(super) fn representation(
    provider: &Component,
) -> Result<UserFederationRepresentation, AdminError> {
    UserFederationRepresentation::of(provider).ok_or_else(AdminError::internal)
}

pub(super) async fn read(
    request: AdminRequest<ViewRealm>,
    Ids(path): Ids<ProviderPath>,
) -> Result<Versioned<UserFederationRepresentation>, AdminError> {
    let provider = find(&request, path.federation_provider).await?;
    request.close().await?;
    Versioned::new(representation(&provider)?)
}

pub(super) async fn update(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<ProviderPath>,
    precondition: Precondition,
    Body(body): Body<UserFederationRepresentation>,
) -> Result<Versioned<UserFederationRepresentation>, AdminError> {
    let existing = find_to_change(&request, path.federation_provider).await?;
    precondition.check(&representation(&existing)?)?;
    let settings = body.settings(ldap(&existing))?;
    may_change(&request, &[Some(&settings)])?;
    may_repoint(&request, ldap(&existing), &settings)?;
    let updated = request
        .tx
        .components()
        .update(Component {
            name: body.name.trim().to_owned(),
            config: settings.into(),
            ..existing
        })
        .await?;
    let representation = representation(&updated)?;
    let change = Change::update(AdminResource::Component, &provider_path(&updated))
        .with_representation(&representation);
    request.commit([change]).await?;
    Versioned::new(representation)
}

pub(super) async fn remove(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<ProviderPath>,
) -> Result<StatusCode, AdminError> {
    let existing = find_to_change(&request, path.federation_provider).await?;
    if has_users(&request, &existing).await? {
        request.only_realm_admins()?;
    }
    request
        .tx
        .components()
        .delete(request.context(), existing.id)
        .await?;
    let change = Change::delete(AdminResource::Component, &provider_path(&existing));
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
