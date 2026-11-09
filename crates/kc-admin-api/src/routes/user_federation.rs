use axum::Json;
use axum::http::StatusCode;
use chrono::TimeDelta;
use kc_core::Reference;
use kc_federation::{
    FederationErrorKind, FederationResult, SyncMode, remove_imported, unlink_imported,
};
use kc_model::vocabulary::component;
use kc_model::{
    AdminResource, AdminRoleMapping, Component, ComponentId, LdapFederation, LdapMapper,
    ProviderId, SaturatingTime, Timestamp,
};
use kc_storage::{ComponentParent, ComponentQuery};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::realm_route;
use crate::api::{Api, Doc, delete, get, post};
use crate::error::AdminError;
use crate::escalation::administers;
use crate::extract::{Body, Ids};
use crate::representation::{
    Count, LdapMapperRepresentation, MapperReference, UserFederationRepresentation,
};
use crate::request::{AdminRequest, Change, ManageRealm, ViewRealm};
use crate::version::{Precondition, Versioned};
use crate::violation::Refusal;
use crate::vocabulary::{capture, segment, tag};

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct ProviderPath {
    federation_provider: ComponentId,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct MapperPath {
    federation_mapper: ComponentId,
}

/// Whether a provider can be reached with its settings.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct FederationCheck {
    outcome: CheckOutcome,
    /// What failed, as the provider reported it.
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
enum CheckOutcome {
    Reachable,
    /// No server answered in time, or TLS failed.
    Unavailable,
    /// The settings are unusable, e.g. the realm's bind is refused.
    Misconfigured,
    /// The directory answered with an error.
    Refused,
}

/// Which users a sync reads.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
enum SyncRequest {
    /// Every user; the copies of users the provider no longer has are deleted.
    Full,
    /// The users the provider changed since `since`, by default within the last day.
    Changed {
        #[serde(default)]
        since: Option<Timestamp>,
    },
}

/// What a sync did.
#[derive(Debug, Clone, Copy, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct SyncReport {
    added: u64,
    refreshed: u64,
    removed: u64,
    /// Users not imported, e.g. clashing with another user of the realm.
    failed: u64,
}

/// How far back a changed-users sync looks by default.
const CHANGED_SYNC_LOOKBACK: TimeDelta = TimeDelta::days(1);

pub(super) fn routes() -> Api {
    let route = |rest: &[&str]| realm_route(&[&[segment::USER_FEDERATION], rest].concat());
    let provider = |rest: &[&str]| route(&[&[capture::FEDERATION_PROVIDER], rest].concat());
    Api::new(tag::USER_FEDERATION)
        .route(
            &route(&[]),
            get(
                list,
                Doc::new("List the realm's LDAP user federation providers")
                    .ok::<Vec<UserFederationRepresentation>>(),
            )
            .post(
                create,
                Doc::new("Add an LDAP provider, with the default mappers of its vendor")
                    .body::<UserFederationRepresentation>()
                    .created::<UserFederationRepresentation>(),
            ),
        )
        .route(
            &route(&[segment::CHECKS]),
            post(
                check_settings,
                Doc::new(
                    "Check that LDAP settings not saved yet reach the directory and bind; with the \
                     id of a provider, its bind password stays while the bind name does",
                )
                .body::<UserFederationRepresentation>()
                .ok::<FederationCheck>(),
            ),
        )
        .route(
            &provider(&[]),
            get(
                read,
                Doc::new("Read an LDAP provider")
                    .ok::<UserFederationRepresentation>()
                    .versioned(),
            )
            .put(
                update,
                Doc::new("Update an LDAP provider")
                    .body::<UserFederationRepresentation>()
                    .ok::<UserFederationRepresentation>()
                    .versioned(),
            )
            .delete(
                remove,
                Doc::new("Delete an LDAP provider with its mappers and the users imported from it")
                    .no_content(),
            ),
        )
        .route(
            &provider(&[segment::CHECKS]),
            post(
                check,
                Doc::new("Check that an LDAP provider can be reached and binds")
                    .ok::<FederationCheck>(),
            ),
        )
        .route(
            &provider(&[segment::SYNCS]),
            post(
                sync,
                Doc::new("Import or refresh an LDAP provider's users now")
                    .body::<SyncRequest>()
                    .ok::<SyncReport>(),
            ),
        )
        .route(
            &provider(&[segment::USERS]),
            delete(
                remove_users,
                Doc::new("Delete the users imported from an LDAP provider").ok::<Count>(),
            ),
        )
        .route(
            &provider(&[segment::UNLINKS]),
            post(
                unlink_users,
                Doc::new("Make the users imported from an LDAP provider local users").ok::<Count>(),
            ),
        )
        .merge(mapper_routes())
}

fn mapper_routes() -> Api {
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

fn provider_path(provider: &Component) -> [String; 2] {
    [segment::USER_FEDERATION.to_owned(), provider.id.to_string()]
}

fn mapper_path(provider: &Component, mapper: &Component) -> [String; 4] {
    [
        segment::USER_FEDERATION.to_owned(),
        provider.id.to_string(),
        segment::MAPPERS.to_owned(),
        mapper.id.to_string(),
    ]
}

/// The LDAP provider `id` of the realm.
async fn find<P>(request: &AdminRequest<P>, id: ComponentId) -> Result<Component, AdminError> {
    request
        .tx
        .components()
        .get(request.context(), id)
        .await?
        .filter(|component| component.config.ldap_federation().is_some())
        .ok_or_else(AdminError::not_found)
}

/// The mapper `id` below `provider`.
async fn find_mapper<P>(
    request: &AdminRequest<P>,
    provider: &Component,
    id: ComponentId,
) -> Result<Component, AdminError> {
    request
        .tx
        .components()
        .get(request.context(), id)
        .await?
        .filter(|component| {
            component.parent_id == Some(provider.id)
                && LdapMapperRepresentation::of(component).is_some()
        })
        .ok_or_else(AdminError::not_found)
}

fn ldap(provider: &Component) -> Option<&LdapFederation> {
    provider.config.ldap_federation()
}

fn allows_admin_roles(federation: Option<&LdapFederation>) -> bool {
    federation.is_some_and(|federation| federation.admin_roles == AdminRoleMapping::Allowed)
}

/// Fails with 403 unless the actor administers the realm when any of `providers` may grant
/// admin roles: changing such a provider or its mappers changes who gets them.
fn may_change<P>(
    request: &AdminRequest<P>,
    providers: &[Option<&LdapFederation>],
) -> Result<(), AdminError> {
    if providers
        .iter()
        .any(|provider| allows_admin_roles(*provider))
        && !administers(&request.actor, request.context())
    {
        Err(AdminError::forbidden(&Refusal::AdminRoleNotHeld))
    } else {
        Ok(())
    }
}

/// Sorted by name.
async fn list(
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

async fn create(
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
    request.commit([created].into_iter().chain(changes)).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

fn representation(provider: &Component) -> Result<UserFederationRepresentation, AdminError> {
    UserFederationRepresentation::of(provider).ok_or_else(AdminError::internal)
}

async fn read(
    request: AdminRequest<ViewRealm>,
    Ids(path): Ids<ProviderPath>,
) -> Result<Versioned<UserFederationRepresentation>, AdminError> {
    let provider = find(&request, path.federation_provider).await?;
    request.close().await?;
    Versioned::new(representation(&provider)?)
}

async fn update(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<ProviderPath>,
    precondition: Precondition,
    Body(body): Body<UserFederationRepresentation>,
) -> Result<Versioned<UserFederationRepresentation>, AdminError> {
    let existing = find(&request, path.federation_provider).await?;
    precondition.check(&representation(&existing)?)?;
    let settings = body.settings(ldap(&existing))?;
    may_change(&request, &[ldap(&existing), Some(&settings)])?;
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

async fn remove(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<ProviderPath>,
) -> Result<StatusCode, AdminError> {
    let existing = find(&request, path.federation_provider).await?;
    may_change(&request, &[ldap(&existing)])?;
    request
        .tx
        .components()
        .delete(request.context(), existing.id)
        .await?;
    let change = Change::delete(AdminResource::Component, &provider_path(&existing));
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn check(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<ProviderPath>,
) -> Result<Json<FederationCheck>, AdminError> {
    let provider = find(&request, path.federation_provider).await?;
    let federations = request.state.federations().clone();
    request.close().await?;
    Ok(Json(checked(federations.check(&provider).await)))
}

/// Checks settings before they are saved: a new provider's, or changed ones of the provider
/// the body's id names, whose bind password they keep while the bind name stays.
async fn check_settings(
    request: AdminRequest<ManageRealm>,
    Body(body): Body<UserFederationRepresentation>,
) -> Result<Json<FederationCheck>, AdminError> {
    let current = match body.id {
        Some(id) => Some(find(&request, id).await?),
        None => None,
    };
    let settings = body.settings(current.as_ref().and_then(ldap))?;
    let provider = Component::new(
        body.id.unwrap_or_else(ComponentId::generate),
        request.context(),
        body.name.trim(),
        settings,
    );
    let federations = request.state.federations().clone();
    request.close().await?;
    Ok(Json(checked(federations.check(&provider).await)))
}

fn checked(result: FederationResult<()>) -> FederationCheck {
    match result {
        Ok(()) => FederationCheck {
            outcome: CheckOutcome::Reachable,
            message: None,
        },
        Err(err) => FederationCheck {
            outcome: match err.kind() {
                FederationErrorKind::Unavailable => CheckOutcome::Unavailable,
                FederationErrorKind::Refused => CheckOutcome::Refused,
                _ => CheckOutcome::Misconfigured,
            },
            message: Some(err.to_string()),
        },
    }
}

async fn sync(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<ProviderPath>,
    Body(body): Body<SyncRequest>,
) -> Result<Json<SyncReport>, AdminError> {
    let provider = find(&request, path.federation_provider).await?;
    let (state, realm, now) = (request.state.clone(), request.realm.clone(), request.now);
    request.close().await?;
    let mode = match body {
        SyncRequest::Full => SyncMode::Full,
        SyncRequest::Changed { since } => SyncMode::Changed {
            since: since.unwrap_or(now.saturating_sub(CHANGED_SYNC_LOOKBACK)),
        },
    };
    let outcome = state
        .federations()
        .sync(state.store(), &realm, provider.id, mode, now)
        .await
        .map_err(|err| match err.kind() {
            FederationErrorKind::Unavailable | FederationErrorKind::Refused => {
                AdminError::bad_gateway(err.to_string())
            }
            FederationErrorKind::Storage => AdminError::internal(),
            _ => AdminError::invalid_request(err.to_string()),
        })?;
    Ok(Json(SyncReport {
        added: outcome.added,
        refreshed: outcome.refreshed,
        removed: outcome.removed,
        failed: outcome.failed,
    }))
}

/// The users of a provider that may grant admin roles are a realm admin's to change.
async fn remove_users(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<ProviderPath>,
) -> Result<Json<Count>, AdminError> {
    let provider = find(&request, path.federation_provider).await?;
    may_change(&request, &[ldap(&provider)])?;
    let (state, realm) = (request.state.clone(), request.realm.clone());
    request.close().await?;
    let count = remove_imported(state.store(), &realm, provider.id)
        .await
        .map_err(|_| AdminError::internal())?;
    Ok(Json(Count { count }))
}

async fn unlink_users(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<ProviderPath>,
) -> Result<Json<Count>, AdminError> {
    let provider = find(&request, path.federation_provider).await?;
    may_change(&request, &[ldap(&provider)])?;
    let (state, realm) = (request.state.clone(), request.realm.clone());
    request.close().await?;
    let count = unlink_imported(state.store(), &realm, provider.id)
        .await
        .map_err(|_| AdminError::internal())?;
    Ok(Json(Count { count }))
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
