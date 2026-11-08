use axum::Json;
use axum::http::StatusCode;
use kc_model::validation::{FieldPath, Refused, validated};
use kc_model::{
    AdminResource, AuthenticationFlowId, EntityKind, IdentityProvider, IdentityProviderId, Invalid,
};
use kc_storage::Page;
use schemars::JsonSchema;
use serde::Deserialize;

use super::realm_route;
use crate::api::{Api, Doc, get};
use crate::error::AdminError;
use crate::extract::{Body, Ids, Params};
use crate::paging::{PageParams, Paged};
use crate::representation::IdentityProviderRepresentation;
use crate::request::{AdminRequest, Change, ManageIdentityProviders, ViewIdentityProviders};
use crate::version::{Precondition, Versioned};
use crate::vocabulary::{capture, field, segment, tag};

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct ProviderPath {
    pub(super) identity_provider: IdentityProviderId,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct ProviderFilter {
    /// Case-insensitive substring of the alias or display name.
    search: Option<String>,
}

pub(super) fn routes() -> Api {
    let route = |rest: &[&str]| realm_route(&[&[segment::IDENTITY_PROVIDERS], rest].concat());
    Api::new(tag::IDENTITY_PROVIDERS)
        .route(
            &route(&[]),
            get(
                list,
                Doc::new("List or search identity providers")
                    .query::<ProviderFilter>()
                    .query::<PageParams>()
                    .ok::<Paged<IdentityProviderRepresentation>>(),
            )
            .post(
                create,
                Doc::new("Create an identity provider")
                    .body::<IdentityProviderRepresentation>()
                    .created::<IdentityProviderRepresentation>(),
            ),
        )
        .route(
            &route(&[capture::IDENTITY_PROVIDER]),
            get(
                read,
                Doc::new("Read an identity provider")
                    .ok::<IdentityProviderRepresentation>()
                    .versioned(),
            )
            .put(
                update,
                Doc::new("Update an identity provider")
                    .body::<IdentityProviderRepresentation>()
                    .ok::<IdentityProviderRepresentation>()
                    .versioned(),
            )
            .delete(
                remove,
                Doc::new("Delete an identity provider with its mappers and linked accounts")
                    .no_content(),
            ),
        )
}

/// The resource path of `provider` below the realm.
fn provider_path(provider: &IdentityProvider) -> [String; 2] {
    [
        segment::IDENTITY_PROVIDERS.to_owned(),
        provider.id.to_string(),
    ]
}

pub(super) async fn find<P>(
    request: &AdminRequest<P>,
    id: IdentityProviderId,
) -> Result<IdentityProvider, AdminError> {
    request
        .tx
        .identity_providers()
        .get(request.context(), id)
        .await?
        .ok_or_else(AdminError::not_found)
}

/// Fails with a field error for each flow `provider` names that the realm does not hold.
async fn flows_exist<P>(
    request: &AdminRequest<P>,
    provider: &IdentityProvider,
) -> Result<(), AdminError> {
    let named: [(&str, Option<AuthenticationFlowId>); 2] = [
        (
            field::FIRST_BROKER_LOGIN_FLOW,
            provider.first_broker_login_flow,
        ),
        (
            field::POST_BROKER_LOGIN_FLOW,
            provider.post_broker_login_flow,
        ),
    ];
    let checks = named
        .into_iter()
        .filter_map(|(at, flow)| flow.map(|flow| (at, flow)));
    let unknown = futures::future::try_join_all(checks.map(|(at, flow)| async move {
        let found = request
            .tx
            .authentication_flows()
            .get(request.context(), flow)
            .await?;
        Ok::<_, AdminError>(found.is_none().then(|| {
            Refused::new(
                at,
                Invalid::Unknown {
                    kind: EntityKind::AuthenticationFlow,
                },
            )
        }))
    }))
    .await?;
    Ok(validated((), unknown.into_iter().flatten())?)
}

/// Fails with a field error when `provider` accepts assertions of an issuer whose assertions
/// another enabled provider of the realm accepts.
async fn issuer_unique<P>(
    request: &AdminRequest<P>,
    provider: &IdentityProvider,
) -> Result<(), AdminError> {
    let Some(trust) = provider.assertion_trust() else {
        return Ok(());
    };
    let taken = request
        .tx
        .identity_providers()
        .list(request.context(), None, Page::ALL)
        .await?
        .iter()
        .filter(|other| other.id != provider.id)
        .any(|other| {
            other
                .assertion_trust()
                .is_some_and(|theirs| theirs.issuer == trust.issuer)
        });
    let refused = taken.then(|| {
        Refused::new(
            FieldPath::member(field::CONFIG).at(field::ISSUER),
            Invalid::Exists,
        )
    });
    Ok(validated((), refused)?)
}

/// Sorted by alias.
async fn list(
    request: AdminRequest<ViewIdentityProviders>,
    Params(filter): Params<ProviderFilter>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<IdentityProviderRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let providers = request
        .tx
        .identity_providers()
        .list(request.context(), filter.search.as_deref(), paging.probe())
        .await?;
    request.close().await?;
    Ok(Json(paging.finish(providers, |provider| {
        IdentityProviderRepresentation::from(&provider)
    })))
}

async fn create(
    request: AdminRequest<ManageIdentityProviders>,
    Body(body): Body<IdentityProviderRepresentation>,
) -> Result<(StatusCode, Json<IdentityProviderRepresentation>), AdminError> {
    let provider = body.create(
        IdentityProviderId::generate(),
        request.context(),
        request.state.presets(),
    )?;
    if provider.trust_email {
        request.only_realm_admins()?;
    }
    flows_exist(&request, &provider).await?;
    issuer_unique(&request, &provider).await?;
    let created = request.tx.identity_providers().create(provider).await?;
    let representation = IdentityProviderRepresentation::from(&created);
    let change = Change::create(AdminResource::IdentityProvider, &provider_path(&created))
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

async fn read(
    request: AdminRequest<ViewIdentityProviders>,
    Ids(path): Ids<ProviderPath>,
) -> Result<Versioned<IdentityProviderRepresentation>, AdminError> {
    let provider = find(&request, path.identity_provider).await?;
    request.close().await?;
    Versioned::new(IdentityProviderRepresentation::from(&provider))
}

async fn update(
    request: AdminRequest<ManageIdentityProviders>,
    Ids(path): Ids<ProviderPath>,
    precondition: Precondition,
    Body(body): Body<IdentityProviderRepresentation>,
) -> Result<Versioned<IdentityProviderRepresentation>, AdminError> {
    let existing = find(&request, path.identity_provider).await?;
    precondition.check(&IdentityProviderRepresentation::from(&existing))?;
    let trusted_before = existing.trust_email;
    let provider = body.apply(existing, request.state.presets())?;
    if provider.trust_email && !trusted_before {
        request.only_realm_admins()?;
    }
    flows_exist(&request, &provider).await?;
    issuer_unique(&request, &provider).await?;
    let updated = request.tx.identity_providers().update(provider).await?;
    let representation = IdentityProviderRepresentation::from(&updated);
    let change = Change::update(AdminResource::IdentityProvider, &provider_path(&updated))
        .with_representation(&representation);
    request.commit([change]).await?;
    Versioned::new(representation)
}

async fn remove(
    request: AdminRequest<ManageIdentityProviders>,
    Ids(path): Ids<ProviderPath>,
) -> Result<StatusCode, AdminError> {
    let existing = find(&request, path.identity_provider).await?;
    request
        .tx
        .identity_providers()
        .delete(request.context(), existing.id)
        .await?;
    let change = Change::delete(AdminResource::IdentityProvider, &provider_path(&existing));
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
