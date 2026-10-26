use std::collections::{BTreeMap, BTreeSet};

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use futures::future::try_join_all;
use kc_model::vocabulary::required_action;
use kc_model::{
    Alias, EventKind, FederatedIdentity, FieldPath, IdentityProvider, IdentityProviderId,
    LoginVisibility, MembershipType, ProviderId, Refused,
};
use kc_openapi::{Doc, delete, get};
use kc_storage::Page;
use schemars::JsonSchema;
use serde::Deserialize;

use super::route;
use crate::error::AccountError;
use crate::extract::Ids;
use crate::openapi::Api;
use crate::representation::LinkedAccountRepresentation;
use crate::request::{AccountRequest, ManageAccount, ViewProfile};
use crate::state::AccountState;
use crate::violation::Refusal;
use crate::vocabulary::{event_detail, path, tag};

#[derive(Debug, Deserialize, JsonSchema)]
struct ProviderPath {
    provider: Alias,
}

pub(super) fn routes() -> Api {
    Api::new(tag::LINKED_ACCOUNTS)
        .route(
            &route(&[path::LINKED_ACCOUNTS]),
            get(
                list,
                Doc::new(
                    "List the identity providers the account is linked to, and those it may be \
                     linked to",
                )
                .ok::<Vec<LinkedAccountRepresentation>>(),
            ),
        )
        .route(
            &route(&[path::LINKED_ACCOUNTS, path::PROVIDER]),
            delete(
                unlink,
                Doc::new("Unlink the account from an identity provider").no_content(),
            ),
        )
}

/// The enabled providers the user is linked to, then, by alias, those they may link to: shown
/// on the login page or for linking only, not bound to an organization, and none for managed
/// members of an organization signing in through its providers.
async fn list(
    request: AccountRequest<ViewProfile>,
    State(state): State<AccountState>,
) -> Result<Json<Vec<LinkedAccountRepresentation>>, AccountError> {
    let ctx = request.realm.context();
    let identities: BTreeMap<Alias, FederatedIdentity> = request
        .tx
        .federated_identities()
        .list_for_user(ctx, request.user.id)
        .await?
        .into_iter()
        .map(|identity| (identity.identity_provider.clone(), identity))
        .collect();
    let providers: Vec<IdentityProvider> = request
        .tx
        .identity_providers()
        .list(ctx, None, Page::ALL)
        .await?
        .into_iter()
        .filter(|provider| provider.enabled)
        .collect();
    let homed = !home_providers(&request).await?.is_empty();
    let bound = bound_providers(&request, &providers).await?;
    let defined = request.tx.required_actions().list(ctx).await?;
    request.close().await?;
    let link_provider =
        ProviderId::parse(required_action::IDP_LINK).map_err(|_| AccountError::internal())?;
    let link = state.actions().initiable(&defined, &link_provider);
    let linkable = |provider: &IdentityProvider| {
        !homed
            && !bound.contains(&provider.id)
            && matches!(
                provider.visibility,
                LoginVisibility::Shown | LoginVisibility::LinkOnly
            )
    };
    let (linked, unlinked): (Vec<_>, Vec<_>) = providers
        .iter()
        .partition(|provider| identities.contains_key(&provider.alias));
    Ok(Json(
        linked
            .into_iter()
            .map(|provider| {
                LinkedAccountRepresentation::of(provider, identities.get(&provider.alias), link)
            })
            .chain(
                unlinked
                    .into_iter()
                    .filter(|provider| linkable(provider))
                    .map(|provider| LinkedAccountRepresentation::of(provider, None, link)),
            )
            .collect(),
    ))
}

/// Unlinks the account from the provider, unless the user's organization signs them in through
/// it or the user would be left without a password, a passkey or another link to sign in with.
async fn unlink(
    request: AccountRequest<ManageAccount>,
    Ids(path): Ids<ProviderPath>,
) -> Result<StatusCode, AccountError> {
    let ctx = request.realm.context();
    let identities = request
        .tx
        .federated_identities()
        .list_for_user(ctx, request.user.id)
        .await?;
    let identity = identities
        .iter()
        .find(|identity| identity.identity_provider == path.provider)
        .cloned()
        .ok_or_else(AccountError::not_found)?;
    let provider = request
        .tx
        .identity_providers()
        .get_by_alias(ctx, &path.provider)
        .await?;
    let homes = home_providers(&request).await?;
    if provider.is_some_and(|provider| homes.contains(&provider.id)) {
        return Err(refused(Refusal::BoundToOrganization));
    }
    let first_factor = request
        .tx
        .credentials()
        .list_for_user(ctx, request.user.id)
        .await?
        .iter()
        .any(|credential| credential.kind().first_factor());
    if !first_factor && identities.len() < 2 {
        return Err(refused(Refusal::LastSignInMethod));
    }
    request
        .tx
        .federated_identities()
        .delete(ctx, request.user.id, &path.provider)
        .await?;
    let event = request
        .event(EventKind::RemoveFederatedIdentity)
        .with_detail(event_detail::IDENTITY_PROVIDER, path.provider.as_str());
    let event = identity.username.iter().fold(event, |event, username| {
        event.with_detail(event_detail::IDENTITY_PROVIDER_IDENTITY, username.as_str())
    });
    request.commit([event]).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The providers of the organizations the user is a managed member of, which sign them in.
async fn home_providers<P>(
    request: &AccountRequest<P>,
) -> Result<BTreeSet<IdentityProviderId>, AccountError> {
    let ctx = request.realm.context();
    let managed: Vec<_> = request
        .tx
        .organizations()
        .memberships_of(ctx, request.user.id)
        .await?
        .into_iter()
        .filter(|member| member.membership_type == MembershipType::Managed)
        .collect();
    let organizations = try_join_all(
        managed
            .iter()
            .map(|member| request.tx.organizations().get(ctx, member.organization_id)),
    )
    .await?;
    Ok(organizations
        .into_iter()
        .flatten()
        .flat_map(|organization| organization.identity_providers.into_keys())
        .collect())
}

/// The providers among `providers` some organization links.
async fn bound_providers<P>(
    request: &AccountRequest<P>,
    providers: &[IdentityProvider],
) -> Result<BTreeSet<IdentityProviderId>, AccountError> {
    let ctx = request.realm.context();
    let linked = try_join_all(providers.iter().map(|provider| async move {
        let organizations = request
            .tx
            .organizations()
            .linked_to(ctx, provider.id)
            .await?;
        Ok::<_, AccountError>((provider.id, !organizations.is_empty()))
    }))
    .await?;
    Ok(linked
        .into_iter()
        .filter(|(_, bound)| *bound)
        .map(|(id, _)| id)
        .collect())
}

fn refused(refusal: Refusal) -> AccountError {
    AccountError::conflict(vec![Refused::new(FieldPath::root(), refusal)])
}
