use axum::Json;
use kc_federation::{
    FederationErrorKind, FederationResult, SyncMode, remove_imported, unlink_imported,
};
use kc_model::{AdminResource, Component, ComponentId, SaturatingTime};

use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::representation::{Count, UserFederationRepresentation};
use crate::request::{AdminRequest, Change, ManageRealm};
use crate::vocabulary::segment;

use super::lookup::{find, find_to_change, find_with_users, ldap};
use super::{
    CHANGED_SYNC_LOOKBACK, CheckOutcome, FederationCheck, ProviderPath, SyncReport, SyncRequest,
    provider_path,
};

pub(super) async fn check(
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
pub(super) async fn check_settings(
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

pub(super) async fn sync(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<ProviderPath>,
    Body(body): Body<SyncRequest>,
) -> Result<Json<SyncReport>, AdminError> {
    let provider = find_to_change(&request, path.federation_provider).await?;
    let (state, realm, now) = (request.state.clone(), request.realm.clone(), request.now);
    request
        .commit([operation(&provider, segment::SYNCS)])
        .await?;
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

/// The admin event of an operation on the users of `provider`, recorded before its work, which
/// runs in transactions of its own.
fn operation(provider: &Component, name: &str) -> Change {
    let [federation, id] = provider_path(provider);
    Change::action(AdminResource::Component, &[&federation, &id, name])
}

pub(super) async fn remove_users(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<ProviderPath>,
) -> Result<Json<Count>, AdminError> {
    let provider = find_with_users(&request, path.federation_provider).await?;
    let (state, realm) = (request.state.clone(), request.realm.clone());
    request
        .commit([operation(&provider, segment::USERS)])
        .await?;
    let count = remove_imported(state.store(), &realm, provider.id)
        .await
        .map_err(|_| AdminError::internal())?;
    Ok(Json(Count { count }))
}

pub(super) async fn unlink_users(
    request: AdminRequest<ManageRealm>,
    Ids(path): Ids<ProviderPath>,
) -> Result<Json<Count>, AdminError> {
    let provider = find_with_users(&request, path.federation_provider).await?;
    let (state, realm) = (request.state.clone(), request.realm.clone());
    request
        .commit([operation(&provider, segment::UNLINKS)])
        .await?;
    let count = unlink_imported(state.store(), &realm, provider.id)
        .await
        .map_err(|_| AdminError::internal())?;
    Ok(Json(Count { count }))
}
