//! Narrowing a consent to some of its scopes.

use std::collections::BTreeSet;

use axum::extract::State;
use axum::http::StatusCode;
use kc_model::{ClientScopeId, EventKind};
use kc_oidc::logout::{BackchannelReport, SessionScope, log_out_client, notify_backchannel};

use super::applications::{ApplicationPath, find};
use crate::error::AccountError;
use crate::extract::{Body, Ids};
use crate::representation::ConsentUpdate;
use crate::request::{AccountRequest, ManageAccount};
use crate::state::AccountState;
use crate::vocabulary::{EVENT_DETAIL_LIST_SEPARATOR, event_detail};

const NOT_CONSENTED: &str =
    "a consent keeps only scopes it has; the application asks for more on its consent page";

/// Keeps the scopes the body names, all of them consented to; none left revokes the consent.
/// The application's part of every session ends, offline ones included, so that no token keeps
/// a scope the consent lost.
pub(super) async fn narrow(
    request: AccountRequest<ManageAccount>,
    State(state): State<AccountState>,
    Ids(path): Ids<ApplicationPath>,
    Body(body): Body<ConsentUpdate>,
) -> Result<StatusCode, AccountError> {
    let client = find(&request, &path.client)
        .await?
        .ok_or_else(AccountError::not_found)?;
    let ctx = request.realm.context();
    let consents = request.tx.user_consents();
    let consent = consents
        .get(ctx, request.user.id, client.id)
        .await?
        .ok_or_else(AccountError::not_found)?;
    let kept: BTreeSet<ClientScopeId> = body.granted_scopes.iter().map(|scope| scope.id).collect();
    if !kept.is_subset(&consent.scopes) {
        return Err(AccountError::invalid_request(NOT_CONSENTED));
    }
    if kept.is_empty() {
        consents.delete(ctx, request.user.id, client.id).await?;
    } else {
        consents
            .update(consent.narrowed(kept.clone(), request.now))
            .await?;
    }
    let names: Vec<String> = request
        .tx
        .client_scopes()
        .list(ctx)
        .await?
        .into_iter()
        .filter(|scope| kept.contains(&scope.id))
        .map(|scope| scope.name.to_string())
        .collect();
    let endpoint = request.endpoint(state.mappers());
    let revoked = log_out_client(&endpoint, request.user.id, &client, SessionScope::All).await?;
    let deliveries = revoked
        .logged_out
        .backchannel_deliveries(&endpoint.issuer, &request.realm)?;
    let event = request
        .event(EventKind::RevokeGrant)
        .with_detail(event_detail::REVOKED_CLIENT, client.client_id.as_str())
        .with_detail(
            event_detail::GRANTED_SCOPES,
            names.join(EVENT_DETAIL_LIST_SEPARATOR),
        );
    request.commit([event]).await?;
    notify_backchannel(state.backchannel(), deliveries)
        .await
        .iter()
        .for_each(BackchannelReport::log);
    Ok(StatusCode::NO_CONTENT)
}
