use std::collections::BTreeSet;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use kc_authn::level::CredentialLevels;
use kc_model::{
    AuthenticationFlowId, AuthenticationLevel, Credential, CredentialId, CredentialKind, EventKind,
};
use kc_openapi::{Doc, delete, get, put};
use schemars::JsonSchema;
use serde::Deserialize;

use super::route;
use crate::error::AccountError;
use crate::extract::{Body, Ids, Params};
use crate::openapi::Api;
use crate::representation::{
    CredentialKindRepresentation, CredentialLabel, CredentialRepresentation, Offers,
};
use crate::request::{AccountRequest, ManageAccount, RemoveCredential, ViewProfile};
use crate::state::AccountState;
use crate::vocabulary::{event_detail, path, tag};

#[derive(Debug, Deserialize, JsonSchema)]
struct CredentialPath {
    credential: CredentialId,
}

/// The kind of credentials to list; all kinds when absent.
#[derive(Debug, Deserialize, JsonSchema)]
struct KindFilter {
    kind: Option<CredentialKind>,
}

pub(super) fn routes() -> Api {
    let credential =
        |rest: &[&str]| route(&[&[path::CREDENTIALS, path::CREDENTIAL], rest].concat());
    Api::new(tag::CREDENTIALS)
        .route(
            &route(&[path::CREDENTIALS]),
            get(
                list,
                Doc::new(
                    "List the user's credentials by kind, with the actions that set them up or \
                     remove them",
                )
                .query::<KindFilter>()
                .ok::<Vec<CredentialKindRepresentation>>(),
            ),
        )
        .route(
            &credential(&[]),
            delete(remove, Doc::new("Remove a credential").no_content()),
        )
        .route(
            &credential(&[path::LABEL]),
            put(
                relabel,
                Doc::new("Relabel a credential")
                    .body::<CredentialLabel>()
                    .ok::<CredentialRepresentation>(),
            ),
        )
}

/// The kinds the realm's flows check or the user holds.
async fn list(
    request: AccountRequest<ViewProfile>,
    State(state): State<AccountState>,
    Params(filter): Params<KindFilter>,
) -> Result<Json<Vec<CredentialKindRepresentation>>, AccountError> {
    let ctx = request.realm.context();
    let credentials = request
        .tx
        .credentials()
        .list_for_user(ctx, request.user.id)
        .await?;
    let flows = request.tx.authentication_flows().list(ctx).await?;
    let defined = request.tx.required_actions().list(ctx).await?;
    request.close().await?;
    let offers = Offers {
        actions: state.actions(),
        defined: &defined,
    };
    let kinds: BTreeSet<CredentialKind> = flows
        .iter()
        .flat_map(|flow| state.authenticators().credential_kinds(flow))
        .chain(credentials.iter().map(Credential::kind))
        .filter(|kind| filter.kind.is_none_or(|wanted| wanted == *kind))
        .collect();
    Ok(Json(
        kinds
            .into_iter()
            .filter_map(|kind| CredentialKindRepresentation::of(kind, &credentials, offers))
            .collect(),
    ))
}

/// Requires the session to have reached the level the kind is checked at, by the realm's browser
/// flow or the client's own, whichever is higher.
async fn remove(
    request: AccountRequest<RemoveCredential>,
    State(state): State<AccountState>,
    Ids(path): Ids<CredentialPath>,
) -> Result<StatusCode, AccountError> {
    let credential = find(&request, path.credential).await?;
    let kind = credential.kind();
    if !kind.removable() {
        return Err(AccountError::forbidden());
    }
    if let Some(level) = checked_at(&request, &state, kind).await? {
        request.require_level(level)?;
    }
    request
        .tx
        .credentials()
        .delete(request.realm.context(), credential.id)
        .await?;
    let event = request
        .event(EventKind::RemoveCredential)
        .with_detail(event_detail::CREDENTIAL_TYPE, kind.as_str())
        .with_detail(event_detail::CREDENTIAL_ID, credential.id.to_string());
    let event = credential.label.iter().fold(event, |event, label| {
        event.with_detail(event_detail::CREDENTIAL_LABEL, label.as_str())
    });
    request.commit([event]).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn relabel(
    request: AccountRequest<ManageAccount>,
    State(state): State<AccountState>,
    Ids(path): Ids<CredentialPath>,
    Body(body): Body<CredentialLabel>,
) -> Result<Json<CredentialRepresentation>, AccountError> {
    let label = body.validated().map_err(AccountError::validation)?;
    let credential = find(&request, path.credential).await?;
    let updated = request
        .tx
        .credentials()
        .update(credential.with_label(label))
        .await?;
    let defined = request
        .tx
        .required_actions()
        .list(request.realm.context())
        .await?;
    let offers = Offers {
        actions: state.actions(),
        defined: &defined,
    };
    let representation = CredentialRepresentation::of(&updated, offers);
    request.commit(None).await?;
    Ok(Json(representation))
}

/// The user's credential `id`, the password history excluded.
async fn find<P>(
    request: &AccountRequest<P>,
    id: CredentialId,
) -> Result<Credential, AccountError> {
    request
        .tx
        .credentials()
        .get(request.realm.context(), id)
        .await?
        .filter(|credential| credential.user_id == request.user.id)
        .filter(|credential| credential.kind() != CredentialKind::PasswordHistory)
        .ok_or_else(AccountError::not_found)
}

/// The level credentials of `kind` are checked at: the higher of what the realm's browser flow
/// and the token client's own browser flow ask for, so a client's flow never lowers it.
async fn checked_at<P>(
    request: &AccountRequest<P>,
    state: &AccountState,
    kind: CredentialKind,
) -> Result<Option<AuthenticationLevel>, AccountError> {
    let by_realm = checked_in(request, state, request.realm.flows.browser, kind).await?;
    let by_client = checked_in(request, state, request.client.browser_flow, kind).await?;
    Ok(by_realm.max(by_client))
}

/// The level `flow` checks credentials of `kind` at; none without such a flow.
async fn checked_in<P>(
    request: &AccountRequest<P>,
    state: &AccountState,
    flow: Option<AuthenticationFlowId>,
    kind: CredentialKind,
) -> Result<Option<AuthenticationLevel>, AccountError> {
    let Some(id) = flow else {
        return Ok(None);
    };
    let Some(flow) = request
        .tx
        .authentication_flows()
        .get(request.realm.context(), id)
        .await?
    else {
        return Ok(None);
    };
    CredentialLevels::of(&flow, state.authenticators())
        .map(|levels| levels.level(kind))
        .map_err(|err| {
            tracing::error!(error = %err, "the browser flow is misconfigured");
            AccountError::internal()
        })
}
