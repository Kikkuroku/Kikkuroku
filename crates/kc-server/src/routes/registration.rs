//! Dynamic client registration (RFC 7591) and its management (RFC 7592).

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use kc_core::Dispatch;
use kc_model::{Client, EventId, EventKind, LoginEvent, Timestamp};
use kc_oidc::registration::{ClientInformation, ClientMetadata, Registered, Registrar};
use kc_oidc::{OAuthResult, Reason};
use kc_storage::TenantTransaction;

use super::oidc::{bearer, no_store, settle};
use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::paths::{CLIENT_REGISTRATIONS, param};
use crate::state::AppState;

/// Why a registration request's body is refused when it is not client metadata.
const MALFORMED_METADATA: &str = "the body is not a JSON object of client metadata";

/// Registers a client (RFC 7591 section 3.1).
pub(crate) async fn create(
    State(state): State<AppState>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<Json<ClientMetadata>, JsonRejection>,
) -> Result<Response, ApiError> {
    let now = Timestamp::now();
    let issuer = state.issuer(&request.tenant, &request.realm);
    let result = async {
        let Json(metadata) = body.map_err(|_| malformed())?;
        let registrar = registrar(&state, &request);
        let auth = registrar.admitted(bearer(&headers).ok(), now).await?;
        let registered = registrar.register(auth, metadata, now).await?;
        answered(
            &state,
            &request,
            &issuer,
            registered,
            EventKind::ClientRegister,
            now,
        )
        .await
    }
    .await;
    let (information, recorded) = settle(request.tx, result).await?;
    recorded.send().await;
    Ok((StatusCode::CREATED, no_store(Json(information))).into_response())
}

/// The registered metadata of a client (RFC 7592 section 2.1).
pub(crate) async fn get(
    State(state): State<AppState>,
    Path(path): Path<BTreeMap<String, String>>,
    request: RealmRequest,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let issuer = state.issuer(&request.tenant, &request.realm);
    let result = async {
        let registrar = registrar(&state, &request);
        let registered = managed(&registrar, &path, &headers).await?;
        let registered = registrar.read(registered).await?;
        let scopes = request
            .tx
            .client_scopes()
            .list(request.realm.context())
            .await?;
        Ok(ClientInformation::of(
            &registered,
            &scopes,
            client_uri(&issuer, &registered.client),
        ))
    }
    .await;
    let information = settle(request.tx, result).await?;
    Ok(no_store(Json(information)).into_response())
}

/// Replaces the metadata of a client (RFC 7592 section 2.2).
pub(crate) async fn put(
    State(state): State<AppState>,
    Path(path): Path<BTreeMap<String, String>>,
    request: RealmRequest,
    headers: HeaderMap,
    body: Result<Json<ClientMetadata>, JsonRejection>,
) -> Result<Response, ApiError> {
    let now = Timestamp::now();
    let issuer = state.issuer(&request.tenant, &request.realm);
    let result = async {
        let registrar = registrar(&state, &request);
        let registered = managed(&registrar, &path, &headers).await?;
        let Json(metadata) = body.map_err(|_| malformed())?;
        let registered = registrar.update(registered, metadata, now).await?;
        answered(
            &state,
            &request,
            &issuer,
            registered,
            EventKind::ClientUpdate,
            now,
        )
        .await
    }
    .await;
    let (information, recorded) = settle(request.tx, result).await?;
    recorded.send().await;
    Ok(no_store(Json(information)).into_response())
}

/// Removes a client (RFC 7592 section 2.3).
pub(crate) async fn delete(
    State(state): State<AppState>,
    Path(path): Path<BTreeMap<String, String>>,
    request: RealmRequest,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let now = Timestamp::now();
    let result = async {
        let registrar = registrar(&state, &request);
        let registered = managed(&registrar, &path, &headers).await?;
        registrar.unregister(&registered).await?;
        recorded(
            &state,
            request.tx.as_ref(),
            &request,
            &registered.client,
            EventKind::ClientDelete,
            now,
        )
        .await
    }
    .await;
    let recorded = settle(request.tx, result).await?;
    recorded.send().await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

fn registrar<'a>(state: &'a AppState, request: &'a RealmRequest) -> Registrar<'a> {
    Registrar {
        tx: request.tx.as_ref(),
        realm: &request.realm,
        sender: request.ip_address,
        resolver: state.oidc().hosts.as_ref(),
        quotas: state.quotas(&request.tenant),
    }
}

/// The client the path names, when the request carries its registration access token.
async fn managed(
    registrar: &Registrar<'_>,
    path: &BTreeMap<String, String>,
    headers: &HeaderMap,
) -> OAuthResult<Registered> {
    let client_id = path
        .get(param::CLIENT)
        .ok_or(Reason::InvalidRegistrationToken)?;
    let token = bearer(headers).map_err(|_| Reason::InvalidRegistrationToken)?;
    registrar.authorized(client_id, token).await
}

/// The information on `registered`, with the event of `kind` recorded.
async fn answered(
    state: &AppState,
    request: &RealmRequest,
    issuer: &str,
    registered: Registered,
    kind: EventKind,
    now: Timestamp,
) -> OAuthResult<(ClientInformation, Dispatch)> {
    let tx = request.tx.as_ref();
    let scopes = tx.client_scopes().list(request.realm.context()).await?;
    let information =
        ClientInformation::of(&registered, &scopes, client_uri(issuer, &registered.client));
    let dispatch = recorded(state, tx, request, &registered.client, kind, now).await?;
    Ok((information, dispatch))
}

async fn recorded(
    state: &AppState,
    tx: &dyn TenantTransaction,
    request: &RealmRequest,
    client: &Client,
    kind: EventKind,
    now: Timestamp,
) -> OAuthResult<Dispatch> {
    let event = LoginEvent::new(EventId::generate(), request.realm.context(), kind, now)
        .for_client(client.client_id.clone());
    Ok(state
        .events()
        .record_login(tx, &request.realm, event)
        .await?)
}

/// Where the client's registration is managed (`registration_client_uri`).
fn client_uri(issuer: &str, client: &Client) -> String {
    [
        issuer,
        CLIENT_REGISTRATIONS,
        crate::paths::SEPARATOR,
        client.client_id.as_str(),
    ]
    .concat()
}

fn malformed() -> kc_oidc::OAuthError {
    Reason::InvalidClientMetadata(MALFORMED_METADATA.to_owned()).into()
}
