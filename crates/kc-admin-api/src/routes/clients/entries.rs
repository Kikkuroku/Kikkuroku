use std::collections::BTreeMap;

use axum::Json;
use axum::http::StatusCode;
use kc_core::{is_admin_ui, service_account};
use kc_crypto::generate_secret;
use kc_model::validation::Refused;
use kc_model::{AdminResource, Client, ClientId, GrantType, Quota, UserId};
use kc_storage::ClientQuery;

use crate::error::AdminError;
use crate::extract::{Body, Ids, Params};
use crate::paging::{PageParams, Paged};
use crate::quota::admit;
use crate::representation::{ClientRepresentation, ClientResponse};
use crate::request::{AdminRequest, Change, ManageClient, ManageClients, ViewClient, ViewClients};
use crate::version::{Precondition, Version, Versioned};
use crate::violation::Refusal;
use crate::vocabulary::{field, segment};

use super::checks::{by_policies, unique_idp_initiated};
use super::{ClientFilter, ClientPath, find, is_built_in};

pub(super) async fn list(
    request: AdminRequest<ViewClients>,
    Params(filter): Params<ClientFilter>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<ClientRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let query = ClientQuery {
        client_id: filter.client_id,
        ..ClientQuery::default()
    };
    let clients = request
        .tx
        .clients()
        .search(request.context(), &query, paging.probe())
        .await?;
    request.close().await?;
    Ok(Json(paging.finish(clients, |client| {
        ClientRepresentation::from(&client)
    })))
}

pub(super) async fn create(
    request: AdminRequest<ManageClients>,
    Body(body): Body<ClientRepresentation>,
) -> Result<(StatusCode, Json<ClientResponse>), AdminError> {
    let (secret, hash) = generate_secret()?;
    let base = request.realm.defaults.client_scopes.iter().fold(
        Client::new(
            ClientId::generate(),
            request.context(),
            body.client_id.clone(),
        ),
        |client, (scope, binding)| client.with_scope(*scope, *binding),
    );
    let applied = body.apply(base, Some(&hash))?;
    let configured = by_policies(&request, applied, &hash).await?;
    request.may_bind(&BTreeMap::new(), &configured.client_scopes)?;
    request
        .may_bind_roles(&BTreeMap::new(), &configured.client_scopes)
        .await?;
    unique_idp_initiated(&request, &configured).await?;
    let quotas = request.state.quotas(&request.tenant);
    admit(request.tx.as_ref(), quotas, Quota::Clients, 1).await?;
    let client = request.tx.clients().create(configured).await?;
    ensure_service_account(&request, &client).await?;
    let representation = ClientRepresentation::from(&client);
    let id = client.id.to_string();
    let change = Change::create(AdminResource::Client, &[segment::CLIENTS, &id])
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok((
        StatusCode::CREATED,
        Json(ClientResponse {
            client: representation,
            secret: client.authentication.uses_secret(&hash).then_some(secret),
        }),
    ))
}

pub(super) async fn read(
    request: AdminRequest<ViewClient>,
    Ids(path): Ids<ClientPath>,
) -> Result<Versioned<ClientRepresentation>, AdminError> {
    let client = find(&request, path.client).await?;
    request.close().await?;
    Versioned::new(ClientRepresentation::from(&client))
}

pub(super) async fn update(
    request: AdminRequest<ManageClient>,
    Ids(path): Ids<ClientPath>,
    precondition: Precondition,
    Body(body): Body<ClientRepresentation>,
) -> Result<Versioned<ClientResponse>, AdminError> {
    let existing = find(&request, path.client).await?;
    precondition.check(&ClientRepresentation::from(&existing))?;
    // The server's configuration sets the admin UI's client, the same in every admin realm.
    if is_admin_ui(&existing) {
        return Err(AdminError::conflict(&Refusal::BuiltIn));
    }
    if is_built_in(&existing) {
        if body.client_id != existing.client_id {
            return Err(AdminError::conflict(&Refusal::BuiltIn));
        }
        request.only_realm_admins()?;
    }
    let (secret, hash) = generate_secret()?;
    let bound = existing.client_scopes.clone();
    let applied = body.apply(existing, Some(&hash))?;
    let configured = by_policies(&request, applied, &hash).await?;
    request.may_bind(&bound, &configured.client_scopes)?;
    request
        .may_bind_roles(&bound, &configured.client_scopes)
        .await?;
    unique_idp_initiated(&request, &configured).await?;
    let client = request.tx.clients().update(configured).await?;
    ensure_service_account(&request, &client).await?;
    let representation = ClientRepresentation::from(&client);
    let id = client.id.to_string();
    let change = Change::update(AdminResource::Client, &[segment::CLIENTS, &id])
        .with_representation(&representation);
    request.commit([change]).await?;
    let version = Version::of(&representation)?;
    Ok(Versioned::with(
        ClientResponse {
            client: representation,
            secret: client.authentication.uses_secret(&hash).then_some(secret),
        },
        version,
    ))
}

pub(super) async fn remove(
    request: AdminRequest<ManageClient>,
    Ids(path): Ids<ClientPath>,
) -> Result<StatusCode, AdminError> {
    let existing = find(&request, path.client).await?;
    if is_built_in(&existing) {
        return Err(AdminError::conflict(&Refusal::BuiltIn));
    }
    request
        .tx
        .clients()
        .delete(request.context(), existing.id)
        .await?;
    let id = existing.id.to_string();
    let change = Change::delete(AdminResource::Client, &[segment::CLIENTS, &id]);
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Creates the service account of a client using the client credentials grant, unless it
/// exists. Service accounts stay when the grant is removed again.
async fn ensure_service_account<P>(
    request: &AdminRequest<P>,
    client: &Client,
) -> Result<(), AdminError> {
    let wanted = client
        .oidc()
        .is_some_and(|oidc| oidc.grant_types.contains(&GrantType::ClientCredentials));
    if !wanted
        || request
            .tx
            .users()
            .get_service_account(request.context(), client.id)
            .await?
            .is_some()
    {
        return Ok(());
    }
    let account = service_account(request.context(), client, UserId::generate(), request.now)
        .map_err(|err| AdminError::validation(vec![Refused::new(field::CLIENT_ID, err)]))?;
    request.tx.users().create(account).await?;
    Ok(())
}
