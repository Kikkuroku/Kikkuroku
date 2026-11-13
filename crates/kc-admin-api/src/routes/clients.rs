use std::collections::BTreeMap;

use axum::Json;
use axum::http::StatusCode;
use chrono::TimeDelta;
use kc_core::service_account;
use kc_crypto::generate_secret;
use kc_model::realm::UpdaterContext;
use kc_model::validation::{FieldPath, Refused};
use kc_model::vocabulary::admin_cli;
use kc_model::{
    AdminResource, Client, ClientAuthentication, ClientId, ClientSecret, GrantType, Invalid, Quota,
    SamlSettings, SaturatingTime, SecretHash, StoredSecret, UserId,
};
use kc_oidc::client_policy::{self, Setup};
use kc_saml::ServiceProvider;
use kc_storage::{ClientQuery, Page};
use schemars::JsonSchema;
use serde::Deserialize;

use super::realm_route;
use crate::api::{Api, Doc, SAML_METADATA, get, post};
use crate::auth::bearer::management_client_id;
use crate::error::AdminError;
use crate::extract::{Body, Ids, Params, Xml};
use crate::paging::{PageParams, Paged};
use crate::quota::admit;
use crate::representation::{
    ClientRepresentation, ClientResponse, ClientSecretResponse, UserRepresentation,
};
use crate::request::{AdminRequest, Change, ManageClient, ManageClients, ViewClient, ViewClients};
use crate::version::{Precondition, Version, Versioned};
use crate::violation::Refusal;
use crate::vocabulary::limit::MAX_SECRET_GRACE;
use crate::vocabulary::{capture, field, segment, tag};

#[derive(Debug, Deserialize, JsonSchema)]
pub(super) struct ClientPath {
    pub(super) client: ClientId,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct ClientFilter {
    /// Case-insensitive substring of the `client_id`.
    client_id: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct Rotation {
    /// How long the replaced secret stays valid; unset or 0: not at all.
    grace_period_seconds: Option<u64>,
}

pub(super) fn routes() -> Api {
    Api::new(tag::CLIENTS)
        .route(
            &realm_route(&[segment::CLIENTS]),
            get(list, Doc::new("List clients").query::<ClientFilter>().query::<PageParams>().ok::<Paged<ClientRepresentation>>())
                .post(create, Doc::new("Create a client; a generated secret is answered once").body::<ClientRepresentation>().created::<ClientResponse>()),
        )
        .route(
            &realm_route(&[segment::CLIENTS, segment::SAML_METADATA]),
            post(describe, Doc::new("Describe a SAML service provider as a client from its metadata, without creating it").body_in::<String>(SAML_METADATA).ok::<ClientRepresentation>()),
        )
        .route(
            &realm_route(&[segment::CLIENTS, capture::CLIENT]),
            get(read, Doc::new("Read a client").ok::<ClientRepresentation>().versioned())
                .put(update, Doc::new("Update a client; a generated secret is answered once").body::<ClientRepresentation>().ok::<ClientResponse>().versioned())
                .delete(remove, Doc::new("Delete a client").no_content()),
        )
        .route(
            &realm_route(&[segment::CLIENTS, capture::CLIENT, segment::SECRET]),
            post(rotate_secret, Doc::new("Rotate the client's secret, optionally keeping the previous one for a grace period").query::<Rotation>().ok::<ClientSecretResponse>()),
        )
        .route(
            &realm_route(&[segment::CLIENTS, capture::CLIENT, segment::SERVICE_ACCOUNT_USER]),
            get(service_account_user, Doc::new("Read the client's service account").ok::<UserRepresentation>()),
        )
}

/// The client the metadata describes, ready to create (`clientScopes` unset: the realm's
/// defaults); refused as an invalid request when the realm cannot serve the provider.
async fn describe(
    request: AdminRequest<ManageClients>,
    Xml(metadata): Xml,
) -> Result<Json<ClientRepresentation>, AdminError> {
    let provider = ServiceProvider::from_metadata(&metadata)
        .map_err(|err| AdminError::invalid_request(err.to_string()))?;
    let client = Client::new(ClientId::generate(), request.context(), provider.entity_id)
        .with_saml(provider.settings);
    request.close().await?;
    Ok(Json(ClientRepresentation {
        id: None,
        client_scopes: None,
        ..ClientRepresentation::from(&client)
    }))
}

/// The user acting for the client in the client credentials grant; not found while the client
/// does not use that grant, even when an account was kept from earlier.
async fn service_account_user(
    request: AdminRequest<ViewClient>,
    Ids(path): Ids<ClientPath>,
) -> Result<Json<UserRepresentation>, AdminError> {
    let client = find(&request, path.client).await?;
    let uses_service_account = client
        .oidc()
        .is_some_and(|oidc| oidc.grant_types.contains(&GrantType::ClientCredentials));
    let account = if uses_service_account {
        request
            .tx
            .users()
            .get_service_account(request.context(), client.id)
            .await?
    } else {
        None
    }
    .ok_or_else(AdminError::not_found)?;
    let representation = UserRepresentation::of(&account, &request.realm);
    request.close().await?;
    Ok(Json(representation))
}

/// The client `id` of the request's realm.
pub(super) async fn find<P>(request: &AdminRequest<P>, id: ClientId) -> Result<Client, AdminError> {
    request
        .tx
        .clients()
        .get(request.context(), id)
        .await?
        .ok_or_else(AdminError::not_found)
}

async fn list(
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

async fn create(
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

/// `client` set up as the realm's client policies demand for an administrator; they may
/// replace its secret with `fresh_secret`. A policy refusing it is a field error on `oidc`.
async fn by_policies<P>(
    request: &AdminRequest<P>,
    client: Client,
    fresh_secret: &SecretHash,
) -> Result<Client, AdminError> {
    client_policy::configured(
        request.tx.as_ref(),
        &request.realm,
        client,
        Setup {
            context: UpdaterContext::Administrator,
            now: request.now,
            fresh_secret,
        },
    )
    .await
    .map_err(|err| {
        AdminError::validation(vec![Refused::new(
            field::OIDC,
            Refusal::ClientPolicy {
                reason: err.description(),
            },
        )])
    })
}

/// Refused at `saml.idpInitiated.name` when another client's IdP-initiated logins go by the
/// name `client`'s do.
async fn unique_idp_initiated<P>(
    request: &AdminRequest<P>,
    client: &Client,
) -> Result<(), AdminError> {
    let Some(name) = client.saml().and_then(SamlSettings::idp_initiated_name) else {
        return Ok(());
    };
    let query = ClientQuery {
        idp_initiated: Some(name.clone()),
        ..ClientQuery::default()
    };
    let taken = request
        .tx
        .clients()
        .search(request.context(), &query, Page::ALL)
        .await?
        .iter()
        .any(|other| other.id != client.id);
    if taken {
        Err(AdminError::validation(vec![Refused::new(
            FieldPath::member(field::SAML)
                .at(field::IDP_INITIATED)
                .at(field::NAME),
            Invalid::Duplicate,
        )]))
    } else {
        Ok(())
    }
}

async fn read(
    request: AdminRequest<ViewClient>,
    Ids(path): Ids<ClientPath>,
) -> Result<Versioned<ClientRepresentation>, AdminError> {
    let client = find(&request, path.client).await?;
    request.close().await?;
    Versioned::new(ClientRepresentation::from(&client))
}

async fn update(
    request: AdminRequest<ManageClient>,
    Ids(path): Ids<ClientPath>,
    precondition: Precondition,
    Body(body): Body<ClientRepresentation>,
) -> Result<Versioned<ClientResponse>, AdminError> {
    let existing = find(&request, path.client).await?;
    precondition.check(&ClientRepresentation::from(&existing))?;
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

async fn remove(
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

/// Replaces the client's secret; the new one is returned once. With a grace period the
/// replaced secret keeps working until it ends. The realm's client policies set the new
/// secret's expiry.
async fn rotate_secret(
    request: AdminRequest<ManageClient>,
    Ids(path): Ids<ClientPath>,
    Params(rotation): Params<Rotation>,
) -> Result<Json<ClientSecretResponse>, AdminError> {
    let existing = find(&request, path.client).await?;
    let ClientAuthentication::ClientSecret(current) = existing.authentication.clone() else {
        return Err(AdminError::conflict(&Refusal::SecretRequired));
    };
    let grace = rotation
        .grace_period_seconds
        .filter(|seconds| *seconds > 0)
        .map(std::time::Duration::from_secs)
        .map(|grace| {
            (grace <= MAX_SECRET_GRACE)
                .then(|| TimeDelta::from_std(grace).ok())
                .flatten()
                .ok_or_else(|| {
                    AdminError::validation(vec![Refused::new(
                        field::GRACE_PERIOD,
                        Refusal::TooLongLifespan,
                    )])
                })
        })
        .transpose()?;
    let (secret, hash) = generate_secret()?;
    let next = StoredSecret {
        hash: hash.clone(),
        expires_at: None,
    };
    let rotated = match grace {
        Some(grace) => current.rotate(next, request.now.saturating_add(grace)),
        None => ClientSecret::new(next),
    };
    let configured = by_policies(
        &request,
        existing.with_authentication(ClientAuthentication::ClientSecret(rotated)),
        &hash,
    )
    .await?;
    let client = request.tx.clients().update(configured).await?;
    let (secret_expires_at, previous_secret_expires_at) = match &client.authentication {
        ClientAuthentication::ClientSecret(stored) => (
            stored.current.expires_at,
            stored.previous.as_ref().and_then(|p| p.expires_at),
        ),
        _ => (None, None),
    };
    let id = client.id.to_string();
    let change = Change::action(
        AdminResource::Client,
        &[segment::CLIENTS, &id, segment::SECRET],
    );
    request.commit([change]).await?;
    Ok(Json(ClientSecretResponse {
        secret,
        secret_expires_at,
        previous_secret_expires_at,
    }))
}

/// `realm-management` holds the admin roles and `admin-cli` lets administrators sign in.
pub(super) fn is_built_in(client: &Client) -> bool {
    client.client_id == management_client_id() || client.client_id.as_str() == admin_cli::CLIENT_ID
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
