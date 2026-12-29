mod checks;
mod entries;
mod preview;
mod secrets;

use axum::Json;
use kc_core::is_admin_ui;
use kc_model::vocabulary::admin_cli;
use kc_model::{Client, ClientId, GrantType};
use kc_saml::ServiceProvider;
use schemars::JsonSchema;
use serde::Deserialize;

use super::realm_route;
use crate::api::{Api, Doc, SAML_METADATA, get, post};
use crate::auth::bearer::management_client_id;
use crate::error::AdminError;
use crate::extract::{Ids, Xml};
use crate::paging::{PageParams, Paged};
use crate::representation::{
    ClientRepresentation, ClientResponse, ClientSecretResponse, TokenPreviewRepresentation,
    UserRepresentation,
};
use crate::request::{AdminRequest, ManageClients, ViewClient};
use crate::vocabulary::{capture, segment, tag};

use self::entries::{create, list, read, remove, update};
use self::preview::{Previewed, token_preview};
use self::secrets::rotate_secret;

#[derive(Debug, Deserialize, JsonSchema)]
pub(super) struct ClientPath {
    pub(super) client: ClientId,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct ClientFilter {
    /// Case-insensitive substring of the `client_id`.
    client_id: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct Rotation {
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
        .route(
            &realm_route(&[segment::CLIENTS, capture::CLIENT, segment::TOKEN_PREVIEW]),
            get(token_preview, Doc::new("The tokens and userinfo the client would get for a user, without issuing any").query::<Previewed>().ok::<TokenPreviewRepresentation>()),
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

/// `realm-management` holds the admin roles, `admin-cli` and `admin-ui` let administrators sign
/// in.
pub(super) fn is_built_in(client: &Client) -> bool {
    client.client_id == management_client_id()
        || client.client_id.as_str() == admin_cli::CLIENT_ID
        || is_admin_ui(client)
}
