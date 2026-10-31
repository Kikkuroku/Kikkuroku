use axum::Json;
use axum::http::StatusCode;
use kc_model::resource_server::ResourceServer;
use kc_model::{AdminResource, Client, ClientProtocol, OidcSettings};

use super::{ServerPath, authorization_path, authorization_route, server};
use crate::api::{Api, Doc, get};
use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::representation::ResourceServerRepresentation;
use crate::request::{AdminRequest, Change, ManageClient, ViewClient};
use crate::routes::clients::find;
use crate::violation::Refusal;
use crate::vocabulary::tag;

pub(super) fn routes() -> Api {
    Api::new(tag::AUTHORIZATION).route(
        &authorization_route(&[]),
        get(
            read,
            Doc::new("Read the client's settings as resource server")
                .ok::<ResourceServerRepresentation>(),
        )
        .put(
            put,
            Doc::new("Make an OpenID Connect client a resource server, or change its settings")
                .body::<ResourceServerRepresentation>()
                .ok::<ResourceServerRepresentation>(),
        )
        .delete(
            remove,
            Doc::new(
                "Stop the client acting as resource server; its resources, scopes, policies and \
                 permissions stay",
            )
            .no_content(),
        ),
    )
}

/// `client` with `authorization` as its settings as resource server.
fn serving(client: Client, authorization: Option<ResourceServer>) -> Result<Client, AdminError> {
    match client.protocol {
        ClientProtocol::OpenIdConnect(oidc) => Ok(Client {
            protocol: ClientProtocol::OpenIdConnect(Box::new(OidcSettings {
                authorization,
                ..*oidc
            })),
            ..client
        }),
        ClientProtocol::Saml(_) => Err(AdminError::conflict(&Refusal::NotOpenIdConnect)),
    }
}

async fn read(
    request: AdminRequest<ViewClient>,
    Ids(path): Ids<ServerPath>,
) -> Result<Json<ResourceServerRepresentation>, AdminError> {
    let (_, settings, _) = server(&request, path.client).await?;
    request.close().await?;
    Ok(Json(settings.into()))
}

async fn put(
    request: AdminRequest<ManageClient>,
    Ids(path): Ids<ServerPath>,
    Body(body): Body<ResourceServerRepresentation>,
) -> Result<Json<ResourceServerRepresentation>, AdminError> {
    let client = find(&request, path.client).await?;
    let updated = request
        .tx
        .clients()
        .update(serving(client, Some(body.into()))?)
        .await?;
    let change = Change::update(
        AdminResource::AuthorizationResourceServer,
        &authorization_path(updated.id, &[]),
    )
    .with_representation(&body);
    request.commit([change]).await?;
    Ok(Json(body))
}

async fn remove(
    request: AdminRequest<ManageClient>,
    Ids(path): Ids<ServerPath>,
) -> Result<StatusCode, AdminError> {
    let (client, _, _) = server(&request, path.client).await?;
    let updated = request.tx.clients().update(serving(client, None)?).await?;
    let change = Change::delete(
        AdminResource::AuthorizationResourceServer,
        &authorization_path(updated.id, &[]),
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
