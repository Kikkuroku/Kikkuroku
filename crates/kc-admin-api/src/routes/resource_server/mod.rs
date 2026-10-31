//! A client's authorization as resource server: its settings, scopes, resources, policies and
//! permissions, and what they decide for a user. Whoever views or manages the client views or
//! manages its authorization.

mod evaluation;
mod permissions;
mod policies;
mod resources;
mod scopes;
mod settings;

use kc_model::resource_server::{ResourceServer, ServerContext};
use kc_model::{Client, ClientId};
use schemars::JsonSchema;
use serde::Deserialize;

use super::clients::find;
use super::realm_route;
use crate::api::Api;
use crate::error::AdminError;
use crate::request::AdminRequest;
use crate::vocabulary::{capture, segment, tag};

#[derive(Debug, Deserialize, JsonSchema)]
struct ServerPath {
    client: ClientId,
}

pub(super) fn routes() -> Api {
    Api::new(tag::AUTHORIZATION)
        .merge(settings::routes())
        .merge(scopes::routes())
        .merge(resources::routes())
        .merge(policies::routes())
        .merge(permissions::routes())
        .merge(evaluation::routes())
}

/// The route of `segments` below a client's authorization.
fn authorization_route(segments: &[&str]) -> String {
    realm_route(
        &[segment::CLIENTS, capture::CLIENT, segment::AUTHORIZATION]
            .into_iter()
            .chain(segments.iter().copied())
            .collect::<Vec<_>>(),
    )
}

/// The admin event path of `segments` below the client `client`'s authorization.
fn authorization_path(client: ClientId, segments: &[String]) -> Vec<String> {
    [
        segment::CLIENTS.to_owned(),
        client.to_string(),
        segment::AUTHORIZATION.to_owned(),
    ]
    .into_iter()
    .chain(segments.iter().cloned())
    .collect()
}

/// The client `client` acting as resource server, with its settings; not found otherwise.
async fn server<P>(
    request: &AdminRequest<P>,
    client: ClientId,
) -> Result<(Client, ResourceServer, ServerContext), AdminError> {
    let found = find(request, client).await?;
    let settings = found
        .oidc()
        .and_then(|oidc| oidc.authorization)
        .ok_or_else(AdminError::not_found)?;
    let at = ServerContext::new(request.context(), found.id);
    Ok((found, settings, at))
}
