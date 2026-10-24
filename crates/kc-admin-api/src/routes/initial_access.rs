use axum::Json;
use axum::http::StatusCode;
use chrono::TimeDelta;
use kc_crypto::generate_secret;
use kc_model::validation::Refused;
use kc_model::{
    AdminResource, ClientInitialAccess, ClientInitialAccessId, InitialAccessToken, Secret,
};
use schemars::JsonSchema;
use serde::Deserialize;

use super::realm_route;
use crate::api::{Api, Doc, delete, get};
use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::representation::{InitialAccessRepresentation, IssuedInitialAccess, NewInitialAccess};
use crate::request::{AdminRequest, Change, ManageClients, ViewClients};
use crate::violation::Refusal;
use crate::vocabulary::{capture, field, segment, tag};

#[derive(Debug, Deserialize, JsonSchema)]
struct AccessPath {
    access: ClientInitialAccessId,
}

pub(super) fn routes() -> Api {
    Api::new(tag::CLIENTS)
        .route(
            &realm_route(&[segment::CLIENT_INITIAL_ACCESS]),
            get(
                list,
                Doc::new("List the initial access tokens for client registration")
                    .ok::<Vec<InitialAccessRepresentation>>(),
            )
            .post(
                create,
                Doc::new("Create an initial access token; the token is shown only here")
                    .body::<NewInitialAccess>()
                    .created::<IssuedInitialAccess>(),
            ),
        )
        .route(
            &realm_route(&[segment::CLIENT_INITIAL_ACCESS, capture::ACCESS]),
            delete(
                remove,
                Doc::new("Revoke an initial access token").no_content(),
            ),
        )
}

/// The realm's initial access tokens, oldest first, without the tokens themselves.
async fn list(
    request: AdminRequest<ViewClients>,
) -> Result<Json<Vec<InitialAccessRepresentation>>, AdminError> {
    let accesses = request
        .tx
        .client_initial_access()
        .list(request.context())
        .await?;
    request.close().await?;
    Ok(Json(
        accesses
            .iter()
            .map(InitialAccessRepresentation::from)
            .collect(),
    ))
}

/// A new token of 256 random bits; only its hash is stored.
async fn create(
    request: AdminRequest<ManageClients>,
    Body(body): Body<NewInitialAccess>,
) -> Result<(StatusCode, Json<IssuedInitialAccess>), AdminError> {
    let expires_at = body
        .expires_in_seconds
        .map(|seconds| {
            i64::try_from(seconds.get())
                .ok()
                .and_then(TimeDelta::try_seconds)
                .and_then(|lifespan| request.now.checked_add_signed(lifespan))
                .ok_or_else(|| {
                    AdminError::validation(vec![Refused::new(
                        field::EXPIRES_IN_SECONDS,
                        Refusal::TooLongLifespan,
                    )])
                })
        })
        .transpose()?;
    let (secret, hash) = generate_secret()?;
    let access = ClientInitialAccess::new(
        ClientInitialAccessId::generate(),
        request.context(),
        hash,
        body.count,
        request.now,
        expires_at,
    );
    let stored = request.tx.client_initial_access().create(access).await?;
    let representation = InitialAccessRepresentation::from(&stored);
    let id = stored.id.to_string();
    let change = Change::create(
        AdminResource::ClientInitialAccess,
        &[segment::CLIENT_INITIAL_ACCESS, &id],
    )
    .with_representation(&representation);
    request.commit([change]).await?;
    let token = InitialAccessToken {
        id: stored.id,
        secret,
    };
    Ok((
        StatusCode::CREATED,
        Json(IssuedInitialAccess {
            access: representation,
            token: Secret::new(token.to_string()),
        }),
    ))
}

async fn remove(
    request: AdminRequest<ManageClients>,
    Ids(path): Ids<AccessPath>,
) -> Result<StatusCode, AdminError> {
    let deleted = request
        .tx
        .client_initial_access()
        .delete(request.context(), path.access)
        .await?;
    if !deleted {
        return Err(AdminError::not_found());
    }
    let id = path.access.to_string();
    let change = Change::delete(
        AdminResource::ClientInitialAccess,
        &[segment::CLIENT_INITIAL_ACCESS, &id],
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
