use axum::Json;
use axum::http::StatusCode;
use kc_model::validation::Refused;
use kc_model::{AdminResource, Alias, FederatedIdentity, Invalid, User};
use schemars::JsonSchema;
use serde::Deserialize;

use super::realm_route;
use super::users::{UserPath, find as find_user};
use crate::api::{Api, Doc, get, put};
use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::representation::FederatedIdentityRepresentation;
use crate::request::{AdminRequest, Change, ManageUser, ViewUser};
use crate::vocabulary::{capture, field, segment, tag};

#[derive(Debug, Deserialize, JsonSchema)]
struct ProviderAlias {
    alias: Alias,
}

pub(super) fn routes() -> Api {
    let route = |rest: &[&str]| {
        realm_route(
            &[
                &[segment::USERS, capture::USER, segment::FEDERATED_IDENTITIES],
                rest,
            ]
            .concat(),
        )
    };
    Api::new(tag::USERS)
        .route(
            &route(&[]),
            get(
                list,
                Doc::new("List the user's accounts at identity providers")
                    .ok::<Vec<FederatedIdentityRepresentation>>(),
            ),
        )
        .route(
            &route(&[capture::ALIAS]),
            put(
                link,
                Doc::new("Link the user to their account at an identity provider")
                    .body::<FederatedIdentityRepresentation>()
                    .no_content(),
            )
            .delete(
                unlink,
                Doc::new("Unlink the user from an identity provider").no_content(),
            ),
        )
}

fn link_path(user: &User, alias: &Alias) -> [String; 4] {
    [
        segment::USERS.to_owned(),
        user.id.to_string(),
        segment::FEDERATED_IDENTITIES.to_owned(),
        alias.to_string(),
    ]
}

/// Sorted by provider alias.
async fn list(
    request: AdminRequest<ViewUser>,
    Ids(path): Ids<UserPath>,
) -> Result<Json<Vec<FederatedIdentityRepresentation>>, AdminError> {
    let user = find_user(&request, path.user).await?;
    let links = request
        .tx
        .federated_identities()
        .list_for_user(request.context(), user.id)
        .await?;
    request.close().await?;
    Ok(Json(
        links
            .iter()
            .map(FederatedIdentityRepresentation::from)
            .collect(),
    ))
}

/// Creates the link, or replaces the account the user is linked to at the provider; an account
/// linked to another user is a conflict.
async fn link(
    request: AdminRequest<ManageUser>,
    Ids(path): Ids<UserPath>,
    Ids(provider): Ids<ProviderAlias>,
    Body(body): Body<FederatedIdentityRepresentation>,
) -> Result<StatusCode, AdminError> {
    let user = find_user(&request, path.user).await?;
    let context = request.context();
    request
        .tx
        .identity_providers()
        .get_by_alias(context, &provider.alias)
        .await?
        .ok_or_else(AdminError::not_found)?;
    if body.user_id.trim().is_empty() {
        return Err(AdminError::validation(vec![Refused::new(
            field::USER_ID,
            Invalid::Required,
        )]));
    }
    let links = request.tx.federated_identities();
    let at = link_path(&user, &provider.alias);
    let change = if let Some(current) = links.get(context, user.id, &provider.alias).await? {
        links
            .update(FederatedIdentity {
                subject: body.user_id,
                username: body.user_name,
                ..current
            })
            .await?;
        Change::update(AdminResource::FederatedIdentity, &at)
    } else {
        let created = FederatedIdentity::new(context, user.id, provider.alias, body.user_id);
        links
            .create(FederatedIdentity {
                username: body.user_name,
                ..created
            })
            .await?;
        Change::create(AdminResource::FederatedIdentity, &at)
    };
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn unlink(
    request: AdminRequest<ManageUser>,
    Ids(path): Ids<UserPath>,
    Ids(provider): Ids<ProviderAlias>,
) -> Result<StatusCode, AdminError> {
    let user = find_user(&request, path.user).await?;
    if !request
        .tx
        .federated_identities()
        .delete(request.context(), user.id, &provider.alias)
        .await?
    {
        return Err(AdminError::not_found());
    }
    let change = Change::delete(
        AdminResource::FederatedIdentity,
        &link_path(&user, &provider.alias),
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
